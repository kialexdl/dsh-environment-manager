import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {apply} from '../dsh/host.js';
import {reviewCommandRisk} from '../dsh/risk-review.js';
import {EnvironmentService} from '../lib/service.mjs';
import {vrpServer} from './fixtures/vrp-server.mjs';

async function adapter(t){
  const dir=await mkdtemp(join(tmpdir(),'env-vrp-guidance-'));
  const agent={id:'chat',session:{id:'chat'}},cleanups=[],definitions=new Map();
  let hint;
  const ctx={
    agents:{get:()=>agent},
    workspaceRegistry:{list:()=>[{id:'w',path:dir,sessionIds:[agent.id]}],archivedSessionIds:[]},
    tools:{register(tool){definitions.set(tool.name,tool);},executable:(name,scope,tools)=>tools.get(name)},
    systemPrompt:{section(s){hint=s.text;}},
    inject(keys,run){if(keys.every(k=>this[k]))run(this);},
    on(){},provide(name,value){this[name]=value;},effect(create){cleanups.push(create());}
  };
  t.after(async()=>{
    for(const cleanup of cleanups.reverse())await cleanup?.();
    await rm(dir,{recursive:true,force:true});
  });
  await apply(ctx,{dataDir:dir,consolePort:0});
  return {definitions,agent,hint};
}

test('device guidance stays visible in a partial tool set without advertising missing tools',async t=>{
  const {definitions,agent,hint}=await adapter(t);
  for(const key of ['env_inventory','env_targets','env_connect','env_run'])
    assert.match(definitions.get(key).description,/terminalType/);
  const run=definitions.get('env_run');
  const prompt=hint({scope:agent,agent,toolSet:new Map([['env_run',run]])});
  for(const part of ['vrp','单行','用户视图','自动翻页','人工接管','runId','exitCode','commandExited','Linux',
      'display interface brief | include UP','逐次人工审批'])
    assert.ok(prompt.includes(part),part);
  assert.doesNotMatch(prompt,/env_interact|env_terminal_state|env_approve_plan|env_inventory|env_connect|env_check_command/);
  for(const text of [prompt,run.description]){
    assert.match(text,/所有 display 子命令/);
    assert.match(text,/ping -a 192\.0\.2\.1 -c 3 192\.0\.2\.2.*-vpn-instance.*-c 限 1 至 5/);
    assert.match(text,/tracert -a 192\.0\.2\.1 -m 12 192\.0\.2\.2.*-q.*-w/);
    assert.match(text,/tracert 的 -m 最大跳数超过 64 时需逐次人工审批/);
    assert.match(text,/普通 display 查询.*ping.*tracert.*默认免逐条审批/);
    assert.doesNotMatch(text,/诊断需逐次人工审批/);
    assert.match(text,/黑白名单.*强制审批/);
    assert.match(text,/风险评估.*仅低风险免审/);
    assert.match(text,/多段.*include UP \| count.*no-more/);
    assert.match(text,/display current-configuration interface/);
    assert.match(text,/\| in .*include/);
    assert.match(text,/当前配置[^。]*默认免逐条审批/);
    assert.match(text,/未脱敏.*原文.*模型.*共享终端/);
    assert.doesNotMatch(text,/当前配置需逐次人工审批/);
    assert.match(text,/配置.*历史.*凭据.*诊断采集.*文件.*逐次人工审批.*脱敏/);
    assert.doesNotMatch(text,/仅支持 display|不要使用[^。]*敏感配置查询|不支持管道|一层过滤|未收录/);
  }
  for(const text of [prompt,run.description,definitions.get('env_terminal_state').description]){
    assert.match(text,/redacted.*脱敏/);
    assert.match(text,/redactedLines/);
    assert.match(text,/rawConfiguration=true.*未脱敏/);
  }
  const check=definitions.get('env_check_command');
  const checking=hint({scope:agent,agent,toolSet:new Map([['env_check_command',check]])});
  for(const text of [checking,check.description]){
    assert.match(text,/预检/);
    assert.match(text,/approval\.required/);
    assert.match(text,/approval\.autoApproveDisplay/);
    assert.match(text,/approval\.autoApproveDiagnostic/);
    assert.match(text,/approval\.aiReviewEnabled/);
    assert.match(text,/rawConfiguration=true.*未脱敏.*原文/);
    assert.doesNotMatch(text,/rawConfiguration=true.*获批后/);
    assert.doesNotMatch(text,/category=configuration.*会脱敏/);
    assert.match(text,/reason/);
    assert.doesNotMatch(text,/env_run/);
  }
  assert.match(run.parameters.properties.command.description,/VRP.*display.*ping.*tracert/);
  assert.match(definitions.get('env_interact').description,/仅.*Linux/);
  assert.deepEqual(run.parameters.properties.mode.enum,['native','isolated']);
  assert.equal(run.parameters.properties.terminalType,undefined);
});

test('a short DSH wait keeps the original pager authorized until completion or explicit cancellation',
  {timeout:15000},async t=>{
    const {target,stats}=await vrpServer(t);
    const {definitions,agent}=await adapter(t);
    const ai=EnvironmentService.prototype.ai;
    let configured=false;
    const calls=[];
    // Supply the owner decisions, leaving the registered tool, task and SSH connection intact.
    t.mock.method(EnvironmentService.prototype,'ai',async function(context,op,args){
      if(!configured){
        await this.human('host.put',{host:{id:target.id,terminalType:'vrp',name:'Switch',
          address:target.address,port:target.port,hostKey:target.hostKey,identities:[{
            id:target.identity.id,user:target.identity.user,authMode:'hostPassword',password:target.credential.password}]}});
        await this.human('workspace.bind',{envId:'default',workspaceId:context.workspaceId});
        configured=true;
      }
      if(op==='run')calls.push(context.signal);
      return ai.call(this,{...context,approve:async()=>true},op,args);
    });
    const execute=async(name,args,signal)=>JSON.parse(await definitions.get(name).execute({
      hostId:target.id,identityId:target.identity.id,...args},{agent,signal})).result;
    const send=signal=>execute('env_run',{command:'display interface brief',timeout:0},signal);
    const resume=task=>execute('env_terminal_state',{runId:task.runId,timeout:4,expect_end_str:'never'});
    const task=await send();
    assert.equal(task.status,'running');
    assert.equal(calls[0].aborted,false);
    const complete=await resume(task);
    assert.equal(complete.status,'completed');
    assert.match(complete.output,/PAGE TWO/);
    assert.equal(calls[0].aborted,true);
    const controller=new AbortController();
    const next=await send(controller.signal);
    controller.abort();
    const waiting=await resume(next);
    assert.equal(waiting.devicePrompt,'pager');
    assert.deepEqual(stats.keys,[' ']);
    assert.equal(stats.exec,0);
  });

test('device review evaluates the view as untrusted data without changing Linux review',async()=>{
  const requests=[];
  const llm={async *stream(options){
    requests.push(options);
    yield {type:'block-end',index:0,block:{type:'text',text:'{"level":"unknown","reason":"需人工核对"}'}};
    yield {type:'finish',reason:{kind:'stop'}};
  }};
  const device={terminalType:'vrp',view:'<TEST-SW1>',command:'display version'};
  for(const details of [device,{command:'pwd'}])
    await reviewCommandRisk(llm,{provider:'test',model:'test'},details);
  const [vrp,linux]=requests;
  assert.match(vrp.system,/VRP.*视图/);
  assert.doesNotMatch(vrp.system,/TEST-SW1/);
  assert.deepEqual(JSON.parse(vrp.messages[0].content[0].text),device);
  assert.deepEqual(vrp.tools,[]);
  assert.doesNotMatch(linux.system,/VRP/);
});
