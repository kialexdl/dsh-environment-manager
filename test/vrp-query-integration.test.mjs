import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';
import {vrpServer} from './fixtures/vrp-server.mjs';

const init='screen-length 0 temporary';
const unknown='display example-feature summary';
const peerQuery='display bgp vpnv4 vpn-instance Prod_A peer';
const filtered='display logbuffer | include 25GE1/0/1 | exclude DOWN | count';
const filteredConfig='display current-configuration configuration bgp | include peer';

async function fixture(t,{linuxAll=false}={}){
  const directory=await mkdtemp(join(tmpdir(),'vrp-query-'));
  const transport=new SSHTransport({backend:'node'});
  if(linuxAll)await writeFile(join(directory,'approval-exemptions.sudoers'),'ALL\n');
  const service=new EnvironmentService({directory,transport,approvalTimeoutMs:5000});
  t.after(async()=>{await service.close();await rm(directory,{recursive:true,force:true});});
  const marker=randomUUID();
  const {stats,target}=await vrpServer(t,{
    onCommand(command,stream){
      if(!command.startsWith('display '))return false;
      let answer='UP';
      if(command===unknown)answer='Error: Unrecognized command';
      if(command===filteredConfig)answer=' peer 192.0.2.1 as-number 64512\r\n peer 192.0.2.1 password cipher '+marker;
      stream.write(command+'\r\n'+answer+'\r\n<SW-1>');
      return true;
    }
  });
  const {id,terminalType,address,port,hostKey,identity,credential}=target;
  const key={hostId:id,identityId:identity.id};
  await service.human('host.put',{host:{id,terminalType,name:'switch',address,port,hostKey,
    identities:[{id:identity.id,user:identity.user,authMode:'hostPassword',password:credential.password}]}});
  const approvals=[];
  const ctx={chatId:'chat',approve:request=>{approvals.push(request);return true;}};
  const call=(op,args)=>service.ai(ctx,op,{...key,...args});
  const run=command=>call('run',{command,timeout:5}).then(res=>res.result);
  return {ctx,stats,service,key,approvals,call,run,marker};
}

test('ordinary display queries use connection approval only and preserve exact wire, history and audit commands',async t=>{
  const {stats,service,call,approvals,run}=await fixture(t);
  const {session:{connectionId}}=await call('connect');
  await service.human('terminal.attachManaged',{connectionId});
  const commands=['display version','display interface 25GE1/0/1 transceiver verbose',
    'display dfs-group 1 m-lag','display interface brief | include UP',
    'display device manufacture-info',peerQuery,filtered];
  for(const command of [' DISPLAY   VERSION  ',...commands.slice(1)]){
    const policy=await call('policy',{command});
    assert.equal(policy.allowed,true,command);
    assert.equal(policy.approval.required,false,command);
    assert.equal(policy.approval.autoApproveDisplay,true,command);
    const result=await run(command);
    assert.equal(result.status,'completed');
    assert.equal(result.output.trim(),'UP');
  }
  const frame=await service.human('terminal.read',{id:connectionId});
  assert.deepEqual(approvals.map(a=>a.kind),['connect']);
  assert.match(approvals[0].startupNotice,/普通 display.*免逐条审批.*当前配置.*原文.*其他敏感查询.*脱敏/);
  assert.equal(approvals[0].scopeOffer,undefined);
  const {grants,pending,audit}=service.snapshot();
  assert.equal(grants.length,1);
  assert.equal(grants[0].approvedCommands,0);
  assert.equal(grants[0].taskScope,null);
  assert.deepEqual(pending,[]);
  const completed=audit.filter(a=>a.event==='对话调用完成' && a.details.terminalType==='vrp').reverse();
  assert.deepEqual(completed.map(a=>a.details.command),commands);
  assert.ok(completed.every(a=>a.details.autoApprovedDisplay===true && !a.details.reusedApproval && !a.details.scoped));
  assert.deepEqual(frame.recentCommands.map(c=>c.command),commands);
  assert.deepEqual(stats.commands,[init,...commands]);
  assert.equal(stats.inputBytes,stats.commands.reduce((n,c)=>n+Buffer.byteLength(c+'\r'),0));
  assert.equal(stats.exec,0);
});

test('an implicit display connection still requires access before any device input',async t=>{
  const {ctx,stats,run,approvals,service}=await fixture(t);
  ctx.approve=request=>{approvals.push(request);return false;};
  await assert.rejects(run(peerQuery));
  assert.deepEqual(approvals.map(a=>a.kind),['connect']);
  assert.equal(stats.session,0);
  assert.equal(stats.inputBytes,0);
  assert.equal(service.snapshot().grants.length,0);
});

test('the switch can reject a new display subcommand without the plugin forcing approval',async t=>{
  const {stats,call,run,approvals}=await fixture(t);
  await call('connect');
  const result=await run(unknown);
  assert.equal(result.status,'completed');
  assert.match(result.output,/Error: Unrecognized command/);
  assert.ok(result.errorHints.length);
  assert.deepEqual(approvals.map(a=>a.kind),['connect']);
  assert.deepEqual(stats.commands,[init,unknown]);
  assert.equal(stats.exec,0);
});

test('changed parameter and filter values need no saved approval and still obey updated rules',async t=>{
  const {ctx,stats,call,run,service,key}=await fixture(t);
  await call('connect');
  const decisions=[];
  ctx.approve=request=>{
    decisions.push(request);
    return false;
  };
  const commands=[peerQuery,peerQuery.replace('Prod_A','prod_a'),filtered,filtered.replace('DOWN','down')];
  for(const command of commands){
    await run(command);
    await run(command);
  }
  assert.deepEqual(decisions,[]);
  assert.equal(service.snapshot().grants[0].approvedCommands,0);
  await service.human('policy.set',{scope:'host:'+key.hostId,rule:{allowEnabled:false,
    deny:['display bgp'],requireApproval:['display logbuffer']}});
  await assert.rejects(run(peerQuery),/黑名单/);
  await assert.rejects(run(filtered));
  assert.deepEqual(decisions.map(a=>a.command),[filtered]);
  assert.ok(decisions[0].approvalReason && !decisions[0].allowSessionRemember);
  assert.deepEqual(stats.commands,[init,...commands.flatMap(command=>[command,command])]);
  assert.equal(stats.exec,0);
});

test('a mandatory configuration rule requires each approval and still returns unmasked output',async t=>{
  const {ctx,service,stats,call,run,marker}=await fixture(t,{linuxAll:true});
  const command=filteredConfig.replace('| include peer','|in peer');
  assert.equal((await call('policy',{command})).approval.autoApproveDisplay,true);
  await service.human('policy.set',{scope:'env:default',rule:{allowEnabled:false,requireApproval:['display current-configuration']}});
  const preview=await call('policy',{command});
  assert.equal(preview.command,filteredConfig);
  assert.equal(preview.rawConfiguration,true);
  assert.equal(preview.redacted,false);
  assert.equal(preview.approval.required,true);
  assert.ok(!preview.approval.autoApproveDisplay);
  await call('connect');
  await run(peerQuery);
  ctx.consumeUserCommand=()=>true;
  const decisions=[];
  ctx.approve=request=>{
    decisions.push(request);
    return decisions.length<=2;
  };
  for(let i=0;i<2;i++){
    const result=await run(command);
    assert.equal(result.status,'completed');
    assert.equal(result.rawConfiguration,true);
    assert.equal(result.redacted,false);
    assert.ok(result.output.includes('peer 192.0.2.1 as-number 64512'));
    assert.ok(result.output.includes('peer 192.0.2.1 password cipher '+marker));
    assert.doesNotMatch(result.output,/已脱敏/);
  }
  await assert.rejects(run(command));
  assert.equal(decisions.length,3);
  assert.ok(decisions.every(a=>a.kind==='run' && a.command===filteredConfig && a.approvalReason &&
    a.rawConfiguration===true && a.redacted===false &&
    !a.allowSessionRemember && !a.scopeOffer));
  await run(filtered);
  const {grants,audit}=service.snapshot();
  assert.equal(grants[0].approvedCommands,0);
  const protectedRuns=audit.filter(a=>a.event==='对话调用完成' && a.details.command===filteredConfig);
  assert.equal(protectedRuns.length,2);
  assert.ok(protectedRuns.every(a=>a.details.rawConfiguration===true && a.details.redacted===false && !a.details.autoApprovedDisplay));
  assert.equal(JSON.stringify(audit).includes(marker),false);
  assert.deepEqual(stats.commands,[init,peerQuery,filteredConfig,filteredConfig,filtered]);
  assert.equal(stats.exec,0);
});

test('redirected and compound display lines stay blocked before approval or connection',async t=>{
  const {stats,call,approvals,run}=await fixture(t);
  for(const command of ['display interface brief | save file','display version > file',
    'display version | include UP | save file','display version\rreset','display version\n',
    'display version;reboot','display version\x03']){
    assert.equal((await call('policy',{command})).allowed,false,JSON.stringify(command));
    await assert.rejects(run(command));
  }
  assert.deepEqual(approvals,[]);
  assert.equal(stats.session,0);
  assert.equal(stats.inputBytes,0);
  assert.equal(stats.exec,0);
});
