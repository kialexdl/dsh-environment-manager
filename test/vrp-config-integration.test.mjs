import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';
import {vrpServer} from './fixtures/vrp-server.mjs';

const init='screen-length 0 temporary';
const full='display current-configuration';
const saved='display saved-configuration';
const port='interface 100GE1/1/21';
const scoped=full+' '+port;
const address='ip address 192.0.2.1 255.255.255.0';
const vlan='vlan 100';

async function fixture(t,onCommand,backend='node'){
  const directory=await mkdtemp(join(tmpdir(),'vrp-config-'));
  const transport=new SSHTransport({backend});
  await writeFile(join(directory,'approval-exemptions.sudoers'),'ALL\n');
  const service=new EnvironmentService({directory,transport,approvalTimeoutMs:5000});
  t.after(async()=>{await service.close();await rm(directory,{recursive:true,force:true});});
  const peer=await vrpServer(t,{onCommand});
  const {id,terminalType,address,port,hostKey,identity,credential}=peer.target;
  const key={hostId:id,identityId:identity.id};
  await service.human('host.put',{host:{id,name:'switch',terminalType,address,port,hostKey,
    identities:[{id:key.identityId,user:identity.user,authMode:'hostPassword',password:credential.password}]}});
  const approvals=[];
  const ctx={chatId:'chat',consumeUserCommand:()=>true,approve:d=>{approvals.push(d);return true;}};
  const call=(op,args)=>service.ai(ctx,op,{...key,...args});
  const run=(command,timeout=5)=>call('run',{command,timeout}).then(r=>r.result);
  return {...peer,service,transport,key,ctx,approvals,call,run};
}

test('full, scoped and filtered current configuration use display approval without saving a grant',async t=>{
  const {ctx,stats,service,key,call,run,approvals}=await fixture(t);
  const commands=[full,scoped,full+' interface 100GE1/1/22',scoped+' | include vlan',
    'display cur | in vlan','display current-config | include vlan'];
  for(const command of commands){
    for(const policy of [await call('policy',{command}),await service.human('policy.check',{...key,command})]){
      assert.equal(policy.allowed,true);
      assert.equal(policy.category,'configuration');
      assert.equal(policy.rawConfiguration,true);
      assert.equal(policy.redacted,false);
      assert.equal(policy.approval.autoApproveDisplay,true);
      assert.equal(policy.approval.required,false);
      if(policy.exemption)assert.equal(policy.exemption.canRemember,false);
    }
  }
  assert.equal(stats.session,0);
  assert.equal(approvals.length,0);
  delete ctx.consumeUserCommand;
  ctx.approve=d=>{approvals.push(d);return d.kind==='connect';};
  for(const command of commands){
    const result=await run(command);
    assert.equal(result.status,'completed',command);
    assert.equal(result.rawConfiguration,true);
    assert.equal(result.redacted,false);
  }
  assert.deepEqual(approvals.map(a=>a.kind),['connect']);
  assert.match(approvals[0].startupNotice,/当前配置.*原文.*未脱敏|当前配置.*未脱敏.*原文/);
  const state=service.snapshot();
  assert.equal(state.grants[0].approvedCommands,0);
  const completed=state.audit.filter(event=>event.event==='对话调用完成');
  assert.equal(completed.length,commands.length);
  assert.ok(completed.every(({details:d})=>d.autoApprovedDisplay && d.rawConfiguration && d.redacted===false));
  assert.deepEqual(stats.commands,[init,...commands.map(cmd=>cmd.replace(' | in ',' | include '))]);
  assert.equal(stats.exec,0);
});

test('only current configuration uses raw output; saved configuration and other secrets remain protected',async t=>{
  const marker=randomUUID();
  const {call,stats,approvals,ctx,service,key}=await fixture(t,(command,stream)=>{
    if(command===init)return false;
    stream.write(command+'\r\n'+vlan+'\r\nsecret '+marker+'\r\n<SW-1>');
    return true;
  });
  await service.human('policy.set',{scope:'global',rule:{allowEnabled:true,allow:['display *'],aiReviewEnabled:true}});
  let reviews=0;
  ctx.reviewRisk=()=>{reviews++;return {level:'low',reason:'query'};};
  const current=[full+' | include vlan',full+' | count',scoped+' | exclude aaa',scoped+' | begin interface',
    'display cur','display current-config'];
  const protectedQueries=['display c','display cu',saved,saved+' | include vlan','display history-command',
    'display snmp-agent community','display diagnostic-information file.log'];
  const commands=[...current,...protectedQueries];
  for(const command of commands){
    const raw=current.includes(command);
    const decision=await call('policy',{command});
    assert.equal(decision.allowed,true,command);
    assert.equal(decision.approval.required,!raw,command);
    assert.equal(decision.approval.autoApproveDisplay===true,raw,command);
    assert.equal(decision.rawConfiguration===true,raw,command);
    assert.equal(decision.redacted,!raw,command);
    const {result}=await call('run',{command,rawConfiguration:!raw,redacted:raw});
    assert.equal(result.rawConfiguration===true,raw,command);
    assert.equal(result.redacted,!raw,command);
    if(raw){
      assert.ok(result.output.includes('secret '+marker),command);
      assert.equal(approvals.length,1);
      continue;
    }
    assert.ok(result.redactedLines>0,command);
    assert.ok(!JSON.stringify(result).includes(marker),command);
    const approval=approvals.at(-1);
    assert.equal(approval.rawConfiguration===true,raw,command);
    assert.equal(approval.redacted,!raw,command);
    assert.ok(!approval.allowSessionRemember && !approval.scopeOffer);
    assert.equal(approval.command,command);
  }
  assert.equal(approvals.length,protectedQueries.length+1);
  assert.equal(reviews,current.length);
  assert.match(approvals.at(-1).approvalReason,/写入文件/);
  assert.deepEqual(stats.commands,[init,...commands]);
  assert.equal(JSON.stringify(service.snapshot()).includes(marker),false);
  assert.equal(stats.exec,0);
});

test('a host deny rule still blocks the entire current configuration family before approval',async t=>{
  const {service,key,stats,call,run,approvals}=await fixture(t);
  await service.human('policy.set',{scope:'host:'+key.hostId,rule:{allowEnabled:false,deny:[full]}});
  for(const command of [full,scoped,' DISPLAY   CURRENT-CONFIGURATION  ','display cur | count',full+' | include vlan',full+' | in vlan']){
    const policy=await call('policy',{command});
    assert.equal(policy.allowed,false);
    assert.match(policy.reason,/黑名单/);
    await assert.rejects(run(command),/黑名单/);
  }
  assert.equal(approvals.length,0);
  assert.equal(stats.session,0);
  assert.equal(stats.exec,0);
});

test('in and include refer to the same restricted configuration filter in either direction',async t=>{
  const {service,key,stats,call,run,approvals}=await fixture(t);
  const short=full+' | in Vlanif';
  const long=full+' | include Vlanif';
  for(const [rule,command] of [[short,long],[long,short]]){
    await service.human('policy.set',{scope:'host:'+key.hostId,rule:{allowEnabled:false,deny:[rule]}});
    assert.equal((await call('policy',{command})).allowed,false);
    await assert.rejects(run(command),/黑名单/);
  }
  assert.deepEqual(approvals,[]);
  assert.equal(stats.session,0);
});

test('connection denial, force-all, risk review and policy changes stop automatic configuration reads',async t=>{
  const {ctx,service,key,stats,call,run,approvals,transport}=await fixture(t);
  const global=rule=>service.human('policy.set',{scope:'global',rule:{allowEnabled:false,...rule}});
  ctx.approve=d=>{approvals.push(d);return false;};
  await assert.rejects(run(full));
  assert.deepEqual(approvals.map(a=>a.kind),['connect']);
  assert.equal(stats.session,0);
  ctx.approve=d=>{approvals.push(d);return d.kind==='connect';};
  await call('connect');
  await global({forceAllApproval:true});
  await assert.rejects(run(full));
  assert.match(approvals.at(-1).approvalReason,/全量/);
  await global({forceAllApproval:false,aiReviewEnabled:true});
  for(const level of ['high','unknown']){
    ctx.reviewRisk=()=>({level,reason:'test'});
    await assert.rejects(run(scoped));
    const approval=approvals.at(-1);
    assert.equal(approval.riskReview.level,level);
    assert.equal(approval.rawConfiguration,true);
    assert.ok(!approval.allowSessionRemember);
  }
  await global({aiReviewEnabled:false});
  transport.startTextRun=(id,command,opts)=>{
    service.store.setPolicy('host:'+key.hostId,{allowEnabled:false,requireApproval:[full]});
    opts.verify();
    assert.fail('stale approval was accepted');
  };
  await assert.rejects(run(scoped),/免审条件已变化/);
  assert.deepEqual(stats.commands,[init]);
});

test('revoking a pending configuration grant never submits its command',async t=>{
  const {ctx,service,key,stats,call,run}=await fixture(t);
  await call('connect');
  await service.human('policy.set',{scope:'host:'+key.hostId,rule:{allowEnabled:false,requireApproval:[full]}});
  const opened=Promise.withResolvers(),decision=Promise.withResolvers();
  ctx.approve=details=>{opened.resolve(details);return decision.promise;};
  const pending=assert.rejects(run(scoped));
  const request=await opened.promise;
  const entry=service.snapshot().pending.find(row=>row.id===request.id);
  assert.equal(entry.action.rawConfiguration,true);
  assert.equal(entry.action.redacted,false);
  assert.match(entry.startupNotice,/原文|未脱敏|不脱敏/);
  await assert.rejects(service.human('access.decide',{id:request.id,allow:true,rememberCommand:true}),/不支持/);
  await service.human('access.revoke',{...key,chatId:ctx.chatId});
  decision.resolve(true);
  await pending;
  assert.deepEqual(stats.commands,[init]);
  assert.equal(stats.exec,0);
});

for(const backend of ['node','native'])test(backend+' split saved configuration output is sanitized before a timeout, later reads, history and diagnostics',
  {timeout:15000},async t=>{
    // Generated per test. Check both halves independently so a leak in one
    // incomplete frame is detected even when the final output looks clean.
    const [left,right,community,warning]=Array.from({length:4},()=>randomUUID());
    const clean=value=>{
      const text=JSON.stringify(value);
      for(const marker of [left,right,community,warning])assert.equal(text.includes(marker),false,'private response leaked');
    };
    const {service,transport,key,ctx,stats,send,call,run,approvals}=await fixture(t,(command,stream)=>{
      if(command!==saved)return false;
      stream.write(command+'\r\n#\r\n'+vlan+'\r\n#\r\n local-user test password irreversible-cipher '+left);
      return true;
    },backend);
    const connection=await call('connect').catch(error=>{
      if(backend==='native' && ['SSH_PYTHON','SSH_NATIVE_LIBRARY'].includes(error.code))return;
      throw error;
    });
    if(!connection)return t.skip('Native Python and libssh2 unavailable');
    const {connectionId}=connection.session;
    await service.human('terminal.attachManaged',{connectionId});
    const read=async()=>{
      const frame=await service.human('terminal.read',{id:connectionId,cursor:0});
      clean([frame,Buffer.from(frame.data,'base64').toString(),service.snapshot(),approvals,
        transport.observations.read(connectionId)]);
      return frame;
    };
    const pending=await run(saved,0.35);
    assert.equal(pending.status,'running');
    assert.equal(pending.redacted,true);
    assert.equal(pending.reason,'timeout');
    clean(pending);
    await read();
    send(right+'\r\n snmp-agent community read cipher '+community+'\r\nError: password cipher '+warning+'\r\n');
    await delay(200);
    const state=await call('terminal_state',{runId:pending.runId,cursor:pending.cursor,timeout:0});
    assert.equal(state.result.redacted,true);
    assert.ok(state.result.redactedLines>=2);
    clean(state);
    await read();
    send('#\r\n'+port+'\r\n '+address+'\r\n#\r\nreturn\r\n<SW-1>');
    const finished=await call('terminal_state',{runId:pending.runId,cursor:0,timeout:5,expect_end_str:'never'});
    const result=finished.result;
    assert.equal(result.status,'completed');
    assert.equal(result.runId,pending.runId);
    assert.equal(result.redacted,true);
    assert.ok(result.redactedLines>=1);
    const task=transport.textTerminal(ctx.chatId,key.hostId,key.identityId).textRun;
    clean([finished,result.errorHints,task.text,task.final]);
    const frame=await read();
    assert.ok(Buffer.from(frame.data,'base64').toString().includes(port));
    assert.deepEqual(frame.recentCommands.map(row=>row.command),[saved]);
    const events=transport.observations.read(connectionId).items;
    assert.deepEqual(events.filter(e=>e.type==='command').map(e=>e.text),[saved]);
    for(const line of [vlan,port,address]){
      assert.ok(result.output.includes(line),line);
      assert.ok(task.final.stdout.includes(line),line);
    }
    assert.deepEqual(stats.commands,[init,saved]);
    assert.equal(stats.exec,0);
  });

for(const backend of ['node','native'])test(backend+' auto-approved current configuration survives a split reply and timeout without copying output to observations or audit',
  {timeout:15000},async t=>{
    const [name,left,right]=Array.from({length:3},()=>randomUUID());
    const requested=full+' | IN '+name;
    const command=full+' | include '+name;
    const description=' description '+name;
    const cipherLine=' local-user '+name+' password irreversible-cipher ';
    const {service,transport,stats,send,call,run,approvals}=await fixture(t,(line,stream)=>{
      if(line!==command)return false;
      stream.write(line+'\r\n'+description+'\r\n'+cipherLine+left);
      return true;
    },backend);
    const connection=await call('connect').catch(error=>{
      if(backend==='native' && ['SSH_PYTHON','SSH_NATIVE_LIBRARY'].includes(error.code))return;
      throw error;
    });
    if(!connection)return t.skip('Native Python and libssh2 unavailable');
    const {connectionId}=connection.session;
    await service.human('terminal.attachManaged',{connectionId});
    const noCopies=()=>{
      const events=transport.observations.read(connectionId).items;
      const text=JSON.stringify([events,service.snapshot(),approvals]);
      for(const marker of [left,right])assert.ok(!text.includes(marker),'unexpected configuration data in history');
      assert.ok(!events.some(e=>e.type==='stdout' || e.type==='stderr'));
      return events;
    };
    const pending=await run(requested,0.35);
    assert.equal(pending.status,'running');
    assert.equal(pending.reason,'timeout');
    assert.equal(pending.rawConfiguration,true);
    assert.equal(pending.redacted,false);
    noCopies();
    send(right+'\r\n<SW-1>');
    const {result}=await call('terminal_state',{runId:pending.runId,cursor:pending.cursor,timeout:5,expect_end_str:'never'});
    assert.equal(result.status,'completed');
    assert.equal(result.runId,pending.runId);
    assert.equal(result.rawConfiguration,true);
    assert.equal(result.redacted,false);
    const replay=await call('terminal_state',{runId:pending.runId,cursor:0,timeout:0});
    const frame=await service.human('terminal.read',{id:connectionId,cursor:0});
    const terminal=Buffer.from(frame.data,'base64').toString();
    for(const value of [pending.output+result.output,replay.result.output,terminal]){
      assert.ok(value.includes(description));
      assert.ok(value.includes(cipherLine+left+right));
      assert.doesNotMatch(value,/已脱敏/);
    }
    assert.deepEqual(frame.recentCommands.map(row=>row.command),[command]);
    assert.deepEqual(noCopies().filter(e=>e.type==='command').map(e=>e.text),[command]);
    assert.deepEqual(approvals.map(a=>a.kind),['connect']);
    assert.deepEqual(stats.commands,[init,command]);
    assert.equal(stats.exec,0);
  });
