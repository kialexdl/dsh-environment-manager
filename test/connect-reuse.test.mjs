import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';

const target={hostId:'src-7d56f4dea27c7d2b71544f3dc4d8557e',identityId:'os-root'};

// Only the SSH peer is simulated. Exercise actual grants, terminal lookup,
// prompt parsing, switch verification and connection history.
async function fixture(t){
  const directory=await mkdtemp(join(tmpdir(),'dsh-reuse-'));
  const tx=new SSHTransport({backend:'node'}),events=[],approvals=[];
  const switching=Promise.withResolvers();
  tx.createWorker=(out,close)=>{
    let prefix;
    const frame=value=>out(Buffer.from(prefix+value+'\x07'));
    return {
      prompt(user){
        const name=Buffer.from(user).toString('base64');
        frame('0;'+(user==='root'?0:1000)+';'+name+';L3RtcA==;'+(user==='root'?200:100));
        frame('readline');
      },
      async call(op,body){
        events.push(op);
        if(op==='connect'){
          prefix='\x1b]633;DSH;'+body.startup.match(/DSH_MANAGED_PROMPT_V1=([a-f0-9]+)/)[1]+';';
          this.prompt(body.target.user);
        }
        if(op==='switch.begin')switching.resolve();
        if(op==='switch.state')return {guarded:true,canSend:false};
        if(op==='switch.identity')return {effectiveUser:'root',effectiveUid:0};
        if(op==='input'){
          const text=Buffer.from(body.data,'base64').toString();
          if(text==='\x1b[137;9~')queueMicrotask(()=>frame('check;1'));
          else if(text.includes('TMOUT=0'))queueMicrotask(()=>this.prompt('root'));
        }
        return {};
      },
      stop(){this.closed=true;close('disconnected');}
    };
  };
  const service=new EnvironmentService({directory,transport:tx});
  t.after(async()=>{await service.close();await rm(directory,{recursive:true,force:true});});
  await service.human('host.put',{host:{id:target.hostId,name:'test',address:'192.0.2.1',hostKey:'SHA256:'+'A'.repeat(43),
    identities:[{id:target.identityId,user:'operator',authMode:'hostPassword',password:'private-login'},
      {id:'other',user:'root',authMode:'hostPassword',password:'private-other'}],
    elevation:{user:'root',command:'sudo su'}}});
  await service.human('access.mode',{hostId:target.hostId,mode:'all'});
  const ctx={chatId:'chat',approve:d=>{approvals.push(d.kind);return true;}};
  const call=(op='connect',args=target,context=ctx)=>service.ai(context,op,args);
  const row=()=>tx.textTerminal(ctx.chatId,target.hostId,target.identityId);
  return {call,row,service,ctx,events,approvals,switching};
}

test('repeat connect observes the same verified account through and after a persistent root switch',
  {timeout:5000},async t=>{
    const {call,row,events,approvals,switching}=await fixture(t);
    const first=await call();
    assert.equal(first.result.alreadyConnected,false);
    assert.equal(first.session.connectionState,'new');
    assert.equal(first.user,'operator');
    const changing=call('switch_root');
    await switching.promise;
    const pending=await call();
    assert.equal(pending.session.connectionId,first.result.id);
    assert.equal(pending.result.alreadyConnected,true);
    assert.equal(pending.result.status,'switching');
    assert.equal(pending.session.effectiveUser,null);
    assert.equal(pending.result.effectiveUser,null);
    assert.equal((await call('switch_root')).result.status,'switching');
    row().worker.prompt('root');
    assert.equal((await changing).user,'root');
    const before=events.length;
    const current=await call();
    assert.equal(current.result.id,first.result.id);
    assert.equal(current.session.connectionState,'reused');
    assert.equal(current.session.effectiveUser,'root');
    assert.equal(current.result.user,'root');
    assert.equal(current.result.loginUser,'operator');
    assert.equal(current.result.alreadyConnected,true);
    assert.match(current.result.message,/已连接.*当前用户是 root/);
    assert.equal(current.session.cwd,'/tmp');
    assert.doesNotMatch(JSON.stringify(current),/private-login|private-other/);
    assert.equal(events.length,before,'observing the account never writes to the remote host');
    const again=await call('switch_root');
    assert.equal(again.result.alreadyRoot,true);
    assert.equal(again.result.commandSent,false);
    assert.match(again.result.message,/当前用户是 root/);
    assert.deepEqual(approvals,['elevate']);
    assert.equal(events.filter(op=>op==='connect').length,1);
    assert.equal(events.filter(op=>op==='switch.begin').length,1);
  });

test('inspection never waits for the prompt, types into an active job or records an unverified user',async t=>{
  const {call,row,service,ctx,events}=await fixture(t);
  const first=await call();
  const shell=row().sharedShell;
  shell.waitReady=()=>assert.fail('a repeat connect must not block on the prompt');
  const count=events.length;
  shell.state='busy';
  assert.equal((await call()).result.status,'busy');
  const view=await service.human('terminal.attachManaged',{connectionId:first.result.id});
  const held=await service.human('terminal.takeControl',{id:view.id,controlEpoch:view.controlEpoch});
  const whileHeld=await call();
  assert.equal(whileHeld.result.status,'taken_over');
  assert.equal(whileHeld.session.controlMode,'manual');
  assert.ok(!JSON.stringify(whileHeld).includes(held.controlToken));
  await service.human('terminal.releaseControl',{id:view.id,controlToken:held.controlToken});
  shell.state='private';
  const pending=await call();
  assert.equal(pending.result.status,'unverified');
  assert.equal(pending.user,null);
  assert.equal(pending.result.effectiveUid,null);
  shell.state='ready';
  row().worker.prompt('root');
  shell.uid=1000;
  assert.equal((await call()).result.effectiveUser,null,'a root label does not prove UID zero');
  shell.uid=0;
  row().unverifiedChild=shell.shellPid;
  const unverified=await call();
  assert.equal(unverified.user,null);
  assert.equal(unverified.result.id,first.result.id);
  assert.doesNotMatch(unverified.result.message,/当前用户是 root/);
  const history=service.grants.lastTerminal(ctx.chatId,service.target(target.hostId,target.identityId));
  assert.equal(history.effectiveUser,'operator');
  assert.equal(events.length,count);
});

test('reuse is scoped to one grant, conversation, host, identity and live terminal revision',async t=>{
  const {call,row,service,ctx,events}=await fixture(t);
  const first=await call();
  const other=await call('connect',{...target,identityId:'other'});
  assert.notEqual(other.result.id,first.result.id);
  const secondChat=await call('connect',target,{chatId:'other'});
  assert.notEqual(secondChat.result.id,first.result.id);
  await assert.rejects(call('connect',target,{...ctx,authorize:()=>false}),/工作区/);
  assert.equal((await call()).result.id,first.result.id);
  row().version='stale';
  const rebuilt=await call();
  assert.notEqual(rebuilt.result.id,first.result.id);
  assert.equal(rebuilt.result.alreadyConnected,false);
  assert.equal(rebuilt.session.connectionState,'rebuilt');
  assert.match(rebuilt.result.message,/重建/);
  row().worker.closed=true;
  const fresh=await call();
  assert.notEqual(fresh.result.id,rebuilt.result.id);
  assert.equal(fresh.session.connectionState,'rebuilt');
  await service.human('access.revoke',{chatId:ctx.chatId,...target});
  await assert.rejects(call(),/撤销|拒绝/);
  assert.equal(events.filter(op=>op==='connect').length,5);
});
