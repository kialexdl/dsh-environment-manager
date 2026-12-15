import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import test from 'node:test';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';

const pin='SHA256:'+'A'.repeat(43);
const login={id:'login',user:'operator',authMode:'hostPassword',password:'login-secret'};
const rootLogin={id:'root-login',user:'root',authMode:'hostPassword',password:'target-secret'};
const expect={user:'root',command:'sudo su',waitFor:'assword',passwordSource:'target'};

async function until(check){
  const limit=Date.now()+4000;
  while(Date.now()<limit){if(check())return;await delay(20);}
  assert.fail('expected worker operation did not occur');
}

async function fixture(t){
  const dir=await mkdtemp(join(tmpdir(),'dsh-expect-flow-'));
  const tx=new SSHTransport({backend:'node'});
  const writes=[];
  let foreground={shellPid:1501,effectiveUser:'operator',effectiveUid:1000};
  let matched=false;
  tx.createWorker=(_out,close)=>({
    async call(op,body={}){
      if(op==='switch.state')return {guarded:true,canSend:matched};
      if(op==='switch.foreground')return matched?null:foreground;
      if(op==='switch.begin' || op==='switch.password' || op==='input')writes.push({op,...body});
      return {};
    },stop(){close('closed');}
  });
  const s=new EnvironmentService({directory:dir,transport:tx});
  t.after(async()=>{await s.close();await rm(dir,{recursive:true,force:true});});
  await s.human('host.put',{host:{id:'node',name:'node',address:'127.0.0.1',port:22,
    hostKey:pin,identities:[login,rootLogin],elevation:expect}});
  const dest={hostId:'node',identityId:'login'};
  const id=(await s.human('terminal.open',dest)).id;
  return {s,tx,id,dest,writes,match(){matched=true;},foreground(value){foreground=value;matched=false;}};
}

test('owner-confirmed raw switch takes the literal route; a fresh worker match sends one selected secret without a browser read',async t=>{
  const {s,id,writes,match,foreground}=await fixture(t);
  const begun=await s.human('terminal.elevate.begin',{id,ownerAtPrompt:true});
  assert.equal(begun.phase,'switching');
  assert.deepEqual(writes,[{op:'switch.begin',data:Buffer.from('sudo su\r').toString('base64'),
    waitFor:'assword',passwordSource:'target',expectedUser:'root'}]);
  match();
  await until(()=>writes.some(row=>row.op==='switch.password'));
  assert.deepEqual(writes[1],{op:'switch.password',password:rootLogin.password});
  await assert.rejects(s.human('terminal.elevate.send',{id,ticket:begun.ticket}),/失效/);
  foreground({shellPid:1807,effectiveUser:'root',effectiveUid:0});
  await until(()=>s.transport.listHuman()[0].effectiveUser==='root');
  const proven=await s.human('terminal.read',{id});
  assert.equal(proven.elevation.phase,'verified');
  assert.equal(proven.effectiveUid,0);
  assert.equal(writes.length,2,'no prompt bootstrap, secondary credential or duplicate Return');
  foreground({shellPid:1501,effectiveUser:'operator',effectiveUid:1000});
  await s.human('terminal.read',{id});
  await until(()=>s.transport.listHuman()[0].effectiveUser!=='root');
  assert.doesNotMatch(JSON.stringify(s.snapshot()),/login-secret|target-secret/);
});

test('manual input disarms automatic delivery before the matched prompt',async t=>{
  const {s,id,writes,match}=await fixture(t);
  await s.human('terminal.elevate.begin',{id,ownerAtPrompt:true});
  await s.human('terminal.input',{id,data:Buffer.from('x').toString('base64')});
  match();
  await delay(350);
  assert.deepEqual(writes.map(x=>x.op),['switch.begin','input']);
});

test('cancelling an owner switch during an in-flight match cannot send its password later',async t=>{
  const {s,tx,id,writes}=await fixture(t);
  const row=tx.humans.get(id);
  let allow;
  const waiting=new Promise(ok=>{allow=ok;});
  const call=row.worker.call.bind(row.worker);
  row.worker.call=(op,body)=>op==='switch.state'?waiting:call(op,body);
  await s.human('terminal.elevate.begin',{id,ownerAtPrompt:true});
  await s.human('terminal.input',{id,data:'Aw=='});
  allow({guarded:true,canSend:true});
  await delay(230);
  assert.deepEqual(writes.map(r=>r.op),['switch.begin','input']);
  assert.equal((await s.human('terminal.read',{id})).terminalState,'untracked');
  await s.human('terminal.input',{id,data:Buffer.from('partial line').toString('base64')});
  await assert.rejects(s.human('terminal.elevate.begin',{id,ownerAtPrompt:true}),/空闲/);
  assert.equal(writes.filter(r=>r.op==='switch.begin').length,1);
});

test('source selection and delayed password lookup bind the host and exact account revision',async t=>{
  const {s}=await fixture(t);
  const selection=()=>s.switching(s.target('node','login'));
  const savedLogin={id:login.id,user:login.user,authMode:login.authMode};
  const original=selection();
  assert.equal(original.getPassword(),rootLogin.password);
  await s.human('host.put',{host:{id:'node',identities:[savedLogin,{...rootLogin,password:'rotated-target'}]}});
  assert.throws(()=>original.getPassword(),/变更/);
  const more=[savedLogin,{...rootLogin,password:'rotated-target'},{...rootLogin,id:'another'}];
  await s.human('host.put',{host:{id:'node',identities:more}});
  assert.equal(selection().profile.hasPassword,false);
  assert.match(selection().profile.passwordIssue,/多个/);
  assert.throws(()=>selection().getPassword(),/唯一/);
  await s.human('host.put',{host:{id:'node',elevation:{...expect,password:'dedicated'}}});
  assert.equal(selection().getPassword(),'dedicated');
  await s.human('host.put',{host:{id:'node',elevation:{...expect,passwordSource:'login'}}});
  assert.equal(selection().getPassword(),login.password);
});

test('a changed approval epoch prevents the switch command and the later secret',async t=>{
  const {s,tx,id,dest,writes,match}=await fixture(t);
  const row=tx.humans.get(id),shell=row.sharedShell;
  const target=s.target(dest.hostId,dest.identityId);
  const {profile,getPassword}=s.switching(target);
  shell.ordinary=false;shell.state='ready';shell.effectiveUser='operator';shell.uid=1000;
  const approved={expectedUser:'operator',inputEpoch:shell.inputEpoch,identityEpoch:shell.identityEpoch,getPassword};
  shell.prepareOrdinarySwitch=async()=>{shell.inputEpoch++;};
  await assert.rejects(tx.openElevation(id,s.endpoint(target),profile,{},approved),/输入已变化/);
  match();
  assert.deepEqual(writes,[]);
});

test('the approved persistent root switch delivers one secret with the owner view detached',async t=>{
  const {s,id,dest,tx,writes,match}=await fixture(t);
  await s.human('access.mode',{hostId:dest.hostId,mode:'all'});
  const row=tx.humans.get(id),shell=row.sharedShell;
  tx.humans.delete(id);
  row.chatId='approved-chat';tx.ai.set('test-managed',row);
  shell.ordinary=false;
  const frame=value=>shell.consume(Buffer.concat([shell.prefix,Buffer.from(value+'\x07')]));
  const prompt=root=>{
    frame('0;'+(root?'0;cm9vdA==':'1000;b3BlcmF0b3I=')+';Lw==;'+(root?1807:1501));
    frame('readline');
  };
  prompt(false);
  tx.sharedTerminal=async(_target,chat,verify)=>{assert.equal(chat,row.chatId);verify();return tx.publicRow(row);};
  const originalCall=row.worker.call.bind(row.worker);
  row.worker.call=async(op,body)=>{
    const result=await originalCall(op,body);
    if(op==='switch.begin')match();
    if(op==='switch.password')queueMicrotask(()=>prompt(true));
    if(op==='switch.identity')return {effectiveUser:'root',effectiveUid:0};
    if(op==='input'){
      const line=Buffer.from(body.data,'base64').toString();
      if(line==='\x1b[137;9~')queueMicrotask(()=>frame('check;1'));
      else if(line.includes('TMOUT=0'))queueMicrotask(()=>prompt(true));
      else if(line==='exit\r')queueMicrotask(()=>prompt(false));
    }
    return result;
  };
  const approvals=[];
  const reply=await s.ai({chatId:row.chatId,approve:d=>{approvals.push(d);return true;}},'switch_root',dest);
  assert.equal(reply.user,'root');
  assert.equal(reply.result.effectiveUid,0);
  assert.equal(reply.result.tmoutDisabled,true);
  assert.equal(approvals.length,1);
  assert.equal(approvals[0].kind,'elevate');
  assert.equal(writes.filter(r=>r.op==='switch.password').length,1);
  assert.equal(writes.find(r=>r.op==='switch.password').password,rootLogin.password);
  assert.equal(tx.humans.size,0);
  assert.doesNotMatch(JSON.stringify([s.snapshot(),approvals,reply]),/login-secret|target-secret/);
});

test('root to appuser verifies the new shell, uses no isolated keyboard, and refuses a mismatched identity',async t=>{
  const {s,id,dest,tx}=await fixture(t);
  await s.human('access.mode',{hostId:dest.hostId,mode:'all'});
  const row=tx.humans.get(id),shell=row.sharedShell;
  tx.humans.delete(id);
  row.chatId='guest';tx.ai.set(JSON.stringify([row.chatId,dest.hostId,dest.identityId]),row);shell.ordinary=false;
  const frame=v=>shell.consume(Buffer.concat([shell.prefix,Buffer.from(v+'\x07')]));
  function prompt(user,uid,pid){
    frame('0;'+uid+';'+Buffer.from(user).toString('base64')+';L3RtcA==;'+pid);
    frame('readline');
  }
  prompt('root',0,1807);
  tx.sharedTerminal=async(_target,_chat,verify)=>{verify();return tx.publicRow(row);};
  let reject=false,opened=0;
  const sent=[];
  row.worker.call=async(op,body)=>{
    if(op==='switch.identity')return body.shellPid===1807?{effectiveUser:'root',effectiveUid:0}:
      {effectiveUser:reject?'wrong':'appuser',effectiveUid:1050};
    if(op==='run.input'){opened++;return '/dev/pts/3';}
    if(op!=='input')return {};
    const line=Buffer.from(body.data,'base64').toString();
    if(line==='\x1b[137;9~'){queueMicrotask(()=>frame('check;2'));return {};}
    sent.push(line);
    queueMicrotask(()=>{
      frame('text;'+row.textRun.id);
      if(line.includes('su -s'))prompt('appuser',1050,1908);
      else if(line==='exit\r')prompt('root',0,1807);
      else {shell.consume(Buffer.from('node1\r\n'));prompt('appuser',1050,1908);}
    });
    return {};
  };
  const requests=[];
  const run=command=>s.ai({chatId:row.chatId,approve:r=>{requests.push(r);return true;}},'run',{...dest,command,timeout:2});
  const cmd='export TMOUT=0; cd /opt/cloud/service/example-tools/src/ && su -s /bin/bash appuser';
  const first=await run(cmd);
  assert.equal(first.result.shellReady,true);
  assert.equal(first.session.effectiveUser,'appuser');
  assert.equal(requests[0].command,cmd);
  assert.equal(opened,0);
  assert.doesNotMatch(sent[0],/SSH_TTY=|\/dev\/pts\/3/);
  const script="python - <<'PY'\nfor host in ['node1']:\n    print(host)\nPY";
  assert.equal((await run(script)).result.stdout.trim(),'node1');
  assert.equal(requests[1].expectedUser,'appuser');
  assert.equal(requests[1].command,script);
  assert.equal(opened,0);
  assert.equal((await run('exit')).session.effectiveUser,'root');
  reject=true;
  const denied=await run(cmd);
  assert.equal(denied.result.status,'unknown');
  assert.equal(denied.session.effectiveUser,null);
  await assert.rejects(run('pwd'),/身份|核实/);
  assert.equal(sent.length,4);
});
