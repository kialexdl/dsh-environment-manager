import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';

async function fixture(t){
  const dir=await mkdtemp(join(tmpdir(),'dsh-password-picker-'));
  const tx=new SSHTransport({backend:'node'}),sent=[];
  const s=new EnvironmentService({directory:dir,transport:tx});
  t.after(async()=>{await s.close();await rm(dir,{recursive:true,force:true});});
  const secrets={shared:randomUUID(),host:randomUUID(),target:randomUUID(),key:randomUUID()};
  const control={accept:true,hold:null};
  tx.createWorker=(_output,close)=>({
    closed:false,stop(){this.closed=true;close('closed');},
    async call(op,body){
      if(op==='connect')return {};
      if(op==='switch.state')return {guarded:true,canSend:true};
      if(op==='switch.end')return {};
      if(op==='terminal.pastePassword' || op==='switch.password'){
        if(!control.accept)throw Error('simulated worker reply '+body.password);
        sent.push({op,...body});
        if(control.hold)await control.hold;
        return {sent:true};
      }
      throw Error('unexpected operation '+op);
    }
  });
  await s.human('credential.put',{credential:{id:'shared',name:'shared',type:'password',password:secrets.shared}});
  await s.human('credential.put',{credential:{id:'key',name:'key',type:'key',privateKey:secrets.key,passphrase:'unused'}});
  const logins=[
    {id:'login',user:'alice',credentialId:'shared'},
    {id:'other',user:'bob',authMode:'hostPassword',password:secrets.host},
    {id:'key',user:'keyonly',credentialId:'key'},
    {id:'empty',user:'unconfigured'}
  ];
  for(const id of ['first','second'])await s.human('host.put',{host:{
    id,name:id,address:'127.0.0.1',hostKey:'SHA256:'+'A'.repeat(43),identities:logins,
    elevation:{user:'root',command:'su - root',password:secrets.target}
  }});
  const open=id=>s.human('terminal.open',{hostId:id,identityId:'login'}).then(session=>session.id);
  const options=id=>s.human('terminal.passwordOptions',{id});
  const paste=(id,optionId)=>s.human('terminal.pastePassword',{id,optionId});
  return {tx,s,secrets,sent,control,open,options,paste};
}

test('owner selects a password on the active host; opaque choices expire when a credential or terminal changes',async t=>{
  const {s,secrets,sent,control,open,options,paste}=await fixture(t);
  const id=await open('first'),sameHost=await open('first'),otherHost=await open('second');
  const choices=await options(id);
  assert.deepEqual(choices.map(c=>c.label),['alice · 登录密码','bob · 登录密码','root · 切换密码']);
  for(const c of choices)assert.deepEqual(Object.keys(c).sort(),['id','label']);
  const bob=choices[1].id;
  await assert.rejects(paste(sameHost,bob),/不匹配|更新/);
  await assert.rejects(paste(otherHost,bob),/不匹配|更新/);
  await assert.rejects(paste(id,'shared'),/不匹配|更新/);
  await assert.rejects(s.ai({chatId:'test'},'terminal.passwordOptions',{id}),/未知/);
  await assert.rejects(s.ai({chatId:'test'},'terminal.pastePassword',{id,optionId:bob}),/未知/);
  assert.equal(sent.length,0);
  // No trailing Return, password value or other worker fields get sent back to the browser.
  for(const [i,property] of ['shared','host','target'].entries()){
    assert.deepEqual(await paste(id,choices[i].id),{sent:true});
    assert.deepEqual(sent.at(-1),{op:'terminal.pastePassword',password:secrets[property]});
  }
  const journal=await s.human('terminal.read',{id});
  const serialized=JSON.stringify([journal,s.snapshot(),choices]);
  for(const secret of Object.values(secrets))assert.equal(serialized.includes(secret),false);
  control.accept=false;
  await assert.rejects(paste(id,bob),e=>!e.message.includes(secrets.host) && e.message.includes('粘贴'));
  await s.human('host.put',{host:{id:'first',identities:[
    {id:'login',user:'alice',credentialId:'shared'},
    {id:'other',user:'bob',authMode:'hostPassword',password:randomUUID()}
  ]}});
  await assert.rejects(paste(id,bob),/不匹配|更新/);
  assert.notEqual((await options(id)).find(c=>c.label.startsWith('bob')).id,bob);
  await s.human('host.put',{host:{id:'first',identities:[
    {id:'login',user:'alice',credentialId:'shared'},
    {id:'extra',user:'alice',authMode:'hostPassword',password:randomUUID()}
  ]}});
  assert.deepEqual((await options(id)).map(c=>c.label),['alice（login） · 登录密码','alice（extra） · 登录密码','root · 切换密码']);
  await s.human('terminal.close',{id});
  await assert.rejects(options(id),/在线终端/);
});

test('an owner paste and a switch-password delivery cannot submit twice during a pending write',async t=>{
  const {tx,open,options,paste,sent,control}=await fixture(t);
  const id=await open('first'),choice=(await options(id))[1].id;
  const row=tx.activeHuman(id);
  row.switching={phase:'switching',ticket:'ticket',revision:'rev',passwordVersion:'v',hasPassword:true,
    used:false,getPassword:()=>{throw Error('auto did not disarm');},expiresAt:Date.now()+8000};
  let complete;
  control.hold=new Promise(resolve=>{complete=resolve;});
  const pending=paste(id,choice);
  assert.equal(row.switching.getPassword,null,'owner must synchronously disarm scheduled delivery');
  await assert.rejects(paste(id,choice),/正在发送/);
  await assert.rejects(tx.sendElevation(id,'ticket','rev',()=>{throw Error('should not decrypt');},'v'));
  assert.equal(sent.length,1);
  complete();
  assert.deepEqual(await pending,{sent:true});
  assert.equal(row.switching.used,true);
  row.switching.sendingPassword=true;
  await assert.rejects(paste(id,choice),/正在发送/);
  assert.equal(sent.length,1);
});
