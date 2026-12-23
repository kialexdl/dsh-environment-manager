import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,readFile,stat,writeFile,unlink} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {WorkspaceGate} from '../dsh/workspace.js';
import {bindWorkspaceAdmin} from '../dsh/workspace-admin.js';
import {EnvironmentService} from '../lib/service.mjs';
import {startConsole} from '../lib/console-server.mjs';
import {HostKeyConfirmations} from '../lib/host-keys.mjs';
import {TextRun} from '../lib/text-run.mjs';

class TestTransport {
  rows=[];
  listAI(){return this.rows;}
  listHuman(){return [];}
  sharedTerminal(t,chatId,verify){
    verify();let row=this.rows.find(c=>c.chatId===chatId && c.hostId===t.id && c.identityId===t.identity.id);
    if(!row){
      row={id:'C'+(this.rows.length+1),state:'open',hostId:t.id,identityId:t.identity.id,
        chatId,user:t.identity.user,effectiveUser:t.identity.user,inputEpoch:0,identityEpoch:1,calls:0};this.rows.push(row);
    }
    return {...row};
  }
  getShared(id){return this.rows.find(row=>row.id===id);}
  runShared(id,command,{verify}){
    verify();const row=this.getShared(id);
    return {connectionId:row.id,reused:row.calls++>0,stdout:command,exitCode:0};
  }
  invalidate(hostId,identityId){this.rows=this.rows.filter(c=>c.hostId!==hostId||c.identityId!==identityId);}
  release(chatId,hostId,identityId){this.rows=this.rows.filter(c=>!(c.chatId===chatId&&c.hostId===hostId&&c.identityId===identityId));}
  shutdown(){this.rows=[];}
}
async function fixture(t,{initialExemptions,...options}={}) {
  const directory=await mkdtemp(join(tmpdir(),'dsh-env-service-'));
  if(initialExemptions!==undefined)await writeFile(join(directory,'approval-exemptions.sudoers'),initialExemptions);
  const s=new EnvironmentService({directory,transport:new TestTransport(),approvalTimeoutMs:2300,...options});
  t.after(async()=>{await s.close();await rm(directory,{recursive:true,force:true});});
  const pin='SHA256:'+'A'.repeat(43);
  await s.human('credential.put',{credential:{id:'cred',name:'Test',type:'password',password:'fixture-only'}});
  for(const id of ['a','b'])await s.human('host.put',{host:{id,name:id,envId:'default',kind:'vm',address:'192.0.2.1',port:22,hostKey:pin,
    defaultIdentityId:'ops',identities:[{id:'ops',user:'operator',credentialId:'cred'}]}});
  return s;
}
const action=hostId=>({hostId,identityId:'ops',command:'hostname'});
const speak=(s,hostId,ctx={})=>s.ai({chatId:'conversation',consumeUserCommand:({command})=>command==='hostname',...ctx},'run',action(hostId));
const key=n=>'SHA256:'+Buffer.alloc(32,n).toString('base64').replace(/=+$/,'');
test('ask shares one reviewed node decision across concurrent access and reconnect; commands and blocked identities remain independent',async t=>{
  const s=await fixture(t),chatId='maintenance',hostId='a';
  const ops={id:'ops',user:'operator',credentialId:'cred'},audit={id:'read',user:'viewer',credentialId:'cred'};
  const put=identities=>s.human('host.put',{host:{id:hostId,identities}});
  await put([ops,audit]);
  let accept;
  const prompts=[];
  const context={chatId,approve(details){prompts.push(details);return new Promise(resolve=>{accept=resolve;});}};
  const connect=(identityId,ctx=context)=>s.ai(ctx,'connect',{hostId,identityId});
  const first=connect('ops'),second=connect('read'),third=connect('ops');
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(prompts.length,1);
  assert.deepEqual(prompts[0].grantAccounts,['operator (ops)','viewer (read)']);
  assert.equal(s.snapshot().pending.length,1);
  accept(true);
  const connected=await Promise.all([first,second,third]);
  assert.equal(connected[0].result.id,connected[2].result.id);
  assert.notEqual(connected[0].result.id,connected[1].result.id);
  await s.human('connection.release',{chatId,hostId,identityId:'read'});
  await connect('read');
  const cmd={hostId,identityId:'read',command:'pwd'};
  const cmdKinds=[];
  await s.ai({chatId,approve:d=>{cmdKinds.push(d.kind);return true;}},'run',cmd);
  await s.ai({chatId,consumeUserCommand:claim=>claim.command==='pwd' && claim.user==='viewer'},'run',cmd);
  assert.deepEqual(cmdKinds,['run']);assert.equal(prompts.length,1);
  assert.equal(s.grants.check('another-chat',s.target(hostId,'ops')).status,'denied');
  s.grants.registerChat('another-chat');
  assert.equal(s.grants.check('another-chat',s.target(hostId,'ops')).status,'ask');
  assert.equal(s.grants.check(chatId,s.target('b','ops')).status,'ask');
  await s.human('access.revoke',{chatId,hostId,identityId:'read'});
  await assert.rejects(connect('read'),/撤销/);
  await connect('ops');
  await put([ops,audit,{id:'new',user:'newlogin',credentialId:'cred'}]);
  assert.equal(s.grants.check(chatId,s.target(hostId,'new')).status,'ask');
  let reviewed;
  await connect('new',{chatId,approve:d=>{reviewed=d.grantAccounts;return true;}});
  assert.deepEqual(reviewed,['operator (ops)','newlogin (new)']);
  await assert.rejects(connect('read'),/撤销/);
});
test('an account edit stales the whole pending node decision, and pre-existing account grants stay narrow',async t=>{
  const s=await fixture(t),chatId='old-chat',hostId='a';
  const ops={id:'ops',user:'operator',credentialId:'cred'},spare={id:'spare',user:'other',credentialId:'cred'};
  s.grants.registerChat(chatId);
  const old=s.grants.request(chatId,s.target(hostId,'ops'),{kind:'connect'});
  assert.equal(s.grants.decide(old.id,true,s.target(hostId,'ops')).status,'approved');
  await s.human('host.put',{host:{id:hostId,identities:[ops,spare]}});
  assert.equal(s.grants.check(chatId,s.target(hostId,'ops')).status,'allowed');
  assert.equal(s.grants.check(chatId,s.target(hostId,'spare')).status,'ask');
  const req=s.ai({chatId},'connect',{hostId,identityId:'spare'});req.catch(()=>{});
  const pending=s.snapshot().pending[0];
  await s.human('host.put',{host:{id:hostId,identities:[ops,spare,{id:'later',user:'later',credentialId:'cred'}]}});
  assert.equal((await s.human('access.decide',{id:pending.id,allow:true})).status,'stale');
  await assert.rejects(req,/失效|未获/);
  assert.equal(s.grants.check(chatId,s.target(hostId,'spare')).status,'ask');
  assert.equal(s.grants.check(chatId,s.target(hostId,'later')).status,'ask');
  const changing=s.ai({chatId},'connect',{hostId,identityId:'spare'});changing.catch(()=>{});
  const id=s.snapshot().pending[0].id;
  await s.human('access.mode',{hostId,mode:'all'});
  assert.equal(s.grants.getRequest(id).status,'cancelled');
  await assert.rejects(changing);
  assert.equal(s.grants.check(chatId,s.target(hostId,'spare')).status,'ask');
});
test('only the inspected host and key can be confirmed; cancelling, rotation and replay preserve trust',async t=>{
  const s=await fixture(t);
  await s.human('host.put',{host:{id:'first',name:'first',address:'192.0.2.41',envId:'default',
    identities:[{id:'ops',user:'operator',authMode:'hostPassword',password:'first-local-secret'}]}});
  let observed=key(1);
  s.transport.probeHostKey=async endpoint=>{
    assert.deepEqual(Object.keys(endpoint).sort(),['address','port']);
    return {fingerprint:observed,algorithm:'ssh-ed25519'};
  };
  const inspect=()=>s.human('host.key.inspect',{hostId:'first'});
  const confirm=ticket=>s.human('host.key.confirm',{hostId:'first',ticket});
  await assert.rejects(s.human('terminal.open',{hostId:'first',identityId:'ops'}),{code:'HOST_KEY_UNTRUSTED'});
  const first=await inspect();
  assert.equal(first.status,'new');assert.equal(s.store.getHost('first').hostKey,'');
  await assert.rejects(s.human('host.key.confirm',{hostId:'a',ticket:first.ticket}),{code:'HOST_KEY_CONFIRMATION_STALE'});
  observed=key(2);await assert.rejects(confirm(first.ticket),{code:'HOST_KEY_CONFIRMATION_STALE'});
  assert.equal(s.store.getHost('first').hostKey,'');
  const fresh=await inspect();
  await confirm(fresh.ticket);
  await assert.rejects(confirm(fresh.ticket),{code:'HOST_KEY_CONFIRMATION_STALE'});
  assert.equal((await inspect()).status,'matches');
  observed=key(3);
  const rotation=await inspect();
  assert.deepEqual([rotation.status,rotation.previousFingerprint,rotation.fingerprint],['changed',key(2),key(3)]);
  await s.human('host.put',{host:{id:'first',port:2222}});
  await assert.rejects(confirm(rotation.ticket),{code:'HOST_KEY_CONFIRMATION_STALE'});
  assert.equal(s.store.getHost('first').hostKey,'');
});
test('slow expired or concurrent confirmations cannot save a stale server key',async()=>{
  let at=0,reply;
  const host={id:'h',envId:'default',address:'192.0.2.1',port:22,hostKey:''};
  const observation={fingerprint:key(1),algorithm:'ssh-ed25519'};
  let probe=async()=>observation;
  const confirmations=new HostKeyConfirmations({
    getHost:()=>host, probe:()=>probe(), now:()=>at, save:(_,pin)=>{host.hostKey=pin;}
  });
  const first=await confirmations.inspect(host.id);
  at=300001;await assert.rejects(confirmations.confirm(host.id,first.ticket),{code:'HOST_KEY_CONFIRMATION_STALE'});
  const next=await confirmations.inspect(host.id);
  probe=()=>new Promise(resolve=>{reply=resolve;});
  const inFlight=confirmations.confirm(host.id,next.ticket);
  await assert.rejects(confirmations.confirm(host.id,next.ticket),{code:'HOST_KEY_CONFIRMATION_STALE'});
  confirmations.discard(host.id);
  reply(observation);
  await assert.rejects(inFlight,{code:'HOST_KEY_CONFIRMATION_STALE'});assert.equal(host.hostKey,'');
});
test('a private password change invalidates only its bound account',async t=>{
  const s=await fixture(t);
  const edit=(id,password)=>s.human('host.put',{host:{id,identities:[{id:'ops',user:'operator',authMode:'hostPassword',password}]}});
  await edit('a','a-private'); await edit('b','b-private');
  const first=await speak(s,'a',{approve:()=>true});const other=await speak(s,'b',{approve:()=>true});
  assert.equal(first.result.reused,false);
  await edit('a','a-replaced');assert.equal(s.snapshot().connections.length,1);
  assert.equal(s.grants.check('conversation',s.target('a','ops')).status,'ask');
  assert.equal((await speak(s,'b')).result.connectionId,other.result.connectionId);
});
test('approval routes, two target reuse, revoke and per-call policy gate',async t=>{
  const s=await fixture(t);
  const ask=speak(s,'a');
  const pending=s.snapshot().pending[0];assert.equal(pending.action.kind,'connect');assert.equal(s.snapshot().connections.length,0);
  await s.human('access.decide',{id:pending.id,allow:true});
  assert.equal((await ask).result.stdout,'hostname');
  const second=await speak(s,'b',{approve:()=>true});assert.equal(second.result.reused,false);
  assert.equal((await speak(s,'a')).result.reused,true);
  assert.equal(s.snapshot().connections.length,2);
  await s.human('access.revoke',{chatId:'conversation',hostId:'a',identityId:'ops'});
  assert.equal(s.snapshot().connections.length,1);
  await assert.rejects(speak(s,'a'));
  await s.human('policy.set',{scope:'global',rule:{allowEnabled:false,allow:[],deny:['hostname']}});
  await assert.rejects(speak(s,'b'),/黑名单/);
  assert.equal(s.snapshot().connections[0].calls,1);
});
test('empty and layered policies, exact approval, preserved custom shell command, no hidden catalog',async t=>{
  const s=await fixture(t),ctx={chatId:'inspection',approve:()=>true};
  const target={hostId:'a',identityId:'ops'},read='cat /etc/resolv.conf';
  const run=command=>s.ai(ctx,'run',{...target,command});
  const policy=(scope,allowEnabled,allow,deny)=>s.human('policy.set',{scope,rule:{allowEnabled,allow,deny}});
  assert.ok(!Object.hasOwn(s.snapshot(),'managedCommands'));
  await assert.rejects(s.ai(ctx,'commands',target),/未知/);
  await policy('host:a',true,[],[]);
  for(const text of [read,"printf 'a  b' | wc -c",'/opt/site/check --local'])assert.equal((await run(text)).result.stdout,text);
  for(const scope of ['global','env:default','host:a']){
    await policy(scope,false,[],['cat']);
    await assert.rejects(run(read),/黑名单/);
    await policy(scope,false,[],[]);
  }
  await policy('global',true,[read],[]);
  await assert.rejects(run('pwd'),/白名单/);
  await policy('env:default',true,[],[]);
  assert.equal((await run(read)).result.stdout,read);
});
test('a node grant cannot dispatch arbitrary commands; approvals bind exact command, chat, shell, account and input',async t=>{
  const s=await fixture(t),target={hostId:'a',identityId:'ops'},chatId='inspection';
  await s.human('access.mode',{hostId:'a',mode:'all'});
  const command="printf 'hello' | wc -c";
  const contexts=[];
  const confirmed=await s.ai({chatId,approve:details=>{contexts.push(details);return true;}},'run',{...target,command});
  assert.equal(confirmed.result.stdout,command);assert.equal(contexts.length,1);
  assert.deepEqual([contexts[0].kind,contexts[0].command,contexts[0].expectedUser],['run',command,'operator']);
  await assert.rejects(s.ai({chatId,approve:()=>false},'run',{...target,command,approved:true}),/未获准/);
  await assert.rejects(s.ai({chatId,approve:()=>{
    s.transport.rows[0].inputEpoch++;return true;
  }},'run',{...target,command}),/输入已改变/);
  const seen=[];
  const reply=await s.ai({chatId,consumeUserCommand:details=>{seen.push(details);return true;},approve:()=>assert.fail('extra approval')},'run',{...target,command});
  assert.equal(reply.result.stdout,command);
  assert.deepEqual(seen,[{chatId,...target,user:'operator',command}]);
  assert.equal(s.transport.rows[0].calls,2);
});
test('first use approves the node and a complete multi-line operation once; later commands require fresh consent',async t=>{
  const s=await fixture(t),target={hostId:'a',identityId:'ops'};
  const command="pwd\nprintf '%s\\n' 'a  b'";
  const prompts=[];
  const result=await s.ai({chatId:'sequence',approve:details=>{
    prompts.push([details.kind,details.command]);return true;
  }},'run',{...target,command});
  assert.deepEqual(prompts,[['connect','连接节点'],['run',command]]);
  assert.equal(result.result.stdout,command);
  await assert.rejects(s.ai({chatId:'sequence',approve:()=>false},'run',{...target,command:command+'\npwd'}),/未获准/);
  assert.equal(s.transport.rows[0].calls,1);
});
test('busy terminals time out or cancel without consuming approval or sending input',async t=>{
  const s=await fixture(t,{terminalReadyTimeoutMs:250});
  const target={hostId:'a',identityId:'ops'},chatId='waiting';
  await s.human('access.mode',{hostId:'a',mode:'all'});
  const {result:terminal}=await s.ai({chatId},'connect',target);
  const row=s.transport.getShared(terminal.id);
  row.terminalState='editing';
  let attempts=0;
  const ctx={chatId,consumeUserCommand:()=>{attempts++;return true;}};
  await assert.rejects(s.ai(ctx,'run',{...target,command:'pwd'}),/归还共享终端超时，命令未发送/);
  const controller=new AbortController();
  const waiting=s.ai({...ctx,signal:controller.signal},'run',{...target,command:'pwd'});
  setTimeout(()=>controller.abort(),25);
  await assert.rejects(waiting,{name:'AbortError'});
  row.terminalState='ready';
  await new Promise(resolve=>setTimeout(resolve,150));
  assert.equal(row.calls,0);assert.equal(attempts,0);
});
test('waits before authorizing; changed directory needs fresh confirmation and changed account fails',async t=>{
  const s=await fixture(t),target={hostId:'a',identityId:'ops'},chatId='waiting';
  await s.human('access.mode',{hostId:'a',mode:'all'});
  const {result:terminal}=await s.ai({chatId},'connect',target);
  const row=s.transport.getShared(terminal.id);
  Object.assign(row,{terminalState:'busy',cwd:'/tmp'});
  const receipt=[],confirmed=[];
  const ctx={chatId,consumeUserCommand:exact=>{receipt.push(exact);return true;},approve:details=>{confirmed.push(details);return true;}};
  const queued=s.ai(ctx,'run',{...target,command:'pwd'});
  await new Promise(resolve=>setTimeout(resolve,50));
  assert.equal(receipt.length,0);assert.equal(confirmed.length,0);assert.equal(row.calls,0);
  Object.assign(row,{terminalState:'ready',cwd:'/var',inputEpoch:row.inputEpoch+1});
  assert.equal((await queued).result.stdout,'pwd');
  assert.equal(receipt.length,1);assert.equal(confirmed.length,1);
  row.terminalState='editing';
  const next=s.ai(ctx,'run',{...target,command:'pwd'});
  setTimeout(()=>Object.assign(row,{terminalState:'ready',effectiveUser:'root',identityEpoch:row.identityEpoch+1}),25);
  await assert.rejects(next,/身份已改变/);
  assert.equal(row.calls,1);assert.equal(receipt.length,1);
});
test('a pending call may be cancelled, and later approval or another caller cannot resurrect it',async t=>{
  const s=await fixture(t), abort=new AbortController();
  const running=speak(s,'a',{signal:abort.signal});const req=s.snapshot().pending[0];
  const joined=speak(s,'a');
  assert.deepEqual(s.snapshot().pending.map(r=>r.id),[req.id]);
  const settled=Promise.all([assert.rejects(running),assert.rejects(joined,/未获|失效/)]);
  abort.abort();await settled;assert.equal(s.snapshot().pending.length,0);
  assert.equal((await s.human('access.decide',{id:req.id,allow:true})).status,'closed');
  assert.equal(s.snapshot().connections.length,0);assert.equal(s.grants.check('conversation',s.target('a','ops')).status,'ask');
});
test('editing a pin retires the pending request; restarting cannot accidentally run it',async t=>{
  const s=await fixture(t);const operation=speak(s,'a');
  await s.human('host.trust',{hostId:'a',hostKey:'SHA256:'+'B'.repeat(42)+'A'});
  await assert.rejects(operation);assert.equal(s.snapshot().pending.length,0);
  assert.throws(()=>new EnvironmentService({directory:s.directory,transport:new TestTransport()}),/同一数据目录/);
});
test('a reachable console requires its local owner password, session cookie and same-origin writes',async t=>{
  const s=await fixture(t),web=await startConsole({service:s,port:0});t.after(()=>web.close());
  const {url}=web;const headers={'Origin':url,'Content-Type':'application/json','X-DSH-Console':'1'};
  const post=(path,opts)=>fetch(url+path,{method:'POST',redirect:'manual',...opts});
  const body=JSON.stringify({op:'snapshot',args:{}});
  assert.equal((await post('/api',{headers,body})).status,401);
  const code=(await readFile(web.accessFile,'utf8')).trim().split('\n').pop();
  if (process.platform!=='win32') assert.equal((await stat(web.accessFile)).mode&0o777,0o600);
  const l=await post('/login',{headers:{Origin:url,'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({code})});
  assert.equal(l.status,303);const cookie=l.headers.get('set-cookie').split(';')[0];
  assert.equal((await post('/api',{headers:{...headers,Origin:'https://invalid.example',Cookie:cookie},body})).status,403);
  assert.equal((await post('/api',{headers:{...headers,Cookie:cookie},body})).status,200);
  const leak=await (await post('/api',{headers:{...headers,Cookie:cookie},body})).text();
  assert.ok(!leak.includes('fixture-only'));
  assert.ok(!(await (await fetch(url+'/')).text()).includes(code));
});

test('one owner decision covers the node, its configured operations and optional verified root across turns',async t=>{
  const s=await fixture(t),target={hostId:'a',identityId:'ops'},chatId='net-chat',prompts=[];
  await s.human('host.put',{host:{id:'a',elevation:{user:'root',command:'sudo su'}}});
  const ctx={chatId,approve(details){
    prompts.push(details);
    if(details.kind==='connect')return {allow:true,scope:'configured-commands',includeRoot:true};
    return false;
  }};
  const first=await s.ai(ctx,'run',{...target,command:'cat /etc/resolv.conf'});
  assert.equal(first.session.connectionState,'new');
  assert.match(first.result.stdout,/\/usr\/bin\/cat/);
  const next=await s.ai(ctx,'run',{...target,command:'ip route show'});
  assert.equal(next.session.connectionState,'reused');
  assert.equal(next.session.connectionId,first.session.connectionId);
  const tx=s.transport;
  tx.openElevation=async (id,_target,profile,_size,options)=>{
    options.verify();assert.equal(profile.command,'sudo su');
    Object.assign(tx.getShared(id),{effectiveUid:0,effectiveUser:'root',identityEpoch:2});
  };
  tx.elevationResult=()=>({effectiveUid:0,effectiveUser:'root'});
  tx.verifyRootReady=()=>true;
  const setupCalls=[];
  const run=tx.runShared.bind(tx);
  tx.runShared=(id,command,options)=>{
    setupCalls.push({id,command,options});
    return run(id,command,options);
  };
  const elevated=await s.ai(ctx,'switch_root',target);
  assert.equal(elevated.result.tmoutDisabled,true);
  assert.equal(setupCalls[0].id,first.session.connectionId);
  assert.equal(setupCalls[0].options.expectedUser,'root');
  assert.equal(setupCalls[0].options.identityEpoch,2);
  assert.match(setupCalls[0].command,/TMOUT=0/);
  assert.equal(elevated.user,'root');
  assert.equal((await s.ai(ctx,'switch_root',target)).result.alreadyRoot,true);
  assert.equal(setupCalls.length,1);
  await s.ai(ctx,'run',{...target,command:'id -u'});
  assert.deepEqual(prompts.map(p=>p.kind),['connect']);
  assert.equal(prompts[0].scopeOffer.rootCommand,'sudo su');
  assert.deepEqual(s.snapshot().grants.find(g=>g.chatId===chatId).taskScope,{kind:'configured-commands',includeRoot:true});

  await assert.rejects(s.ai(ctx,'run',{...target,command:'hostname changed'}));
  assert.deepEqual(prompts.map(p=>p.kind),['connect','run']);
  await s.human('policy.set',{scope:'host:a',rule:{allowEnabled:false,deny:['/usr/bin/cat']}});
  await assert.rejects(s.ai(ctx,'run',{...target,command:'cat /etc/resolv.conf'}),/黑名单/);
  assert.equal(prompts.length,2);
  await s.human('access.revokeScope',{chatId,...target});
  assert.equal(s.grants.check(chatId,s.target('a','ops')).status,'allowed');
  await assert.rejects(s.ai(ctx,'run',{...target,command:'pwd'}));
  assert.equal(prompts.at(-1).kind,'run');
});

test('an unapproved root scope or another identity cannot inherit login exemption consent',async t=>{
  const s=await fixture(t),target={hostId:'a',identityId:'ops'},chatId='narrow';
  await s.human('host.put',{host:{id:'a',elevation:{user:'root',command:'sudo su'}}});
  const prompts=[];
  const ctx={chatId,approve(req){
    prompts.push(req.kind);
    return req.kind==='connect'?{allow:true,scope:'configured-commands',includeRoot:false}:false;
  }};
  await s.ai(ctx,'connect',target);
  await s.ai(ctx,'run',{...target,command:'pwd'});
  await assert.rejects(s.ai(ctx,'switch_root',target));
  assert.deepEqual(prompts,['connect','elevate']);
  Object.assign(s.transport.rows[0],{effectiveUser:'root',effectiveUid:0,identityEpoch:2});
  const blocked=await s.ai(ctx,'run',{...target,command:'pwd'});
  assert.equal(blocked.result.status,'context_changed');
  assert.equal(blocked.result.commandSent,false);
  await s.ai(ctx,'connect',target);
  await assert.rejects(s.ai(ctx,'run',{...target,command:'pwd'}));
  assert.deepEqual(prompts,['connect','elevate','run']);
});

test('rebuilding a remembered terminal cannot deliver a pending operation to a new login session',async t=>{
  const s=await fixture(t),target={hostId:'a',identityId:'ops'},ctx={chatId:'stale-root',approve:()=>true};
  const tx=s.transport;
  await s.ai(ctx,'connect',target);
  Object.assign(tx.rows[0],{id:'original-root',effectiveUser:'root',effectiveUid:0,identityEpoch:2});
  await s.ai(ctx,'connect',target);
  await s.human('connection.release',{...target,chatId:ctx.chatId});
  const answer=await s.ai(ctx,'run',{...target,command:'id -u'});
  assert.equal(answer.session.connectionState,'rebuilt');
  assert.equal(answer.session.effectiveUser,'operator');
  assert.equal(answer.result.commandSent,false);
  assert.equal(tx.rows[0].calls,0);
  assert.equal((await s.ai(ctx,'run',{...target,command:'id -u'})).result.commandSent,false);
  await s.ai(ctx,'connect',target);
  assert.equal((await s.ai(ctx,'run',{...target,command:'id -u'})).result.exitCode,0);
});

test('submitted rules and resolved executables veto an entire compound before review or any write',async t=>{
  const s=await fixture(t),target={hostId:'a',identityId:'ops'},prompts=[];
  const ctx={chatId:'compound-policy',approve:details=>{
    prompts.push(details);
    return details.kind==='connect'?{allow:true,scope:'configured-commands',includeRoot:false}:false;
  }};
  await s.ai(ctx,'connect',target);
  const run=command=>s.ai(ctx,'run',{...target,command});
  const set=(scope,allow,deny)=>s.human('policy.set',{scope,rule:{allowEnabled:true,allow,deny}});
  const calls=()=>s.transport.rows[0].calls;
  await set('global',['pwd','df -h','hostname'],[]);
  assert.equal((await run('pwd && df -h | hostname')).result.exitCode,0);
  assert.equal(calls(),1);
  await set('host:a',['pwd','df -h'],[]);
  await assert.rejects(run('pwd || hostname'),/主机.*白名单/);
  assert.equal(calls(),1);
  await set('host:a',[],[]);
  await set('env:default',[],['/bin/pwd && /bin/df -h']);
  await assert.rejects(run('hostname; pwd && df -h'),/环境.*黑名单/);
  await set('env:default',[],['/bin/pwd && df -h']);
  await assert.rejects(run('hostname; pwd && df -h'),/环境.*黑名单/);
  assert.equal(calls(),1);
  assert.equal((await run('hostname; pwd || df -h')).result.exitCode,0);
  assert.equal(calls(),2);
  await set('env:default',[],['/bin/pwd; /bin/df -h']);
  await assert.rejects(run('hostname; pwd\ndf -h'),/环境.*黑名单/);
  await set('env:default',[],[]);
  await set('global',[],['/bin/df -h']);
  await assert.rejects(run('pwd || df -h'),/全局.*黑名单/);
  await set('global',[],['df -h']);
  await assert.rejects(run('pwd; site-check; df -h'),/全局.*黑名单/);
  assert.equal(calls(),2);
  assert.deepEqual(prompts.map(p=>p.kind),['connect']);
  await assert.rejects(run('pwd; site-check'));
  assert.equal(prompts.at(-1).kind,'run');
  assert.equal(prompts.at(-1).command,'pwd; site-check');
  assert.equal(calls(),2);
});

test('a held configured dispatch rechecks compound executable deny rules before writing',async t=>{
  const s=await fixture(t),target={hostId:'a',identityId:'ops'},ctx={chatId:'race',approve:d=>{
    assert.equal(d.kind,'connect');return {allow:true,scope:'configured-commands',includeRoot:false};
  }};
  await s.ai(ctx,'connect',target);
  let proceed,entered,dispatched=0;
  const enteredPromise=new Promise(resolve=>{entered=resolve;});
  s.transport.runShared=async(_id,_command,options)=>{
    assert.equal(options.displayCommand,'pwd && cat /etc/resolv.conf');
    entered();
    await new Promise(resolve=>{proceed=resolve;});
    options.verify();
    dispatched++;
  };
  const held=s.ai(ctx,'run',{...target,command:'pwd && cat /etc/resolv.conf'});
  await enteredPromise;
  await s.human('policy.set',{scope:'host:a',rule:{allowEnabled:false,deny:['/bin/pwd && /usr/bin/cat']}});
  proceed();
  await assert.rejects(held,/黑名单/);
  assert.equal(dispatched,0);
});

test('concurrent attempts for an existing root switch return its progress without a second approval or command',async t=>{
  const s=await fixture(t),target={hostId:'a',identityId:'ops'},chatId='root-progress';
  await s.human('host.put',{host:{id:'a',elevation:{user:'root',command:'sudo su'}}});
  await s.human('access.mode',{hostId:'a',mode:'all'});
  let enter,decide;
  const arrived=new Promise(resolve=>{enter=resolve;});
  const ctx={chatId,approve:d=>{
    assert.equal(d.kind,'elevate');
    enter();
    return new Promise(resolve=>{decide=resolve;});
  }};
  const first=s.ai(ctx,'switch_root',target);
  await arrived;
  const second=await s.ai(ctx,'switch_root',target);
  assert.equal(second.result.status,'switching');
  assert.equal(second.result.commandSent,false);
  decide(false);
  await assert.rejects(first,/未获准/);
});

test('rotating a separate target credential ends reusable root authority but preserves the existing login scope',async t=>{
  const s=await fixture(t),target={hostId:'a',identityId:'ops'},chatId='rotation';
  await s.human('credential.put',{credential:{id:'root-key',name:'root login',type:'password',password:'disposable-a'}});
  await s.human('host.put',{host:{id:'a',identities:[
    {id:'ops',user:'operator',credentialId:'cred'},{id:'admin',user:'root',credentialId:'root-key'}
  ],elevation:{user:'root',command:'su - root',passwordSource:'target',waitFor:'assword'}}});
  const prompts=[],ctx={chatId,approve:d=>{
    prompts.push(d.kind);
    return d.kind==='connect'?{allow:true,scope:'configured-commands',includeRoot:true}:false;
  }};
  await s.ai(ctx,'connect',target);
  const find=()=>s.snapshot().grants.find(g=>g.chatId===chatId && g.identityId==='ops').taskScope;
  assert.equal(find().includeRoot,true);
  await s.human('credential.put',{credential:{id:'root-key',name:'root login',type:'password',password:'disposable-b'}});
  assert.deepEqual(find(),{kind:'configured-commands',includeRoot:false});
  await s.ai(ctx,'run',{...target,command:'ip route'});
  await assert.rejects(s.ai(ctx,'switch_root',target));
  assert.deepEqual(prompts,['connect','elevate']);
});


function attachWorkspaces(s) {
  const workspaces=[{id:'one',name:'One',sessionIds:['first','observer']},{id:'two',name:'Two',sessionIds:['second']}];
  const gate=new WorkspaceGate({list:()=>workspaces,archivedSessionIds:[]},s.directory);
  bindWorkspaceAdmin(s,gate);
  s.syncWorkspaceChats(gate.memberships());
  return {workspaces,gate};
}
const firstWorkspace={chatId:'first',workspaceId:'one'};
const secondWorkspace={chatId:'second',workspaceId:'two'};
const bind=(s,envId,workspaceId)=>s.human('workspace.bind',{envId,workspaceId});
const unbind=(s,envId,workspaceId)=>s.human('workspace.unbind',{envId,workspaceId});
const login=hostId=>({hostId,identityId:'ops'});

test('inventory totals, search, target selection, and errors are scoped to the trusted workspace',async t=>{
  const s=await fixture(t);
  attachWorkspaces(s);
  for(const id of ['empty','private'])await s.human('environment.put',{environment:{id,name:id}});
  await s.human('host.put',{host:{id:'b',envId:'private',name:'hidden-node'}});
  await bind(s,'default','one');await bind(s,'default','two');await bind(s,'empty','one');await bind(s,'private','two');
  const page=await s.ai(firstWorkspace,'inventory',{});
  assert.equal(page.hostCount,1);assert.equal(page.environmentCount,2);assert.equal(page.nextCursor,null);
  assert.deepEqual(page.environments.map(e=>e.id),['default','empty']);
  assert.deepEqual(page.hosts.map(h=>h.hostId),['a']);
  assert.equal((await s.ai(firstWorkspace,'inventory',{query:'hidden-node'})).hostCount,0);
  assert.deepEqual(await s.ai(firstWorkspace,'inventory',{cursor:'25'}),{environments:[],hosts:[],environmentCount:2,hostCount:1,nextCursor:null});
  assert.deepEqual((await s.ai(secondWorkspace,'targets',{})).map(t=>t.hostId),['a','b']);
  assert.deepEqual((await s.ai(firstWorkspace,'targets',{})).map(t=>t.hostId),['a']);
  for(const envId of ['private','nonexistent'])await assert.rejects(s.ai(firstWorkspace,'inventory',{envId}),/工作区中不存在该环境/);
  for(const op of ['connect','run','switch_root','shortcuts','policy','files.list','files.read','files.write']){
    for(const hostId of ['b','unknown'])await assert.rejects(s.ai(firstWorkspace,op,{...login(hostId),command:'pwd',path:'summary.txt'}),{message:'指定的节点或登录身份不存在'});
  }
  await assert.rejects(s.ai({...firstWorkspace,workspaceId:'two'},'inventory',{}),/未获分配/);
  assert.equal(s.snapshot().pending.length,0);
  assert.equal(s.snapshot().hosts.length,2);
  await unbind(s,'default','one');await unbind(s,'empty','one');
  assert.deepEqual(await s.ai(firstWorkspace,'inventory',{}),{environments:[],hosts:[],environmentCount:0,hostCount:0,nextCursor:null});
});

test('removing a binding cancels only its approvals, sessions and scopes; explicit blocks survive rebinding',async t=>{
  const s=await fixture(t);
  attachWorkspaces(s);
  await s.human('environment.put',{environment:{id:'other',name:'Other'}});
  await s.human('host.put',{host:{id:'b',envId:'other'}});
  await bind(s,'default','one');await bind(s,'default','two');await bind(s,'other','one');
  const withScope=c=>({...c,approve:()=>({allow:true,scope:'configured-commands',includeRoot:false})});
  for(const [ctx,id] of [[firstWorkspace,'a'],[secondWorkspace,'a'],[firstWorkspace,'b']])await s.ai(withScope(ctx),'connect',login(id));
  await s.human('access.revoke',{chatId:'observer',...login('a')});
  await s.human('access.mode',{hostId:'a',mode:'all'});
  const personal=[{id:'manual',hostId:'a',identityId:'ops',state:'open'}];
  s.transport.listHuman=()=>personal;
  let lateDecision;
  const pending=s.ai({...firstWorkspace,approve:()=>new Promise(resolve=>{lateDecision=resolve;})},'run',{...login('a'),command:'printf example'});
  const cancelled=assert.rejects(pending);
  await new Promise(resolve=>setImmediate(resolve));
  const receipt=s.snapshot().pending[0];
  assert.equal(receipt.chatId,'first');
  await unbind(s,'default','one');
  assert.equal(s.grants.getRequest(receipt.id).status,'cancelled');
  assert.deepEqual(s.snapshot().connections.map(c=>[c.chatId,c.hostId]),[['second','a'],['first','b']]);
  assert.deepEqual(s.snapshot().terminals,personal);
  assert.deepEqual(s.snapshot().grants.map(g=>[g.chatId,g.hostId]),[['second','a'],['first','b']]);
  assert.deepEqual(s.snapshot().exceptions,[]);
  await assert.rejects(s.human('access.restore',{chatId:'observer',...login('a')}),/不存在/);
  await cancelled;
  await bind(s,'default','one');
  lateDecision(true);
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(s.grants.getRequest(receipt.id).status,'cancelled');
  assert.equal(s.grants.lastTerminal('first',s.target('a','ops')),null);
  assert.equal(s.grants.hasTaskScope('first',s.target('a','ops'),s.scopeOffer(s.target('a','ops'))),false);
  assert.equal(s.grants.hasTaskScope('second',s.target('a','ops'),s.scopeOffer(s.target('a','ops'))),true);
  await s.human('access.mode',{hostId:'a',mode:'ask'});
  assert.equal(s.grants.check('first',s.target('a','ops')).status,'ask');
  assert.equal(s.grants.check('observer',s.target('a','ops')).status,'denied');
  assert.equal(s.grants.check('second',s.target('a','ops')).status,'allowed');
});

test('late command and file data are withheld if their binding was removed even if it is already back',async t=>{
  const s=await fixture(t);
  attachWorkspaces(s);
  await bind(s,'default','one');
  await s.human('access.mode',{hostId:'a',mode:'all'});
  for(const [op,remoteError] of [['run',false],['files.read',false],['files.read',true]]){
    const started=Promise.withResolvers(),completion=Promise.withResolvers();
    const delivered=()=>{started.resolve();return completion.promise;};
    s.transport.runShared=delivered;
    s.transport.filesForTarget=delivered;
    const call=s.ai({...firstWorkspace,consumeUserCommand:()=>true},op,{...login('a'),command:'pwd',path:'state.txt'});
    const blocked=assert.rejects(call,/取消/);
    await started.promise;
    await unbind(s,'default','one');await bind(s,'default','one');
    if(remoteError)completion.reject(new Error('old connection diagnostics'));
    else completion.resolve({stdout:'old connection data'});
    await blocked;
  }
});

test('a moved conversation cannot carry prior grants through restart even if the same environment is bound in both workspaces',async t=>{
  const initial=await fixture(t);
  attachWorkspaces(initial);
  await bind(initial,'default','one');await bind(initial,'default','two');
  await initial.ai({...firstWorkspace,approve:()=>true},'connect',login('a'));
  await initial.human('access.mode',{hostId:'b',mode:'all'});
  await initial.human('access.revoke',{chatId:'first',...login('b')});
  await initial.close();
  const resumed=new EnvironmentService({directory:initial.directory,transport:new TestTransport()});
  t.after(()=>resumed.close());
  const {workspaces}=attachWorkspaces(resumed);
  assert.equal(resumed.grants.check('first',resumed.target('a','ops')).status,'allowed');
  workspaces[0].sessionIds=['observer'];
  workspaces[1].sessionIds.push('first');
  const moved={chatId:'first',workspaceId:'two'};
  await assert.rejects(resumed.ai(firstWorkspace,'connect',login('a')),/未获分配/);
  const movedTargets=await resumed.ai(moved,'targets',{});
  assert.equal(movedTargets.find(t=>t.hostId==='a').access,'ask');
  assert.equal(movedTargets.find(t=>t.hostId==='b').access,'denied');
  assert.equal(resumed.grants.lastTerminal('first',resumed.target('a','ops')),null);
  await resumed.ai({...moved,approve:()=>true},'connect',login('a'));
  await resumed.human('environment.put',{environment:{id:'only-one',name:'Only one'}});
  await bind(resumed,'only-one','one');
  await resumed.human('host.put',{host:{id:'a',envId:'only-one'}});
  assert.deepEqual(resumed.snapshot().connections,[]);
  await assert.rejects(resumed.ai(moved,'connect',login('a')),/不存在/);
  await bind(resumed,'only-one','two');
  assert.equal((await resumed.ai(moved,'targets',{})).find(t=>t.hostId==='a').access,'ask');
});

test('a refused second service never initializes or migrates the catalog until it owns the data directory',async t=>{
  const directory=await mkdtemp(join(tmpdir(),'dsh-lock-first-'));
  t.after(()=>rm(directory,{recursive:true,force:true}));
  const lock=new DatabaseSync(join(directory,'runtime-lock.sqlite'));
  try{
    lock.exec('BEGIN EXCLUSIVE; CREATE TABLE IF NOT EXISTS singleton(id INTEGER)');
    assert.throws(()=>new EnvironmentService({directory,transport:new TestTransport()}),/同一数据目录/);
    await assert.rejects(stat(join(directory,'environment.sqlite')),{code:'ENOENT'});
    await assert.rejects(stat(join(directory,'grants.sqlite')),{code:'ENOENT'});
  }finally{lock.close();}
  const service=new EnvironmentService({directory,transport:new TestTransport()});
  await service.close();
});

test('one file-based grant covers changing reads, obeys the blacklist and excludes a switched root',async t=>{
  const s=await fixture(t),target={hostId:'a',identityId:'ops'},chatId='status',requests=[];
  await s.human('host.put',{host:{id:'a',elevation:{user:'root',command:'sudo su'}}});
  const ctx={chatId,approve(d){requests.push(d);return d.kind==='connect'?{allow:true,scope:'configured-commands',includeRoot:false}:false;}};
  for(const command of ['pwd','df -h','free -m','uptime','cat /etc/os-release']){
    const response=await s.ai(ctx,'run',{...target,command});assert.equal(response.result.exitCode,0);
  }
  assert.deepEqual(requests.map(d=>d.kind),['connect']);
  assert.equal(requests[0].scopeOffer.kind,'configured-commands');
  assert.equal(s.snapshot().grants.find(g=>g.chatId===chatId).taskScope.kind,'configured-commands');
  await s.human('policy.set',{scope:'host:a',rule:{deny:['/usr/bin/free'],allowEnabled:false}});
  await assert.rejects(s.ai(ctx,'run',{...target,command:'free -m'}),/黑名单/);
  await assert.rejects(s.ai(ctx,'switch_root',target));
  Object.assign(s.transport.rows[0],{effectiveUser:'root',effectiveUid:0,identityEpoch:2});
  const changed=await s.ai(ctx,'run',{...target,command:'uptime'});
  assert.equal(changed.result.status,'context_changed');
  await s.ai(ctx,'connect',target);
  await assert.rejects(s.ai(ctx,'run',{...target,command:'uptime'}));
  assert.deepEqual(requests.map(d=>d.kind),['connect','elevate','run']);
});

test('administrator file edits change the next run, including fallback for empty, invalid and deleted files',async t=>{
  const s=await fixture(t), target={hostId:'a',identityId:'ops'}, prompts=[];
  const initial=s.snapshot().approvalExemptions;
  assert.equal(initial.status,'active');
  assert.equal(initial.path,join(s.directory,'approval-exemptions.sudoers'));
  const ctx={chatId:'file-edits',approve(d){
    prompts.push(d);
    return d.scopeOffer?{allow:true,scope:'configured-commands',includeRoot:false}:true;
  }};
  const run=command=>s.ai(ctx,'run',{...target,command});
  await run('df -h');
  assert.deepEqual(prompts.map(d=>d.kind),['connect']);
  await writeFile(initial.path,'/usr/bin/id -u\n');
  assert.equal(s.snapshot().grants.find(g=>g.chatId===ctx.chatId).taskScope,null);
  await run('df -h');
  assert.equal(prompts.at(-1).scopeOffer,undefined);
  await run('id -u');
  assert.equal(prompts.at(-1).scopeOffer.policyRevision,s.snapshot().approvalExemptions.revision);
  await run('id -u');
  assert.deepEqual(prompts.map(d=>d.kind),['connect','run','run']);
  const granted = s.snapshot().audit.find(item=>item.event==='scope.granted');
  assert.equal(granted.details.policyRevision,s.snapshot().approvalExemptions.revision);
  for(const [contents,status] of [['# 已清空\n','empty'],['all\n','invalid'],[null,'missing']]){
    if(contents===null)await unlink(initial.path);else await writeFile(initial.path,contents);
    assert.equal(s.snapshot().approvalExemptions.status,status);
    const before=prompts.length;
    await run('id -u');
    assert.equal(prompts.length,before+1);
    assert.equal(prompts.at(-1).scopeOffer,undefined);
  }
  await s.close();
  const restarted=new EnvironmentService({directory:s.directory,transport:new TestTransport()});
  try {
    assert.equal(restarted.snapshot().approvalExemptions.status,'missing');
    assert.equal(restarted.grants.check(ctx.chatId,restarted.target('a','ops')).status,'allowed');
  }finally{await restarted.close();}
});

test('a pre-provisioned file wins on first startup and a delayed grant cannot activate a changed file',async t=>{
  const s=await fixture(t,{initialExemptions:'/usr/bin/id -u\n'});
  const file=join(s.directory,'approval-exemptions.sudoers');
  assert.equal(await readFile(file,'utf8'),'/usr/bin/id -u\n');
  const chatId='late-choice',target={hostId:'a',identityId:'ops'};
  const pending=s.ai({chatId},'connect',target);
  const rejected=assert.rejects(pending,/未获准|失效/);
  const previous=s.snapshot().pending[0];
  await writeFile(file,'/usr/bin/pwd ""\n');
  assert.equal(s.snapshot().pending[0].action.scopeOffer,undefined);
  await assert.rejects(s.human('access.decide',{id:previous.id,allow:true,scope:'configured-commands',includeRoot:false}),/免审批配置已改变/);
  await rejected;
  assert.equal(s.grants.check(chatId,s.target('a','ops')).status,'ask');
});

test('a dispatcher holding a configured command rechecks the file just before sending',async t=>{
  const s=await fixture(t), target={hostId:'a',identityId:'ops'};
  const ctx={chatId:'held-file',approve:()=>({allow:true,scope:'configured-commands',includeRoot:false})};
  await s.ai(ctx,'connect',target);
  const file=s.snapshot().approvalExemptions.path;
  let writes=0;
  s.transport.runShared=async(_id,_cmd,options)=>{
    await writeFile(file,'# no exemptions\n');
    options.verify();
    writes++;
  };
  await assert.rejects(s.ai(ctx,'run',{...target,command:'id -u'}),/范围.*变更/);
  assert.equal(writes,0);
});

test('mandatory human review overrides existing scoped consent; rules inherit across scopes',async t=>{
  const s=await fixture(t),target={hostId:'a',identityId:'ops'},prompts=[];
  const ctx={chatId:'force-approval',approve(d){
    prompts.push(d);
    return d.kind==='connect'?{allow:true,scope:'configured-commands',includeRoot:false}:true;
  }};
  await s.ai(ctx,'run',{...target,command:'pwd'});
  assert.deepEqual(prompts.map(d=>d.kind),['connect']);
  await s.human('policy.set',{scope:'env:default',rule:{allowEnabled:false,deny:[],requireApproval:['pwd']}});
  await s.ai(ctx,'run',{...target,command:'pwd; uptime'});
  assert.match(prompts.at(-1).approvalReason,/环境.*强制审批/);
  assert.equal(prompts.at(-1).scopeOffer,undefined);
  await s.ai(ctx,'run',{...target,command:'uptime'});
  assert.equal(prompts.length,2);
  await s.human('policy.set',{scope:'global',rule:{allowEnabled:false,deny:[],forceAllApproval:true}});
  await s.ai(ctx,'run',{...target,command:'uptime'});
  assert.equal(prompts.at(-1).approvalReason,'全量人工审批');
});

test('optional isolated risk assessment never creates a new command authorization',async t=>{
  const s=await fixture(t),target={hostId:'a',identityId:'ops'},reviews=[],prompts=[];
  let risk='low';
  const ctx={chatId:'risk-review',reviewRisk(details){
    reviews.push(details);return {level:risk,reason:'测试风险评估'};
  },approve(d){prompts.push(d);return d.kind==='connect'?{allow:true,scope:'configured-commands',includeRoot:false}:true;}};
  await s.ai(ctx,'run',{...target,command:'pwd'});
  assert.equal(reviews.length,0);
  await s.human('policy.set',{scope:'global',rule:{allowEnabled:false,deny:[],aiReviewEnabled:true}});
  await s.ai(ctx,'run',{...target,command:'pwd',purpose:'查看当前目录'});
  assert.equal(reviews[0].purpose,'查看当前目录');
  assert.equal(prompts.length,1);
  // A low assessment for a command outside the existing grant cannot approve it.
  await s.ai(ctx,'run',{...target,command:'printf hello',purpose:'打印文本'});
  assert.equal(prompts.at(-1).riskReview.level,'low');
  assert.equal(prompts.at(-1).scopeOffer,undefined);
  risk='high';
  await s.ai(ctx,'run',{...target,command:'pwd'});
  assert.equal(prompts.at(-1).riskReview.level,'high');
  assert.equal(prompts.at(-1).scopeOffer,undefined);
  await s.ai({...ctx,reviewRisk:undefined},'run',{...target,command:'pwd'});
  assert.equal(prompts.at(-1).riskReview.level,'unknown');
  assert(s.snapshot().audit.some(row=>row.event==='AI 命令风险评估'));
});

test('an ALL entry turns the exemption into full-scope AI approval while lists still decide',async t=>{
  const s=await fixture(t,{initialExemptions:'ALL\n'}),target={hostId:'a',identityId:'ops'};
  const sent=[],prompts=[],reviews=[];
  let risk='low';
  assert.equal(s.snapshot().approvalExemptions.all,true);
  s.transport.runShared=async(id,command,{verify})=>{
    verify();sent.push(command);
    return {connectionId:id,reused:sent.length>1,stdout:command,exitCode:0};
  };
  const ctx={chatId:'all-commands',approve(d){
    prompts.push(d);
    // 首次连接授予「按配置免审」，之后只有模型判定高风险或无法核对时才需要人工确认。
    return d.kind==='connect'?{allow:true,scope:'configured-commands',includeRoot:false}:false;
  },reviewRisk(details){reviews.push(details);return {level:risk,reason:'测试风险评估'};}};
  await s.human('policy.set',{scope:'global',rule:{allowEnabled:false,deny:[],aiReviewEnabled:true}});
  for(const command of ['pwd','ls -la /tmp','df -h | sort','/usr/bin/rm -rf /tmp/scratch']){
    const response=await s.ai(ctx,'run',{...target,command,purpose:'例行巡检'});
    assert.equal(response.result.stdout,command);
  }
  // 全部命令按原文执行，只有首次连接需要审批，每条命令都经过独立评估。
  assert.deepEqual(sent,['pwd','ls -la /tmp','df -h | sort','/usr/bin/rm -rf /tmp/scratch']);
  assert.deepEqual(prompts.map(d=>d.kind),['connect']);
  assert.equal(reviews.length,4);
  assert.equal(reviews[0].purpose,'例行巡检');
  // 高风险仍然转人工，绝不因为写了 ALL 直接执行。
  risk='high';
  await assert.rejects(s.ai(ctx,'run',{...target,command:'systemctl restart app-a'}));
  assert.equal(prompts.at(-1).kind,'run');
  assert.equal(prompts.at(-1).riskReview.level,'high');
  assert.equal(sent.length,4);
  // 黑名单优先：整条免审也不能绕过。
  risk='low';
  await s.human('policy.set',{scope:'global',rule:{allowEnabled:false,deny:['rm -rf'],aiReviewEnabled:true}});
  await assert.rejects(s.ai(ctx,'run',{...target,command:'rm -rf /tmp/scratch'}),/黑名单/);
  assert.equal(sent.length,4);
  // 黑名单激活时，无法静态核对的行因无法确认安全而被保守拒绝。
  await assert.rejects(s.ai(ctx,'run',{...target,command:'printf %s "$(id -u)"'}),/无法静态核对/);
  assert.equal(sent.length,4);
  // 清空黑名单后，不限参数的 ALL 覆盖该整行并照常走独立 AI 风险评估。
  await s.human('policy.set',{scope:'global',rule:{allowEnabled:false,deny:[],aiReviewEnabled:true}});
  const dynamic=await s.ai(ctx,'run',{...target,command:'printf %s "$(id -u)"'});
  assert.equal(dynamic.result.stdout,'printf %s "$(id -u)"');
  assert.equal(sent.length,5);
  assert.equal(reviews.length,6);
  assert(s.snapshot().audit.some(row=>row.event==='AI 命令风险评估'));
});
test('an unrestricted ALL also covers redirections, heredocs and substitutions while lists still decide',async t=>{
  const s=await fixture(t,{initialExemptions:'ALL\n'}),target={hostId:'a',identityId:'ops'},sent=[],prompts=[];
  s.transport.runShared=async(id,command,{verify})=>{
    verify();sent.push(command);
    return {connectionId:id,reused:sent.length>1,stdout:command,exitCode:0};
  };
  const ctx={chatId:'unchecked',approve(d){
    prompts.push(d);
    return d.scopeOffer?{allow:true,scope:'configured-commands',includeRoot:false}:d.kind==='connect';
  }};
  await s.ai(ctx,'connect',target);
  const heredoc="python3 - <<'PY'\nprint(1)\nPY";
  for(const command of ['ls -la /tmp 2>/dev/null && df -h 2>&1 | head -3',heredoc,'ips=$(grep -o "[0-9.]*" /tmp/x); echo $ips']){
    const response=await s.ai(ctx,'run',{...target,command});
    assert.equal(response.result.stdout,command);
  }
  // 无法静态核对的整行同样免审，并按原文发送。
  assert.deepEqual(sent,['ls -la /tmp 2>/dev/null && df -h 2>&1 | head -3',heredoc,'ips=$(grep -o "[0-9.]*" /tmp/x); echo $ips']);
  assert.deepEqual(prompts.map(d=>d.kind),['connect']);
  assert(s.snapshot().audit.some(row=>row.details?.uncheckedCommand===true));
  // 黑名单仍然逐条核对：能静态核对的按前缀拦截，无法核对的整行保守拒绝。
  await s.human('policy.set',{scope:'global',rule:{allowEnabled:false,deny:['rm -rf'],requireApproval:[]}});
  await assert.rejects(s.ai(ctx,'run',{...target,command:'ls /tmp 2>/dev/null && rm -rf /tmp/x'}),/黑名单/);
  await assert.rejects(s.ai(ctx,'run',{...target,command:heredoc}),/无法静态核对/);
  assert.equal(sent.length,3);
  // 规则文件带排除条目时覆盖仍在；整行出现被排除的程序名就回到人工确认。
  await s.human('policy.set',{scope:'global',rule:{allowEnabled:false,deny:[],requireApproval:[]}});
  await writeFile(s.snapshot().approvalExemptions.path,'ALL\n!/usr/bin/rm\n');
  await s.ai(ctx,'run',{...target,command:'ls -la /tmp 2>/dev/null'});
  assert.equal(prompts.at(-1).kind,'run');
  assert.equal(sent.length,4);
  await s.ai(ctx,'run',{...target,command:'echo ok 2>/dev/null'});
  assert.equal(sent.length,5);
  await assert.rejects(s.ai(ctx,'run',{...target,command:'ls /tmp 2>/dev/null && rm -rf /tmp/x'}));
  assert.equal(prompts.at(-1).kind,'run');
  assert.equal(sent.length,5);
});
test('an ALL entry skips free-text terminal replies only with task scope while enforcing AI review, root scope and forced approval',async t=>{
  const s=await fixture(t,{initialExemptions:'ALL\n'}),sent=[];
  const target=s.target('a','ops'),prompts=[],reviews=[];
  let run,row;
  const freshRun=(effectiveUser='operator')=>{
    const owner={mode:'isolated',chatId:'reply-chat',workspaceId:undefined,hostId:'a',identityId:'ops',signature:target.signature,
      command:"python3 - <<'PY'"};
    run=new TextRun(owner);
    run.started=true;run.inputPath='/tmp/fake-input';run.submitted();
    run.output(Buffer.from('[root@host ~]# '));
    row={id:'C1',state:'open',sharedShell:{identityEpoch:run.owner.identityEpoch=1,effectiveUser:run.owner.expectedUser=effectiveUser},
      worker:{call:async()=>true},textRun:run};
  };
  freshRun();
  s.transport.textTerminal=()=>row;
  s.transport.publicRow=value=>({id:value.id,state:value.state});
  s.transport.sendTextReply=async(_row,_run,_token,_answer,draft)=>{sent.push(draft);};
  const reply=(text,ctx={})=>s.ai({chatId:'reply-chat',...ctx},'interact',
    {hostId:'a',identityId:'ops',runId:run.id,inputToken:run.token,text,enter:true,timeout:0});

  // 未授予本会话免审范围前，即使配置了 ALL，自由文本应答也必须人工确认。
  await s.human('access.mode',{hostId:'a',mode:'all'});
  await reply('id -un',{approve(d){prompts.push(d);return true;}});
  assert.deepEqual(prompts.map(d=>d.kind),['terminal_reply']);
  assert.deepEqual(sent,['id -un']);

  // 授予按配置免审（不含 root）后，登录账号下的自由文本应答与裸回车直接免审。
  prompts.length=0;sent.length=0;
  await s.human('access.mode',{hostId:'a',mode:'ask'});
  await s.ai({chatId:'reply-chat',approve:()=>({allow:true,scope:'configured-commands',includeRoot:false})},'connect',{hostId:'a',identityId:'ops'});
  await reply('id -un; hostname');
  assert.deepEqual(sent,['id -un; hostname']);
  assert.deepEqual(prompts,[]);
  assert(s.snapshot().audit.some(item=>item.event==='免审自由文本应答'));
  await s.ai({chatId:'reply-chat'},'interact',
    {hostId:'a',identityId:'ops',runId:run.id,inputToken:run.token,key:'Enter',timeout:0});
  assert.deepEqual(sent,['id -un; hostname','']);

  // 黑名单仍按应答文本拦截。
  await s.human('policy.set',{scope:'global',rule:{allowEnabled:false,deny:['chmod'],requireApproval:[]}});
  await assert.rejects(reply('chmod 600 /tmp/x'),/黑名单/);
  assert.equal(sent.length,2);

  // 开启独立 AI 风险评估时（策略变更会停止旧任务的自动输入，此处模拟新任务）：高风险转人工，低风险免审。
  let risk='high';
  await s.human('policy.set',{scope:'global',rule:{allowEnabled:false,deny:[],requireApproval:[],aiReviewEnabled:true}});
  freshRun();
  await reply('systemctl restart app',{approve(d){prompts.push(d);return true;},reviewRisk(d){reviews.push(d);return {level:risk,reason:'高风险'};}});
  assert.equal(prompts.at(-1).kind,'terminal_reply');
  assert.equal(prompts.at(-1).riskReview.level,'high');
  risk='low';
  const beforePrompts=prompts.length;
  await reply('uptime',{approve(d){prompts.push(d);return true;},reviewRisk(d){reviews.push(d);return {level:risk,reason:'低风险'};}});
  assert.equal(prompts.length,beforePrompts);
  assert.equal(reviews.length,2);

  // 强制人工审批规则与 forceAllApproval 均会强制拦截自由文本应答。
  await s.human('policy.set',{scope:'global',rule:{allowEnabled:false,deny:[],requireApproval:['reboot'],aiReviewEnabled:false}});
  freshRun();
  await reply('reboot',{approve(d){prompts.push(d);return true;}});
  assert.equal(prompts.at(-1).kind,'terminal_reply');
  await s.human('policy.set',{scope:'global',rule:{allowEnabled:false,deny:[],requireApproval:[],forceAllApproval:true}});
  freshRun();
  await reply('hostname',{approve(d){prompts.push(d);return true;}});
  assert.equal(prompts.at(-1).kind,'terminal_reply');
  await s.human('policy.set',{scope:'global',rule:{allowEnabled:false,deny:[],requireApproval:[],forceAllApproval:false}});
  freshRun();

  // 处于 root 身份但未勾选包含 root 时仍需人工确认。
  freshRun('root');
  const beforeRoot=prompts.length;
  await reply('id -u',{approve(d){prompts.push(d);return true;}});
  assert.equal(prompts.length,beforeRoot+1);
  freshRun('operator');

  // 规则文件没有 ALL 时，自由文本应答仍交给操作者确认一次。
  await writeFile(s.snapshot().approvalExemptions.path,'/usr/bin/pwd ""\n');
  const beforePlain=prompts.length;
  await reply('id -un',{approve(d){prompts.push(d);return true;}});
  assert.equal(prompts.length,beforePlain+1);
  assert.equal(prompts.at(-1).kind,'terminal_reply');
});

test('ALL blacklist exclusions support Option A per-session command approval reuse while forced approval rules never reuse',async t=>{
  const s=await fixture(t,{initialExemptions:'ALL\n!/usr/bin/rm\n!/usr/sbin/mkfs*\n'});
  const target={hostId:'a',identityId:'ops'};
  const sent=[],prompts=[],reviews=[];
  let decision=()=>true;
  s.transport.runShared=async(id,command,{verify})=>{
    verify();
    const row=s.transport.getShared(id);
    sent.push({command,effectiveUser:row.effectiveUser});
    return {connectionId:id,reused:sent.length>1,stdout:command,exitCode:0};
  };
  await s.human('policy.set',{scope:'global',rule:{allowEnabled:false,deny:[],requireApproval:[],aiReviewEnabled:true}});
  const ctx={
    chatId:'reuse-chat',
    approve(d){prompts.push(d);return decision(d);},
    reviewRisk(d){reviews.push(d);return {level:'low',reason:'常规操作'};},
  };

  // 首次连接授予按配置免审（ALL 黑名单模式）。
  decision=d=>d.kind==='connect'?{allow:true,scope:'configured-commands',includeRoot:false}:true;
  await s.ai(ctx,'connect',target);
  assert.equal(prompts[0].scopeOffer.openAll,true);

  // 未被排除的命令直接走 AI 评估免审。
  await s.ai(ctx,'run',{...target,command:'ls -la /tmp 2>/dev/null'});
  assert.equal(prompts.length,1);
  assert.equal(reviews.length,1);

  // 被 !/usr/bin/rm 排除的命令首次调用弹窗且提供 allowSessionRemember；选择「仅允许本次」不会记住。
  decision=()=>true;
  await s.ai(ctx,'run',{...target,command:'rm -rf /tmp/a'});
  assert.equal(prompts.length,2);
  assert.equal(prompts.at(-1).allowSessionRemember,true);
  assert.equal(reviews.length,2);

  // 再次调用仍弹窗，本次选择「本会话允许此命令」（rememberCommand: true）。
  decision=()=>({allow:true,rememberCommand:true});
  await s.ai(ctx,'run',{...target,command:'rm -rf /tmp/a'});
  assert.equal(prompts.length,3);
  assert.equal(reviews.length,3);
  assert.equal(s.snapshot().grants.find(g=>g.chatId==='reuse-chat'&&g.hostId==='a').approvedCommands,1);

  // 同会话、同身份再次执行相同命令：直接复用人工审批结论（不再弹人工审批，也不重复 AI 评估）。
  decision=()=>{throw new Error('should not prompt on reused command');};
  await s.ai(ctx,'run',{...target,command:'rm -rf /tmp/a'});
  assert.equal(prompts.length,3);
  assert.equal(reviews.length,3);
  assert(s.snapshot().audit.some(row=>row.details?.reusedApproval===true&&row.details?.action?.includes('rm -rf /tmp/a')));

  // 通配符排除 !/usr/sbin/mkfs* 同样不支持免审，首次弹窗并支持记住。
  decision=()=>({allow:true,rememberCommand:true});
  await s.ai(ctx,'run',{...target,command:'mkfs.ext4 /dev/sdb'});
  assert.equal(prompts.length,4);
  assert.equal(prompts.at(-1).allowSessionRemember,true);
  decision=()=>{throw new Error('should reuse mkfs');};
  await s.ai(ctx,'run',{...target,command:'mkfs.ext4 /dev/sdb'});
  assert.equal(prompts.length,4);

  // 不同参数命令或不同 effectiveUser 不能复用旧结论。
  decision=()=>true;
  await s.ai(ctx,'run',{...target,command:'rm -rf /tmp/b'});
  assert.equal(prompts.length,5);
  Object.assign(s.transport.rows[0],{effectiveUser:'root',effectiveUid:0,identityEpoch:2});
  await s.ai(ctx,'connect',target);
  await s.ai(ctx,'run',{...target,command:'rm -rf /tmp/a'});
  assert.equal(prompts.length,6);
  Object.assign(s.transport.rows[0],{effectiveUser:'operator',effectiveUid:1000,identityEpoch:3});
  await s.ai(ctx,'connect',target);

  // 撤销本会话已记命令后，之前记住的命令重新要求人工确认。
  await s.human('access.revokeCommands',{chatId:'reuse-chat',hostId:'a',identityId:'ops'});
  assert.equal(s.snapshot().grants.find(g=>g.chatId==='reuse-chat'&&g.hostId==='a').approvedCommands,0);
  decision=()=>({allow:true,rememberCommand:true});
  await s.ai(ctx,'run',{...target,command:'rm -rf /tmp/a'});
  assert.equal(prompts.length,7);

  // 命中强制人工审批规则时：绝不复用已记住的结论，且不提供 allowSessionRemember，并拒绝 rememberCommand。
  await s.human('policy.set',{scope:'global',rule:{allowEnabled:false,deny:[],requireApproval:['rm -rf'],aiReviewEnabled:true}});
  decision=()=>true;
  await s.ai(ctx,'run',{...target,command:'rm -rf /tmp/a'});
  assert.equal(prompts.length,8);
  assert.equal(prompts.at(-1).allowSessionRemember,undefined);
  decision=d=>new Promise(resolve=>{
    s.human('access.decide',{id:d.id,allow:true,rememberCommand:true}).then(
      ()=>resolve(false),
      async err=>{
        assert.match(err.message,/不支持本会话允许此命令/);
        await s.human('access.decide',{id:d.id,allow:false});
        resolve(false);
      }
    );
  });
  await assert.rejects(s.ai(ctx,'run',{...target,command:'rm -rf /tmp/a'}),/拒绝|未获准/);

  // 开启「全部命令强制人工审批」时同样绝不复用且不提供 allowSessionRemember。
  await s.human('policy.set',{scope:'global',rule:{allowEnabled:false,deny:[],requireApproval:[],forceAllApproval:true}});
  decision=()=>true;
  await s.ai(ctx,'run',{...target,command:'rm -rf /tmp/a'});
  assert.equal(prompts.length,10);
  assert.equal(prompts.at(-1).allowSessionRemember,undefined);
});
test('owner opt-in records first-use fingerprint for AI connections and retains node approval',async t=>{
  const s=await fixture(t),hostId='first-use',identityId='ops',target={hostId,identityId};
  await s.human('host.put',{host:{id:hostId,name:'首次连接',address:'192.0.2.41',
    identities:[{id:identityId,user:'operator',credentialId:'cred'}]}});
  let observed=key(1),probes=0,logins=0;
  s.transport.probeHostKey=async endpoint=>{
    assert.deepEqual(endpoint,{address:'192.0.2.41',port:22});
    probes++;
    return {fingerprint:observed,algorithm:'ssh-ed25519'};
  };
  const original=s.transport.sharedTerminal.bind(s.transport);
  s.transport.sharedTerminal=(endpoint,chatId,verify)=>{
    assert.equal(s.store.getHost(hostId).hostKey,endpoint.hostKey);
    if(endpoint.hostKey!==observed)throw Object.assign(new Error('指纹不一致'),{code:'HOST_KEY_MISMATCH'});
    logins++;
    return original(endpoint,chatId,verify);
  };
  const prompts=[];
  const ctx={chatId:'first-use-chat',approve:d=>{prompts.push(d.kind);return true;}};
  await assert.rejects(s.ai(ctx,'connect',target),{code:'HOST_KEY_UNTRUSTED'});
  assert.equal(probes,0);
  await s.human('host.key.firstUse',{enabled:true});
  assert.equal((await s.ai(ctx,'targets')).find(r=>r.hostId===hostId).hostKeyStatus,'first-use-auto');
  await assert.rejects(s.human('terminal.open',target),{code:'HOST_KEY_UNTRUSTED'});
  await s.ai(ctx,'connect',target);
  assert.deepEqual(prompts,['connect']);
  assert.equal(probes,1);
  assert.equal(logins,1);
  assert.equal(s.store.getHost(hostId).hostKey,key(1));
  assert(s.snapshot().audit.some(r=>r.event==='首次自动信任主机指纹'&&r.details.chatId===ctx.chatId));
  await s.human('connection.release',{...target,chatId:ctx.chatId});
  await s.ai(ctx,'connect',target);
  assert.deepEqual(prompts,['connect']);
  assert.equal(probes,1);
  observed=key(2);
  await s.human('connection.release',{...target,chatId:ctx.chatId});
  await assert.rejects(s.ai(ctx,'connect',target),{code:'HOST_KEY_MISMATCH'});
  assert.equal(logins,2);
  assert.equal(s.store.getHost(hostId).hostKey,key(1));
  assert.equal(probes,1);
  assert.equal((await s.human('host.key.inspect',{hostId})).status,'changed');
});

test('concurrent first-use probes cannot replace saved trust and denied access never probes',async t=>{
  const s=await fixture(t),target={hostId:'first-use',identityId:'ops'};
  await s.human('host.put',{host:{id:target.hostId,name:'首次连接',address:'192.0.2.41',
    identities:[{id:target.identityId,user:'operator',credentialId:'cred'}]}});
  await s.human('host.key.firstUse',{enabled:true});
  const pending=[];
  s.transport.probeHostKey=()=>new Promise(resolve=>pending.push(resolve));
  await s.human('access.mode',{hostId:target.hostId,mode:'deny'});
  await assert.rejects(s.ai({chatId:'denied'},'connect',target),/禁止/);
  assert.equal(pending.length,0);
  await s.human('access.mode',{hostId:target.hostId,mode:'all'});
  const a=s.ai({chatId:'first'},'connect',target);
  const b=s.ai({chatId:'second'},'connect',target);
  const rejected=assert.rejects(b,{code:'HOST_KEY_MISMATCH'});
  assert.equal(pending.length,2);
  pending[0]({fingerprint:key(1),algorithm:'ssh-ed25519'});
  await a;
  pending[1]({fingerprint:key(2),algorithm:'ssh-ed25519'});
  await rejected;
  assert.equal(s.store.getHost(target.hostId).hostKey,key(1));
});

test('first-use trust is not saved if ownership policy changes during fingerprint retrieval',async t=>{
  const s=await fixture(t),target={hostId:'first-use',identityId:'ops'};
  await s.human('host.put',{host:{id:target.hostId,name:'首次连接',address:'192.0.2.41',
    identities:[{id:target.identityId,user:'operator',credentialId:'cred'}]}});
  await s.human('host.key.firstUse',{enabled:true});
  let provide;
  s.transport.probeHostKey=()=>new Promise(resolve=>{provide=resolve;});
  const attempt=s.ai({chatId:'first',approve:()=>true},'connect',target);
  const rejected=assert.rejects(attempt,{code:'HOST_KEY_UNTRUSTED'});
  await s.human('host.key.firstUse',{enabled:false});
  provide({fingerprint:key(1),algorithm:'ssh-ed25519'});
  await rejected;
  assert.equal(s.store.getHost(target.hostId).hostKey,'');
  assert.equal(s.transport.listAI().length,0);
});

test('policy.check returns additive settings and exemption breakdown for policy sandbox',async t=>{
  const s=await fixture(t,{initialExemptions:'ALL\n!/usr/bin/rm\n'});
  await s.human('policy.set',{scope:'global',rule:{allowEnabled:false,deny:['reboot'],requireApproval:['systemctl restart'],aiReviewEnabled:true}});

  const okAll=await s.human('policy.check',{hostId:'a',command:'ls -la /tmp'});
  assert.equal(okAll.allowed,true);
  assert.equal(okAll.approval.required,false);
  assert.equal(okAll.settings.aiReviewEnabled,true);
  assert.equal(okAll.settings.forceAllApproval,false);
  assert.equal(okAll.exemption.status,'active');
  assert.equal(okAll.exemption.all,true);
  assert.equal(okAll.exemption.openAll,true);
  assert.equal(okAll.exemption.matched,true);
  assert.equal(okAll.exemption.wholeCommand,true);
  assert.equal(okAll.exemption.excluded,false);
  assert.equal(okAll.exemption.canRemember,false);

  const excluded=await s.human('policy.check',{hostId:'a',command:'rm -rf /tmp/demo'});
  assert.equal(excluded.allowed,true);
  assert.equal(excluded.approval.required,false);
  assert.equal(excluded.exemption.matched,false);
  assert.equal(excluded.exemption.excluded,true);
  assert.equal(excluded.exemption.canRemember,true);

  const forced=await s.human('policy.check',{hostId:'a',command:'systemctl restart nginx'});
  assert.equal(forced.allowed,true);
  assert.equal(forced.approval.required,true);
  assert.equal(forced.exemption.canRemember,false);

  const denied=await s.human('policy.check',{hostId:'a',command:'reboot'});
  assert.equal(denied.allowed,false);
  assert.equal(denied.exemption.canRemember,false);
});

