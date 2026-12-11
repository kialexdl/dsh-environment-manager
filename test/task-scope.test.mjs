import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {DatabaseSync} from 'node:sqlite';
import {Grants,accountScope} from '../lib/grants.mjs';

const ops={hostId:'node1',identityId:'ops',user:'fsp',signature:'pin,user,key v1',isDefault:true};
const second={...ops,identityId:'observer',user:'observer',isDefault:false};
const read={kind:'configured-commands',policyRevision:'a'.repeat(64)};
const plusRoot={...read,rootRevision:'profile-v1',rootCommand:'sudo su'};
const configuredRoot={scope:read.kind,includeRoot:true};
const configuredLogin={scope:read.kind,includeRoot:false};
const first={kind:'connect',accountScope:accountScope([ops,second]),scopeOffer:plusRoot};
function setup(t) {
  const dir=mkdtempSync(join(tmpdir(),'dsh-network-scope-'));
  const opened=[];
  t.after(()=>{
    for(const g of opened)g.close();
    rmSync(dir,{recursive:true,force:true});
  });
  function open(){
    const g=new Grants(dir);
    opened.push(g);
    return g;
  }
  const g=open();
  for(const chat of ['chat','other'])g.registerChat(chat);
  return {g,open,dir};
}

test('configured scope approves the displayed login only, reusable grants stay isolated by account and chat',t=>{
  const {g,open}=setup(t);
  const request=g.request('chat',ops,first);
  const concurrent=g.request('chat',second,{...first,scopeOffer:read});
  assert.equal(concurrent.id,request.id);
  assert.equal(g.decide(request.id,true,ops,'人工',[ops,second],configuredRoot).status,'approved');
  assert.ok(g.consume(request.id,'chat',ops,first).allowed);
  const reopened=open();
  assert.equal(reopened.getRequest(request.id).status,'consumed');
  assert.equal(reopened.hasTaskScope('chat',ops,read),true);
  assert.equal(reopened.hasTaskScope('chat',ops,plusRoot),true);
  assert.equal(reopened.hasTaskScope('chat',ops,{...plusRoot,rootRevision:'profile-v2'}),false);
  assert.equal(reopened.hasTaskScope('chat',second,read),false);
  assert.equal(reopened.check('chat',second).status,'allowed');
  assert.equal(reopened.hasTaskScope('other',ops,read),false);
  assert.equal(reopened.hasTaskScope('chat',{...ops,hostId:'node2'},read),false);
  assert.equal(reopened.hasTaskScope('chat',{...ops,signature:'rotated'},read),false);
  assert.equal(reopened.snapshot([ops,second],undefined,read.policyRevision).grants.find(g=>g.identityId==='ops').taskScope.includeRoot,true);
  reopened.revokeTaskScope('chat',ops);
  assert.equal(g.hasTaskScope('chat',ops,plusRoot),false);
  assert.equal(g.check('chat',ops).status,'allowed');
});

test('legacy connect approval and one-time grants never grant a task or root by implication',t=>{
  const {g,dir}=setup(t);
  const original={kind:'connect'};
  const old=g.request('chat',ops,original);
  g.decide(old.id,true,ops);
  g.consume(old.id,'chat',ops,original);
  // A database created by 0.1.10 has no scope or history table.
  const raw=new DatabaseSync(join(dir,'grants.sqlite'));
  raw.exec('DROP TABLE task_scopes; DROP TABLE terminal_history');raw.close();
  const migrated=new Grants(dir);
  try {
    assert.equal(migrated.check('chat',ops).status,'allowed');
    assert.equal(migrated.hasTaskScope('chat',ops,read),false);
    const single={kind:'run',command:'id -u',scopeOffer:plusRoot};
    const req=migrated.request('chat',ops,single);
    migrated.decide(req.id,true,ops);
    assert.equal(migrated.consume(req.id,'chat',ops,single).allowed,true);
    assert.equal(migrated.hasTaskScope('chat',ops,read),false);
    const scoped={kind:'scope',scopeOffer:read};
    const next=migrated.request('chat',ops,scoped);
    assert.throws(()=>migrated.decide(next.id,true,ops));
    assert.throws(()=>migrated.decide(next.id,true,ops,'owner',[],configuredRoot));
    assert.equal(migrated.getRequest(next.id).status,'pending');
    assert.equal(migrated.decide(next.id,true,ops,'owner',[],configuredLogin).status,'approved');
    assert.ok(migrated.consume(next.id,'chat',ops,scoped).allowed);
    assert.equal(migrated.hasTaskScope('chat',ops,read),true);
    assert.equal(migrated.hasTaskScope('chat',ops,plusRoot),false);
    assert.equal(migrated.decide(next.id,true,ops,'owner',[],configuredRoot).status,'closed');
    migrated.revoke('chat',ops);
    migrated.restore('chat',ops);
    assert.equal(migrated.hasTaskScope('chat',ops,read),false);
  }finally{migrated.close();}
});

test('stale choices, removed targets, retired conversations and cancelled pending scopes cannot revive consent',t=>{
  const {g}=setup(t);
  const firstRequest=g.request('chat',ops,first);
  assert.equal(g.decide(firstRequest.id,true,ops,'owner',[ops],configuredRoot).status,'stale');
  g.setMode(ops.hostId,'all');
  const review={kind:'scope',scopeOffer:plusRoot};
  let pending=g.request('chat',ops,review);
  g.revokeTaskScope('chat',ops);
  assert.equal(g.decide(pending.id,true,ops,'owner',[],configuredRoot).status,'closed');
  pending=g.request('chat',ops,review);
  g.decide(pending.id,true,ops,'owner',[],configuredRoot);
  assert.equal(g.hasTaskScope('chat',ops,plusRoot),true);
  g.invalidateIdentity(ops.hostId,ops.identityId);
  assert.equal(g.hasTaskScope('chat',ops,read),false);
  for(const retire of [()=>{g.setMode(ops.hostId,'ask');g.setMode(ops.hostId,'all');},
    ()=>{g.setMode(ops.hostId,'deny');g.setMode(ops.hostId,'all');},
    ()=>{g.forgetChat('chat');g.registerChat('chat');},
    ()=>{g.invalidateRemovedHosts([ops.hostId]);g.setMode(ops.hostId,'all');}]){
    const req=g.request('chat',ops,review);
    g.decide(req.id,true,ops,'owner',[],configuredRoot);
    retire();
    assert.equal(g.hasTaskScope('chat',ops,read),false);
  }
});

test('connection identity history survives reload and is isolated by chat and login',t=>{
  const {g,open}=setup(t);
  const state={connectionId:'pty-1',effectiveUser:'root',identityEpoch:3};
  g.rememberTerminal('chat',ops,state);
  assert.deepEqual(open().lastTerminal('chat',ops),state);
  assert.equal(g.lastTerminal('other',ops),null);
  assert.equal(g.lastTerminal('chat',second),null);
  assert.equal(g.lastTerminal('chat',{...ops,signature:'changed'}),null);
  g.invalidateIdentity(ops.hostId,ops.identityId);
  assert.equal(g.lastTerminal('chat',ops),null);
});

test('migration invalidates legacy command scopes while preserving node rights and terminal history',t=>{
  const {g,dir,open}=setup(t);
  g.restore('chat',ops);
  const terminal={connectionId:'pty-2',effectiveUser:'fsp',identityEpoch:1};
  g.rememberTerminal('chat',ops,terminal);
  const pending=g.request('chat',ops,{kind:'run',command:'id -u',scopeOffer:plusRoot});
  const db=new DatabaseSync(join(dir,'grants.sqlite'));
  try {
    db.exec("DROP TABLE task_scopes; CREATE TABLE task_scopes(chat TEXT,host TEXT,login TEXT,username TEXT,signature TEXT,root_revision TEXT,kind TEXT)");
    db.prepare('INSERT INTO task_scopes VALUES(?,?,?,?,?,?,?)').run('chat',ops.hostId,ops.identityId,ops.user,ops.signature,'profile-v1','host-read');
    db.prepare('UPDATE requests SET action=? WHERE id=?').run(JSON.stringify({kind:'run',command:'id -u',scopeOffer:{kind:'network-read'}}),pending.id);
  } finally {db.close();}
  const migrated=open();
  assert.equal(migrated.check('chat',ops).status,'allowed');
  assert.deepEqual(migrated.lastTerminal('chat',ops),terminal);
  assert.equal(migrated.hasTaskScope('chat',ops,plusRoot),false);
  assert.equal(migrated.getRequest(pending.id).status,'stale');
  const scopeOnly={kind:'scope',scopeOffer:plusRoot};
  const req=migrated.request('chat',ops,scopeOnly);
  assert.throws(()=>migrated.decide(req.id,true,ops,'owner',[],{scope:'host-read',includeRoot:true}));
  assert.equal(migrated.decide(req.id,true,ops,'owner',[],configuredRoot).status,'approved');
  assert.equal(open().hasTaskScope('chat',ops,plusRoot),true);
  assert.equal(migrated.hasTaskScope('chat',ops,{...plusRoot,policyRevision:'b'.repeat(64)}),false);
});

test('per-session remembered command approvals persist, stay isolated, reject invalid choices and clear on revocation',t=>{
  const {g,open}=setup(t);
  g.restore('chat',ops);
  const plainRun={kind:'run',command:'rm -rf /tmp/a',expectedUser:ops.user};
  const plainReq=g.request('chat',ops,plainRun);
  assert.throws(()=>g.decide(plainReq.id,true,ops,'owner',[],{rememberCommand:true}));
  assert.equal(g.decide(plainReq.id,true,ops,'owner').status,'approved');
  assert.equal(g.hasApprovedCommand('chat',ops,{effectiveUser:ops.user,command:'rm -rf /tmp/a'}),false);

  const rememberable={kind:'run',command:'rm -rf /tmp/a',expectedUser:ops.user,allowSessionRemember:true,scopeOffer:read};
  const req=g.request('chat',ops,rememberable);
  assert.throws(()=>g.decide(req.id,false,ops,'owner',[],{rememberCommand:true}));
  assert.throws(()=>g.decide(req.id,true,ops,'owner',[],{rememberCommand:true,scope:read.kind,includeRoot:false}));
  assert.equal(g.decide(req.id,true,ops,'owner',[],{rememberCommand:true}).status,'approved');
  assert.equal(g.consume(req.id,'chat',ops,rememberable).allowed,true);

  const reopened=open();
  assert.equal(reopened.hasApprovedCommand('chat',ops,{effectiveUser:ops.user,command:'rm -rf /tmp/a'}),true);
  assert.equal(reopened.hasApprovedCommand('chat',ops,{effectiveUser:ops.user,command:'rm -rf /tmp/b'}),false);
  assert.equal(reopened.hasApprovedCommand('chat',ops,{effectiveUser:'root',command:'rm -rf /tmp/a'}),false);
  assert.equal(reopened.hasApprovedCommand('other',ops,{effectiveUser:ops.user,command:'rm -rf /tmp/a'}),false);
  assert.equal(reopened.hasApprovedCommand('chat',second,{effectiveUser:second.user,command:'rm -rf /tmp/a'}),false);
  assert.equal(reopened.hasApprovedCommand('chat',{...ops,signature:'rotated'},{effectiveUser:ops.user,command:'rm -rf /tmp/a'}),false);
  assert.equal(reopened.snapshot([ops,second]).grants.find(row=>row.identityId==='ops').approvedCommands,1);

  reopened.revokeApprovedCommands('chat',ops,'owner');
  assert.equal(g.hasApprovedCommand('chat',ops,{effectiveUser:ops.user,command:'rm -rf /tmp/a'}),false);
  assert.equal(g.check('chat',ops).status,'allowed');

  const revokedReq=g.request('chat',ops,{kind:'run',command:'rm -rf /tmp/a',expectedUser:ops.user,allowSessionRemember:true});
  g.decide(revokedReq.id,true,ops,'owner',[],{rememberCommand:true});
  assert.equal(g.hasApprovedCommand('chat',ops,{effectiveUser:ops.user,command:'rm -rf /tmp/a'}),true);
  g.revoke('chat',ops);
  g.restore('chat',ops);
  assert.equal(g.hasApprovedCommand('chat',ops,{effectiveUser:ops.user,command:'rm -rf /tmp/a'}),false);

  g.setMode(ops.hostId,'all');
  for(const retire of [
    ()=>{g.setMode(ops.hostId,'ask');g.setMode(ops.hostId,'all');},
    ()=>{g.setMode(ops.hostId,'deny');g.setMode(ops.hostId,'all');},
    ()=>{g.invalidateIdentity(ops.hostId,ops.identityId);},
    ()=>{g.forgetChat('other');g.registerChat('other');},
    ()=>{g.invalidateRemovedHosts([ops.hostId]);g.setMode(ops.hostId,'all');},
  ]){
    const r=g.request('other',ops,{kind:'run',command:'rm -rf /tmp/a',expectedUser:ops.user,allowSessionRemember:true});
    g.decide(r.id,true,ops,'owner',[],{rememberCommand:true});
    assert.equal(g.hasApprovedCommand('other',ops,{effectiveUser:ops.user,command:'rm -rf /tmp/a'}),true);
    retire();
    assert.equal(g.hasApprovedCommand('other',ops,{effectiveUser:ops.user,command:'rm -rf /tmp/a'}),false);
  }
});
