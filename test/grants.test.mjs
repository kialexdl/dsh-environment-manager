import { afterEach, beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { Grants } from '../lib/grants.mjs';

let dir, grants, now, invalidations;
const a = {hostId:'compute-01',identityId:'ops',user:'operator',signature:'pin-network-A',isDefault:true};
const b = {...a,hostId:'network-01',signature:'pin-network-B'};
const otherLogin = {...a,identityId:'readonly',user:'observer',signature:'other-key',isDefault:false};
const info = {kind:'diagnostic',id:'hostname'};
const load = {kind:'diagnostic',id:'uptime'};

beforeEach(()=>{
  now = 100_000;
  invalidations = [];
  dir = mkdtempSync(join(tmpdir(),'env-grants-'));
  grants = new Grants(dir,{ttlMs:20_000,now:()=>now,onInvalidate:s=>invalidations.push(s)});
  grants.registerChat('one','运维排障');
  grants.registerChat('two','升级验证');
});
afterEach(()=>{grants?.close(); rmSync(dir,{recursive:true,force:true});});

test('first use holds the exact operation, approval applies to one chat, host, login; hence A → B → A',()=>{
  const first = grants.request('one',a,info);
  assert.deepEqual(grants.request('one',a,load),{id:first.id,status:'pending',created:false,sameAction:false});
  assert.deepEqual(grants.getRequest(first.id).action,info);
  assert.equal(grants.decide(first.id,true,a).status,'approved');
  assert.equal(grants.consume(first.id,'one',b,info).allowed,false);
  assert.equal(grants.consume(first.id,'two',a,info).allowed,false);
  assert.equal(grants.consume(first.id,'one',a,load).allowed,false);
  assert.equal(grants.consume(first.id,'one',a,{id:'hostname',kind:'diagnostic'}).allowed,true);
  assert.equal(grants.consume(first.id,'one',a,info).allowed,false);
  assert.equal(grants.decide(first.id,true,a).status,'closed');
  assert.equal(grants.request('one',b,info).status,'pending');
  assert.equal(grants.request('one',a,load).status,'allowed');
  assert.equal(grants.check('two',a).status,'ask');
  assert.equal(grants.check('one',otherLogin).status,'ask');
  assert.equal(grants.check('unregistered',a).status,'denied');
});

test('the notice disappears at the recorded deadline or upon an earlier console decision',()=>{
  const first=grants.request('one',a,info);
  const second=grants.request('two',a,info);
  assert.equal(first.expiresAt,grants.getRequest(first.id).expiresAt);
  now=first.expiresAt-1;
  assert.equal(grants.isRequestPending(first.id),true);
  grants.decide(second.id,false,a);
  assert.equal(grants.isRequestPending(second.id),false);
  now=first.expiresAt;
  assert.equal(grants.isRequestPending(first.id),false);
});

test('refusal settles only the current request; dismissal leaves it pending; cancellation disallows late approval',()=>{
  const id = grants.request('one',a,info).id;
  assert.equal(grants.snapshot([a]).pending[0].id,id);
  assert.equal(grants.decide(id,false,a).status,'rejected');
  const next = grants.request('one',a,info);
  assert.notEqual(next.id,id);
  assert.equal(grants.cancel(next.id,'two'),false);
  assert.equal(grants.cancel(next.id,'one'),true);
  assert.equal(grants.decide(next.id,true,a).status,'closed');
  assert.equal(grants.check('one',a).status,'ask');
});

test('all only covers default identities for registered existing and future chats; exceptions and deny win',()=>{
  grants.setMode(a.hostId,'all');
  grants.registerChat('future');
  assert.equal(grants.check('future',a).via,'all');
  assert.equal(grants.check('one',otherLogin).status,'ask');
  grants.revoke('one',a);
  assert.equal(grants.check('one',a).status,'denied');
  assert.equal(grants.check('two',a).via,'all');
  assert.ok(invalidations.some(s=>s.reason==='revoke' && s.chatId==='one' && s.identityId==='ops'));
  grants.restore('one',a);
  assert.equal(grants.check('one',a).via,'explicit');
  grants.setMode(a.hostId,'ask');
  assert.equal(grants.check('two',a).status,'ask');
  assert.equal(grants.check('one',a).via,'explicit');
  const request = grants.request('two',a,info);
  grants.setMode(a.hostId,'deny');
  assert.equal(grants.getRequest(request.id).status,'cancelled');
  assert.equal(grants.check('one',a).status,'denied');
  assert.throws(()=>grants.restore('one',a));
  grants.setMode(a.hostId,'ask');
  assert.equal(grants.check('one',a).status,'ask');
});

test('changing node scope cannot cause an unreviewed request to execute or supersede a stale receipt',()=>{
  const one = grants.request('one',a,info);
  grants.setMode(a.hostId,'all');
  assert.equal(grants.consume(one.id,'one',a,info).allowed,false);
  grants.setMode(a.hostId,'ask');
  const two = grants.request('one',a,info);
  const replacement = {...a,signature:'different-key'};
  const fresh = grants.request('one',replacement,load);
  assert.notEqual(fresh.id,two.id);
  assert.equal(grants.decide(two.id,true,a).status,'closed');
  assert.equal(grants.decide(fresh.id,true,a).status,'stale');
  assert.equal(grants.check('one',replacement).status,'ask');
});

test('approval deadline, revoked approvals and disconnected conversations cannot resume prior operations',()=>{
  const first = grants.request('one',a,info);
  now += 20_000;
  assert.equal(grants.decide(first.id,true,a).status,'expired');
  const second = grants.request('one',a,info);
  grants.decide(second.id,true,a);
  grants.revoke('one',a);
  grants.restore('one',a);
  assert.equal(grants.consume(second.id,'one',a,info).allowed,false);
  const third = grants.request('one',b,info);
  grants.forgetChat('one');
  assert.equal(grants.decide(third.id,true,b).status,'closed');
  assert.equal(grants.check('one',a).status,'denied');
});

test('concurrent document consumers share a single decision via SQLite, persistence and audit',()=>{
  const second = new Grants(dir,{now:()=>now});
  try {
    const p = grants.request('one',a,info);
    assert.equal(second.request('one',a,info).id,p.id);
    assert.equal(second.decide(p.id,true,a).status,'approved');
    assert.equal(grants.consume(p.id,'one',a,info).allowed,true);
    assert.equal(second.consume(p.id,'one',a,info).allowed,false);
    assert.equal(second.snapshot([a,b]).grants[0].chatId,'one');
    assert.ok(second.auditList().some(item=>item.event==='approval.consumed'));
    if (process.platform !== 'win32') assert.equal(statSync(join(dir,'grants.sqlite')).mode & 0o777,0o600);
    second.invalidateHost(a.hostId,{removed:true});
    assert.equal(grants.check('one',a).status,'ask');
    assert.deepEqual(grants.snapshot([a]).grants,[]);
  } finally { second.close(); }
});

test('typed arguments and size constraints refuse malformed decisions and actions',()=>{
  const id = grants.request('one',a,info).id;
  assert.throws(()=>grants.decide(id,'false',a));
  assert.throws(()=>grants.request('one',a,{text:'x'.repeat(8193)}));
  assert.throws(()=>grants.request('one',a,{nested:new Date()}));
  assert.throws(()=>grants.check('one',{...a,isDefault:1}));
  assert.throws(()=>grants.setMode(a.hostId,'allow'));
  grants.decide(id,false,a);
});
