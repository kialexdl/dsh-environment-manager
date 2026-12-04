import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {randomUUID} from 'node:crypto';
import {EnvironmentService} from '../lib/service.mjs';
import {inventoryServiceName,registerInventorySource} from '../dsh/provider.js';

const host=(externalId,name=externalId)=>({externalId,name,address:'192.0.2.21',identities:[]});
async function setup(t){
  const directory=await mkdtemp(join(tmpdir(),'inventory-contract-'));
  let service=new EnvironmentService({directory});
  t.after(async()=>{await service.close();await rm(directory,{recursive:true,force:true});});
  for(const id of ['a','b','c'])service.store.putEnvironment({id,name:id.toUpperCase()});
  for(const id of ['cloud','peer'])service.store.configureProvider({id,environmentIds:['a','b','c']});
  const run=(op,args,source='cloud')=>service.inventory.run(op,source,args);
  const target=(envId,source='cloud')=>service.inventory.options(source).find(t=>t.envId===envId);
  const prepare=(envId,hosts,mode='replace',source='cloud')=>run('preview',{envId,hosts,mode,complete:true,
    base:target(envId,source).base,requestId:randomUUID()},source);
  const commit=(preview,source='cloud')=>run('commit',token(preview),source);
  return {get service(){return service;},run,prepare,commit,target,async restart(){await service.close();service=new EnvironmentService({directory});}};
}
const token=({envId,requestId,ticket})=>({envId,requestId,ticket});
const errorCode=code=>error=>error.code===code && error.inventoryError.code===code;

test('one provider imports A, fails B on page two, finishes C and retries B independently',async t=>{
  const f=await setup(t);
  const prior=await f.commit(await f.prepare('b',[host('old')]));
  let complete=false;
  f.service.inventory.connect('cloud',{mappingVersion:()=> 'scope-v1',collectInventory:({envId})=>({hosts:[host('same-id')],complete:envId!=='b'||complete})});
  const collect=envId=>f.run('collect',{envId,requestId:randomUUID(),mode:'replace'});
  const a=await f.commit(await collect('a'));
  await assert.rejects(collect('b'),errorCode('INCOMPLETE'));
  assert.equal(f.target('b').version,prior.version);
  assert.equal(f.service.store.getHost(prior.changes[0].id).name,'old');
  await f.commit(await collect('c'));
  complete=true;
  const b=await f.commit(await collect('b'));
  assert.notEqual(a.changes[0].id,b.changes[0].id);
  assert.equal(f.target('a').version,1);assert.equal(f.target('c').version,1);
  assert.equal(b.removed,1);assert.equal(f.service.store.getHost(prior.changes[0].id),null);
});

test('ambiguous response, restart, idempotent retry and ticket/caller checks',async t=>{
  const f=await setup(t),p=await f.prepare('a',[host('one')]);
  const r=await f.commit(p);
  await f.restart();
  assert.equal((await f.run('status',token(p))).status,'committed');
  assert.equal((await f.commit(p)).replayed,true);
  assert.equal(f.target('a').version,1);
  await assert.rejects(f.commit({...p,ticket:randomUUID()}),errorCode('UNKNOWN_PREVIEW'));
  assert.equal((await f.run('status',token(p),'peer')).status,'notFound');
  assert.equal((await f.run('history',{envId:'a'}))[0].version,r.version);
  await assert.rejects(f.run('preview',{envId:'a',requestId:p.requestId,mode:'append',base:f.target('a').base,hosts:[]}),errorCode('REQUEST_CONFLICT'));
});

test('clear affects only the specified pair and invalidates stale previews without deleting the environment',async t=>{
  const f=await setup(t);
  const own=await f.commit(await f.prepare('a',[host('x')]));
  await f.commit(await f.prepare('a',[host('x')],'replace','peer'),'peer');
  f.service.store.putHost({id:'manual',envId:'a',name:'manual',address:'192.0.2.12'});
  f.service.store.linkWorkspace('a','project-a');
  const stale=await f.prepare('a',[host('x','stale')]),other=await f.prepare('b',[host('x')]);
  const preview=await f.prepare('a',[],'clear');
  assert.equal(preview.removed,1);assert.equal(preview.outside,2);
  assert.ok(f.service.store.getHost(own.changes[0].id));
  f.service.grants.setMode(own.changes[0].id,'all');
  await f.commit(preview);
  assert.equal(f.service.grants.getMode(own.changes[0].id),'ask');
  await assert.rejects(f.commit(stale),errorCode('STALE_TARGET'));
  await f.commit(other);
  assert.deepEqual(f.service.store.boundWorkspaces('a'),['project-a']);
  assert.equal(f.service.store.snapshot().hosts.filter(h=>h.envId==='a').length,2);
});

test('legacy receipt migration, same external ID in two environments, and old SDK coordinated preview after clear',async t=>{
  const f=await setup(t),s=f.service.store;
  const legacy=(envId,revision)=>({schemaVersion:1,mode:'partial',revision,hosts:[{envId,...host('same')}]});
  const oldConfig={id:'cloud',environmentIds:['a']};
  s.configureProvider(oldConfig);
  const first=s.syncProvider('cloud',legacy('a',18));
  // An installed rc.10 database has only the global watermark and original host id.
  s._write(state=>{const old=state.receipts['src:cloud'];delete old.scoped;
    delete state.receipts['legacy:'+JSON.stringify(['cloud','a'])];});
  s.configureProvider({...oldConfig,environmentIds:['a','b']});
  assert.throws(()=>s.syncProvider('cloud',legacy('a',2)),/过期/);
  const b=s.syncProvider('cloud',legacy('b',1));assert.notEqual(b.changes[0].id,first.changes[0].id);
  assert.throws(()=>s.syncProvider('cloud',legacy('a',2)),/过期/);
  const a=await f.commit(await f.prepare('a',[host('same','new')]));
  assert.equal(a.changes[0].id,first.changes[0].id);
  await f.commit(await f.prepare('a',[],'clear'));
  assert.throws(()=>s.syncProvider('cloud',legacy('a',19)),/预览/);
  s.syncProvider('cloud',legacy('a',19),{preview:true});
  s.syncProvider('cloud',legacy('a',19));
  assert.ok(s.getHost(b.changes[0].id));
});

test('scope revocation, cancellation, malformed rows, partial rollback and source mapping changes',async t=>{
  const f=await setup(t);
  const p=await f.prepare('a',[host('x')]);await f.run('cancel',token(p));
  await assert.rejects(f.commit(p),errorCode('PREVIEW_CLOSED'));
  await assert.rejects(f.prepare('a',[host('good'),{...host('bad'),envId:'b'}]),errorCode('INVALID_INVENTORY'));
  assert.equal(f.target('a').version,0);assert.equal(f.service.store.snapshot().hosts.length,0);
  let mapping='old';
  f.service.inventory.connect('cloud',{mappingVersion:()=>mapping,collectInventory:()=>({hosts:[host('late')],complete:true})});
  const q=await f.run('collect',{envId:'a',requestId:randomUUID()});
  mapping='new';await assert.rejects(f.commit(q),errorCode('STALE_TARGET'));
  f.service.store.configureProvider({id:'cloud',environmentIds:['b']});
  await assert.rejects(f.commit(q),errorCode('TARGET_UNAVAILABLE'));
  f.service.store.configureProvider({id:'cloud',environmentIds:['a','b']});
  await assert.rejects(f.commit(q),errorCode('PREVIEW_CLOSED'));
});

test('late collection after cancel cannot write or publish a preview',async t=>{
  const f=await setup(t);
  let release,signal;
  f.service.inventory.connect('cloud',{mappingVersion:()=> 'v1',collectInventory:args=>{signal=args.signal;return new Promise(ok=>{release=ok;});}});
  const args={envId:'b',requestId:randomUUID()};
  const p=f.run('collect',args);
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal((await f.run('status',args)).status,'collecting');
  assert.equal((await f.run('cancel',args)).status,'cancelled');
  release({hosts:[host('late')],complete:true});
  await assert.rejects(p,errorCode('CANCELLED'));assert.equal(signal.aborted,true);
  assert.equal((await f.run('status',args)).status,'cancelled');
  assert.equal(f.service.store.snapshot().hosts.length,0);
});

test('provider adapter publishes a stable discoverable service and announces the same instance',()=>{
  const services=new Map();let announced;
  services.set('environmentInventory',{registerProvider:id=>{announced=id;}});
  const ctx={provide:(key,value)=>services.set(key,value),inject:(_,fn)=>fn({get:k=>services.get(k)})};
  const source={attachEnvironmentSink(){}};
  registerInventorySource(ctx,'cloud-test',source);
  assert.equal(announced,'cloud-test');assert.equal(services.get(inventoryServiceName('cloud-test')),source);
  assert.notEqual(inventoryServiceName('cloud-test'),inventoryServiceName('cloud.test'));
});

test('catalog failure rolls back changes and receipt together; exact prepared request can be retried',async t=>{
  const f=await setup(t),p=await f.prepare('b',[host('one')]);
  const store=f.service.store,original=store._removeUnusedHostPasswords;
  store._removeUnusedHostPasswords=()=>{throw Error('simulated storage failure');};
  try{await assert.rejects(f.commit(p),error=>error.code==='WRITE_FAILED'&&error.inventoryError.writeState==='notWritten');}
  finally{store._removeUnusedHostPasswords=original;}
  assert.equal(f.target('b').version,0);assert.deepEqual(store.snapshot().hosts,[]);
  assert.equal((await f.run('status',token(p))).status,'preview');
  assert.equal((await f.commit(p)).version,1);
});

test('rate limiting retries the selected environment only; authentication failure never becomes an empty inventory',async t=>{
  const f=await setup(t),calls=[];
  f.service.inventory.connect('cloud',{mappingVersion:()=> 'one',async collectInventory({envId}){
    calls.push(envId);
    if(envId==='b')throw Object.assign(Error('云端凭据失效'),{code:'SOURCE_AUTH'});
    if(calls.length===1)throw Object.assign(Error('限流'),{code:'SOURCE_LIMIT',retryAfterMs:1});
    return {complete:true,hosts:[]};
  }});
  const collect=envId=>f.run('collect',{envId,requestId:randomUUID()});
  assert.equal((await collect('a')).status,'preview');
  await assert.rejects(collect('b'),err=>err.code==='SOURCE_AUTH'&&err.inventoryError.owner==='source'&&!err.inventoryError.retryable);
  assert.deepEqual(calls,['a','a','b']);
  assert.equal(f.target('b').version,0);
});
