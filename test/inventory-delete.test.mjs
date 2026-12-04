import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {EnvironmentService} from '../lib/service.mjs';

const pin='SHA256:'+'A'.repeat(43);
const host=(id,envId,extra={})=>({id,name:id,address:'192.0.2.15',envId,hostKey:pin,
  identities:[{id:'ops',user:'operator',authMode:'hostPassword',password:'test-only-'+id}],...extra});
const src=(revision,envId)=>({schemaVersion:1,revision,mode:'full',hosts:[{externalId:'instance',name:'source',
  envId,address:'192.0.2.16',identities:[{id:'ops',user:'operator',credentialRef:'mapped'}]}]});
async function fixture(t){
  const directory=await mkdtemp(join(tmpdir(),'asset-removal-'));
  const service=new EnvironmentService({directory});
  t.after(async()=>{await service.close();await rm(directory,{recursive:true,force:true});});
  const admin=(op,args)=>service.human(op,args);
  const prepare=(kind,id)=>admin(kind+'.delete',{id,preview:true});
  const commit=(kind,{id,ticket})=>admin(kind+'.delete',{id,ticket});
  return {directory,service,admin,prepare,commit};
}

test('cascade authoritatively previews local changes, cleans up owned assets, connections and access while preserving peers',async t=>{
  const {service:s,admin,prepare,commit}=await fixture(t);
  const put=h=>admin('host.put',{host:h});
  await admin('environment.put',{environment:{id:'lab',name:'测试环境'}});
  await admin('credential.put',{credential:{id:'shared',name:'sync',type:'password',password:'shared fixture'}});
  await put(host('local','lab',{elevation:{user:'root',password:'elevate-local'}}));
  await put(host('empty','lab',{identities:[]}));
  await put(host('other','default'));
  await admin('provider.configure',{provider:{id:'source',environmentIds:['lab','default'],credentialMap:{mapped:'shared'}}});
  const remote=s.provider('source',src(1,'lab')).changes[0].id;
  await admin('host.put',{host:{id:remote,hostKey:pin,identities:[{id:'ops',user:'operator',authMode:'hostPassword',password:'remote-only'}]}});
  const privateIds=['local',remote].map(id=>s.store.getHost(id).identities[0].credentialId);
  for(const scope of ['global','env:lab','host:local','host:'+remote,'host:other']){
    await admin('policy.set',{scope,rule:{allowEnabled:false,deny:[]}});
    await admin('shortcut.put',{shortcut:{id:'sc'+scope.replace(':','-'),name:'test',command:'hostname',scope}});
  }
  s.grants.registerChat('chat');
  const pending=s.grants.request('chat',s.target(remote,'ops'),{kind:'run',command:'hostname'}).id;
  for(const h of ['local','empty','other'])s.grants.setMode(h,'all');
  const stop=()=>{};
  for(const [id,hostId,identityId,parentId] of [['p','local','ops'],['priv','local','ops','p'],['unrelated','other','ops']]){
    s.transport.humans.set(id,{id,hostId,identityId,parentId,state:'open',worker:{stop}});
  }
  s.transport.ai.set('managed',{id:'managed',hostId:remote,identityId:'ops',chatId:'chat',state:'open',worker:{stop}});
  const first=await prepare('environment','lab');
  assert.deepEqual([first.name,first.hostCount,first.sourceHostCount],['测试环境',3,1]);
  await put(host('late','lab'));
  await assert.rejects(commit('environment',first),/变化/);
  assert.equal(s.store.snapshot().hosts.length,5);
  const second=await prepare('environment','lab');
  await assert.rejects(commit('host',{id:'local',ticket:second.ticket}),/确认已失效/);
  const removed=await commit('environment',second);
  assert.equal(removed.hostCount,4);
  assert.equal(removed.sourceHostCount,1);
  const snapshot=s.snapshot();
  assert.deepEqual(snapshot.hosts.map(h=>h.id),['other']);
  assert.deepEqual(snapshot.environments.map(e=>e.id),['default']);
  assert.deepEqual(snapshot.providers[0].environmentIds,['default']);
  assert.deepEqual(Object.keys(snapshot.policies).sort(),['global','host:other']);
  assert.ok(snapshot.shortcuts.every(x=>x.scope==='global'||x.scope==='host:other'));
  assert.equal(s.store.getElevation('local'),null);
  assert.ok(privateIds.every(id=>s.store.getCredential(id)===null));
  assert.equal(s.store.getCredential('shared').password,'shared fixture');
  assert.equal(s.grants.getMode('local'),'ask'); assert.equal(s.grants.getMode('empty'),'ask');assert.equal(s.grants.getMode('other'),'all');
  assert.equal(s.grants.getRequest(pending).status,'stale');
  assert.deepEqual([...s.transport.humans.keys()],['unrelated']);
  assert.equal(s.transport.ai.size,0);
  assert.equal(Object.hasOwn(snapshot,'observations'),false);
  assert.throws(()=>s.provider('source',src(2,'lab')),/未获准/);
  await assert.rejects(commit('environment',second),/确认已失效/);
});

test('source records can return only through an authorized fresh sync, without prior rights or secrets',async t=>{
  const {service:s,admin,prepare,commit}=await fixture(t);
  await admin('credential.put',{credential:{id:'shared',name:'sync',type:'password',password:'fixture'}});
  await admin('provider.configure',{provider:{id:'source',environmentIds:['default'],credentialMap:{mapped:'shared'}}});
  const id=s.provider('source',src(1,'default')).changes[0].id;
  await admin('host.put',{host:{id,elevation:{user:'root',password:'owner-only'},hostKey:pin}});
  s.grants.setMode(id,'all');
  const outdated=await prepare('host',id),fresh=await prepare('host',id);
  assert.deepEqual([fresh.envId,fresh.address,fresh.port,fresh.sourceHostCount],['default','192.0.2.16',22,1]);
  await commit('host',fresh);
  assert.equal(s.store.getHost(id),null);
  assert.equal(s.provider('source',src(1,'default')).replayed,true);
  assert.equal(s.store.getHost(id),null);
  assert.equal(s.provider('source',src(2,'default')).changes[0].id,id);
  assert.equal(s.store.getHost(id).hostKey,'');assert.equal(s.store.getElevation(id),null);assert.equal(s.grants.getMode(id),'ask');
  await assert.rejects(commit('host',outdated),/确认已失效/);
});

test('last and default environment can be removed and stay absent; legacy host creation may recreate the implicit default',async t=>{
  const {service:s,admin,prepare,commit}=await fixture(t);
  await commit('environment',await prepare('environment','default'));
  assert.deepEqual(s.snapshot().environments,[]);
  await assert.rejects(admin('host.put',{host:host('bad','missing')}),/未知环境/);
  await assert.rejects(admin('host.put',{host:host('bad','default')}),/未知环境/);
  const implicit=host('legacy',undefined);
  await admin('host.put',{host:implicit});
  assert.deepEqual(s.snapshot().environments,[{id:'default',name:'默认环境'}]);
  await commit('environment',await prepare('environment','default'));
  await admin('inventory.import',{format:'csv',text:'name,address\nlegacy,192.0.2.20\n'});
  assert.equal(s.snapshot().hosts[0].envId,'default');
  await commit('environment',await prepare('environment','default'));
  const directory=s.directory;
  await s.close();
  const reopened=new EnvironmentService({directory});
  try {assert.deepEqual(reopened.snapshot().environments,[]);}
  finally{await reopened.close();}
});

test('interrupted access cleanup is recovered before the same asset ID can be registered on restart',async t=>{
  const {service:s,admin,prepare}=await fixture(t);
  await admin('host.put',{host:host('returning','default')});
  s.grants.setMode('returning','all');
  const {ticket}=await prepare('host','returning');
  // Simulate process death after committing inventory/vault but before revoking grants in the second database.
  s.store.confirmRemoval('host','returning',ticket);
  assert.deepEqual(s.store.pendingRevocations(),['returning']);
  const directory=s.directory;
  await s.close();
  const recovered=new EnvironmentService({directory});
  try {
    assert.deepEqual(recovered.store.pendingRevocations(),[]);
    await recovered.human('host.put',{host:host('returning','default')});
    assert.equal(recovered.grants.getMode('returning'),'ask');
    assert.equal(recovered.transport.humans.size,0);
  } finally {await recovered.close();}
});
