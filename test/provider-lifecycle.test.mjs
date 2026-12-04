import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {EnvironmentService} from '../lib/service.mjs';

const manifest = (revision,name='compute') => ({schemaVersion:1,revision,mode:'full',
  hosts:[{externalId:'server-1',name,address:'192.0.2.17',identities:[{id:'ops',user:'operator',credentialRef:'fleet'}]}]});
const config = {id:'cloud',environmentIds:['default'],credentialMap:{fleet:'cloud-login'}};

test('source rename preserves sync, removal retains editable nodes and credentials, and stale forms cannot revive or delete another registration',async t=>{
  const directory=await mkdtemp(join(tmpdir(),'source-lifecycle-'));
  let service=new EnvironmentService({directory});
  t.after(async()=>{await service.close();await rm(directory,{recursive:true,force:true});});
  const owner=(op,args)=>service.human(op,args);
  const registered=()=>service.snapshot().providers.find(p=>p.id===config.id);
  await owner('credential.put',{credential:{id:'cloud-login',name:'cloud login',type:'password',password:'local-test-only'}});
  await owner('provider.configure',{provider:config,expectedVersion:null});
  await owner('provider.configure',{provider:{...config,id:'another',name:'另一个来源'}});
  const peer=service.provider('another',manifest(1)).changes[0].id;
  const original=registered();
  assert.equal(original.name,config.id);
  const id=service.provider(config.id,manifest(1)).changes[0].id;
  await owner('provider.rename',{id:config.id,name:'上海测试云',expectedVersion:original.configVersion});
  const renamed=registered();
  assert.equal(renamed.name,'上海测试云');
  assert.equal(renamed.revision,1);
  assert.deepEqual(renamed.credentialMap,config.credentialMap);
  assert.deepEqual(renamed.environmentIds,config.environmentIds);
  assert.equal(service.provider(config.id,manifest(1)).replayed,true);
  assert.equal(service.provider(config.id,manifest(2,'next')).changes[0].id,id);
  await assert.rejects(owner('provider.delete',{id:config.id,expectedVersion:original.configVersion}),/刷新/);
  const pin='SHA256:'+'A'.repeat(43);
  await owner('host.put',{host:{id,hostKey:pin,identities:[{id:'ops',user:'operator',authMode:'hostPassword',password:'node-fixture'}],
    elevation:{user:'root',command:'su - root',password:'switch-fixture'}}});
  await owner('access.mode',{hostId:id,mode:'all'});
  const profile=service.store.getElevation(id);
  assert.equal((await owner('provider.delete',{id:config.id,expectedVersion:renamed.configVersion})).retainedHosts,1);
  assert.equal(registered(),undefined);
  for(const preview of [false,true]){
    assert.throws(()=>service.provider(config.id,manifest(2,'next'),{preview}),/未配置/);
    assert.throws(()=>service.provider(config.id,manifest(3),{preview}),/未配置/);
  }
  await assert.rejects(owner('provider.configure',{provider:config,expectedVersion:renamed.configVersion}),/刷新/);
  const retained=service.store.getHost(id);
  assert.equal(retained.source,'manual');assert.equal(retained.externalId,undefined);assert.equal(retained.hostKey,pin);
  assert.equal(service.store.getCredential(retained.identities[0].credentialId).password,'node-fixture');
  assert.equal(service.store.getElevationPassword(id,profile.revision),'switch-fixture');
  assert.equal(service.grants.getMode(id),'all');
  assert.equal(service.store.getHost(peer).source,'another');
  assert.equal(service.provider('another',manifest(2)).changes[0].id,peer);
  await owner('host.put',{host:{id,name:'本地改名'}});
  await service.close();service=new EnvironmentService({directory});
  assert.equal(service.store.getHost(id).name,'本地改名');
  assert.throws(()=>service.provider(config.id,manifest(4)),/未配置/);
  await owner('provider.configure',{provider:config,expectedVersion:null});
  await assert.rejects(owner('provider.rename',{id:config.id,name:'旧窗口',expectedVersion:original.configVersion}),/刷新/);
  await assert.rejects(owner('provider.delete',{id:config.id,expectedVersion:original.configVersion}),/刷新/);
  const newId=service.provider(config.id,manifest(1)).changes[0].id;
  assert.notEqual(newId,id);
  assert.deepEqual([service.store.getHost(newId).hostKey,service.store.getHost(newId).identities[0].credentialId],['','cloud-login']);
  assert.equal(service.store.getHost(id).name,'本地改名');
  assert.equal(service.store.getHost(id).hostKey,pin);
});

test('legacy registrations keep their stable host ids across rename and settings edits',async t=>{
  const directory=await mkdtemp(join(tmpdir(),'source-backcompat-'));
  const service=new EnvironmentService({directory});
  t.after(async()=>{await service.close();await rm(directory,{recursive:true,force:true});});
  // Original catalog representation, before display names and registration namespaces.
  service.store._write(s=>s.providers.push({id:'cloud',environmentIds:['default'],credentialMap:{}}));
  const oldId='src-'+createHash('sha256').update(JSON.stringify(['cloud','server-1'])).digest('hex').slice(0,32);
  const record=manifest(9);record.hosts[0].identities=[];
  assert.equal(service.provider('cloud',record).changes[0].id,oldId);
  assert.equal(service.snapshot().providers[0].name,'cloud');
  await service.human('provider.rename',{id:'cloud',name:'旧数据'});
  await service.human('provider.configure',{provider:{id:'cloud',environmentIds:['default']}});
  assert.equal(service.snapshot().providers[0].name,'旧数据');
  assert.equal(service.provider('cloud',{...record,revision:10}).changes[0].id,oldId);
  assert.equal(service.store.snapshot().hosts.length,1);
});
