import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,realpathSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {WorkspaceGate} from '../dsh/workspace.js';
import {bindWorkspaceAdmin} from '../dsh/workspace-admin.js';
import {EnvironmentService} from '../lib/service.mjs';

function directory(t) {
  const dir=realpathSync(mkdtempSync(join(tmpdir(),'dsh-workspace-dual-')));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  return dir;
}

function oldCatalog(dir,existingQueue=false) {
  const db=new DatabaseSync(join(dir,'environment.sqlite'));
  try {
    db.exec('CREATE TABLE catalog(id INTEGER PRIMARY KEY CHECK(id=1),body TEXT NOT NULL)');
    db.prepare('INSERT INTO catalog(id,body) VALUES(1,?)').run(JSON.stringify({
      schemaVersion:1,environments:[{id:'lab',name:'Lab'}],hosts:[],credentials:[],shortcuts:[],
      policies:{},providers:[],receipts:{},sourceLoginRefs:{}
    }));
    if(existingQueue) db.exec(`
      CREATE TABLE environment_workspaces(env TEXT NOT NULL,workspace TEXT NOT NULL,PRIMARY KEY(env,workspace)) WITHOUT ROWID;
      CREATE TABLE pending_workspace_migration(env TEXT PRIMARY KEY) WITHOUT ROWID;
      INSERT INTO pending_workspace_migration VALUES('lab');
    `);
  }finally{db.close();}
}

function start(t,dir,registry,config={}) {
  const service=new EnvironmentService({directory:dir});
  t.after(()=>service.close());
  const gate=new WorkspaceGate(registry,dir,config);
  bindWorkspaceAdmin(service,gate);
  service.syncWorkspaceChats(gate.memberships());
  return service;
}

function registry04(dir,extra) {
  const rows=[{id:'one',title:'同名',defaultEnvironmentId:'e1',sessionIds:['first']}];
  const directories=new Map([['e1',[dir,extra]],['e2',[extra,dir]]]);
  const environments={
    mainDirectory(id){const list=directories.get(id);if(!list)throw new Error('missing');return list[0];},
    get(id){return {resources:directories.get(id).map(path=>({kind:'dir',path}))};}
  };
  return {environments,list:()=>rows,archivedSessionIds:[],rows,directories};
}
const second=()=>({id:'two',title:'同名',defaultEnvironmentId:'e2',sessionIds:['second']});

test('0.3.0-rc.5 path and 0.4.0-alpha.1 main directory both migrate; only main directories count',async t=>{
  for(const version of ['0.3.0-rc.5','0.4.0-alpha.1']){
    const dir=directory(t),extra=directory(t);
    oldCatalog(dir);
    const registry=registry04(dir,extra);
    registry.rows.push(second());
    const old=version==='0.3.0-rc.5';
    if(old){
      delete registry.environments;
      for(const w of registry.rows){w.path=registry.directories.get(w.defaultEnvironmentId)[0];delete w.defaultEnvironmentId;}
    }
    const service=start(t,dir,registry,{workspaceDirectory:dir});
    const state=await service.human('workspace.describe',{envId:'lab'});
    assert.deepEqual(state.bound,[{id:'one',name:'同名',path:dir,paths:old?[dir]:[dir,extra],available:true}],version);
    assert.equal(state.migrationPending,false);
    assert.deepEqual(service.store.boundEnvironmentIds('two'),[]);
    await service.close();
  }
});

test('existing ID bindings survive host upgrades, directory changes and renames; membership stays unique and live',async t=>{
  const dir=directory(t),extra=directory(t);
  const first=start(t,dir,{archivedSessionIds:[],list:()=>[{id:'one',title:'项目',path:dir,sessionIds:['first']}]});
  await first.human('workspace.bind',{envId:'default',workspaceId:'one'});
  await first.close();
  const registry=registry04(dir,extra);
  registry.rows.push(second());
  registry.directories.set('e1',[extra,dir]);
  const service=start(t,dir,registry,{workspaceDirectory:dir});
  assert.deepEqual(service.store.boundWorkspaces('default'),['one']);
  const visible=(chatId,workspaceId)=>service.ai({chatId,workspaceId},'inventory',{});
  assert.deepEqual((await visible('first','one')).environments.map(e=>e.id),['default']);
  assert.deepEqual((await visible('second','two')).environments,[]);
  const gate=new WorkspaceGate(registry,dir);
  registry.rows[1].sessionIds.push('first');
  assert.equal(gate.memberships().has('first'),false);
  await assert.rejects(visible('first','one'),/未获分配/);
  registry.rows[1].sessionIds.pop();
  registry.archivedSessionIds.push('first');
  assert.equal(gate.memberships().has('first'),false);
  await assert.rejects(visible('first','one'),/未获分配/);
  registry.archivedSessionIds.length=0;
  assert.equal(gate.workspaceFor('first'),'one');
});

test('conflicting main directories stay pending through restart until explicit binding; old positive grants cannot revive',async t=>{
  const dir=directory(t),extra=directory(t);
  oldCatalog(dir,true);
  const registry=registry04(dir,extra);
  registry.rows.push(second());
  registry.directories.set('e2',[dir]);
  const config={workspaceDirectory:dir};
  const target={hostId:'host',identityId:'ops',user:'owner',signature:'pin',isDefault:true};
  const blocked={...target,hostId:'blocked'};
  const first=new EnvironmentService({directory:dir});
  t.after(()=>first.close());
  const grants=first.grants;
  grants.registerChat('first');
  const receipt=grants.request('first',target,{kind:'connect'});
  grants.decide(receipt.id,true,target);
  grants.revoke('first',blocked);
  assert.equal(grants.check('first',target).status,'allowed');
  const gate=new WorkspaceGate(registry,dir,config);
  bindWorkspaceAdmin(first,gate);
  first.syncWorkspaceChats(gate.memberships());
  assert.equal(first.workspaceAdmin.describe('lab').migrationPending,true);
  assert.deepEqual(first.store.boundWorkspaces('lab'),[]);
  assert.equal(grants.getRequest(receipt.id).status,'cancelled');
  assert.equal(grants.check('first',target).status,'ask');
  assert.equal(grants.check('first',blocked).status,'denied');
  await first.close();
  registry.rows.pop();
  const retry=start(t,dir,registry,config);
  assert.equal(retry.workspaceAdmin.describe('lab').migrationPending,true);
  assert.deepEqual(retry.store.boundWorkspaces('lab'),[]);
  assert.equal(retry.workspaceAdmin.bind('lab','one').migrationPending,false);
  assert.equal(retry.grants.check('first',target).status,'ask');
  assert.equal(retry.grants.check('first',blocked).status,'denied');
  retry.workspaceAdmin.unbind('lab','one');
  await retry.close();
  const reopened=start(t,dir,registry,config);
  assert.deepEqual(reopened.store.boundWorkspaces('lab'),[]);
  assert.equal(reopened.workspaceAdmin.describe('lab').migrationPending,false);
});

test('an unreadable environment cannot make a path unique; deferred rows survive missing settings and retry on restart',async t=>{
  const dir=directory(t),extra=directory(t);
  oldCatalog(dir);
  const registry=registry04(dir,extra);
  registry.rows.push({...second(),path:dir});
  registry.directories.delete('e2');
  const config={workspaceDirectory:dir};
  const first=start(t,dir,registry,config);
  const {choices,bound,migrationPending}=first.workspaceAdmin.describe('lab');
  assert.equal(migrationPending,true);
  assert.deepEqual(bound,[]);
  assert.equal(choices[1].path,'');
  assert.deepEqual(choices[1].paths,[]);
  await first.close();
  const missing=start(t,dir,registry);
  assert.equal(missing.workspaceAdmin.describe('lab').migrationPending,true);
  await missing.close();
  registry.directories.set('e2',[extra,dir]);
  const resumed=start(t,dir,registry,config);
  assert.deepEqual(resumed.store.boundWorkspaces('lab'),['one']);
  assert.equal(resumed.workspaceAdmin.describe('lab').migrationPending,false);
});

test('explicit owner choice on a pending environment wins over a subsequently resolved legacy directory',async t=>{
  const dir=directory(t),extra=directory(t);
  oldCatalog(dir);
  const registry=registry04(dir,extra);
  registry.rows.push(second());
  registry.directories.delete('e1');
  const config={workspaceDirectory:dir};
  const first=start(t,dir,registry,config);
  assert.equal(first.workspaceAdmin.describe('lab').migrationPending,true);
  await first.human('workspace.bind',{envId:'lab',workspaceId:'two'});
  await first.close();
  registry.directories.set('e1',[dir]);
  const resumed=start(t,dir,registry,config);
  assert.deepEqual(resumed.store.boundWorkspaces('lab'),['two']);
});

test('ID-only legacy settings still work without any directory service; conflicting saved IDs cannot grant access',async t=>{
  const dir=directory(t);
  const registry={list:()=>[{id:'one',title:'title',defaultEnvironmentId:'absent',sessionIds:[]}],archivedSessionIds:[]};
  oldCatalog(dir);
  const first=start(t,dir,registry,{workspaceId:'one'});
  assert.deepEqual(first.store.boundWorkspaces('lab'),['one']);
  await first.close();
  const other=directory(t);
  oldCatalog(other);
  writeFileSync(join(other,'workspace-binding.json'),JSON.stringify({workspaceId:'other'}));
  const conflict=start(t,other,registry,{workspaceId:'one'});
  assert.deepEqual(conflict.store.boundWorkspaces('lab'),[]);
  assert.equal(conflict.workspaceAdmin.describe('lab').migrationPending,true);
});

test('bind/unbind recheck all displayed directories and availability before writing; removed IDs remain removable',async t=>{
  const dir=directory(t),extra=directory(t),newDir=directory(t);
  const registry=registry04(dir,extra);
  const service=start(t,dir,registry);
  const envId='default',workspaceId='one';
  const bind=(expectedWorkspace)=>service.human('workspace.bind',{envId,workspaceId,expectedWorkspace});
  const unbind=(expectedWorkspace)=>service.human('workspace.unbind',{envId,workspaceId,expectedWorkspace});
  const view=()=>({...service.workspaceAdmin.describe(envId).choices[0],available:true});
  const initial=view();
  registry.directories.set('e1',[dir,newDir]);
  await assert.rejects(bind(initial),/已变化/);
  assert.deepEqual(service.store.boundWorkspaces(envId),[]);
  const updated=view();
  await bind(updated);
  registry.rows[0].title='新标题';
  await assert.rejects(unbind(updated),/已变化/);
  const renamed=view();
  registry.rows.pop();
  await assert.rejects(unbind(renamed),/已变化/);
  const [removed]=service.workspaceAdmin.describe(envId).bound;
  assert.deepEqual(removed,{id:workspaceId,name:workspaceId,path:'',paths:[],available:false});
  assert.deepEqual((await unbind(removed)).bound,[]);
});

test('interrupting migration between catalog and grant commits cannot restore an unscoped grant',async t=>{
  const dir=directory(t),extra=directory(t);
  oldCatalog(dir);
  const service=new EnvironmentService({directory:dir});
  t.after(()=>service.close());
  const target={hostId:'host',identityId:'ops',user:'owner',signature:'pin',isDefault:true};
  service.grants.registerChat('first');
  const request=service.grants.request('first',target,{kind:'connect'});
  service.grants.decide(request.id,true,target);
  service.store.deferWorkspaceBindings('confirm');
  await service.close();
  const resumed=start(t,dir,registry04(dir,extra),{workspaceDirectory:dir});
  assert.equal(resumed.workspaceAdmin.describe('lab').migrationPending,true);
  resumed.workspaceAdmin.bind('lab','one');
  assert.equal(resumed.grants.check('first',target).status,'ask');
  assert.equal(resumed.grants.getRequest(request.id).status,'cancelled');
});
