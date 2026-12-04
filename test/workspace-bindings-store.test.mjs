import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import test from 'node:test';
import {Worker} from 'node:worker_threads';
import {Store} from '../lib/store.mjs';

function temp(t) {
  const dir=mkdtempSync(join(tmpdir(),'dsh-workspace-bindings-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  return dir;
}
function legacyCatalog(dir,envIds) {
  const db=new DatabaseSync(join(dir,'environment.sqlite'));
  try {
    db.exec('CREATE TABLE catalog(id INTEGER PRIMARY KEY CHECK(id=1),body TEXT NOT NULL)');
    db.prepare('INSERT INTO catalog(id,body) VALUES(1,?)').run(JSON.stringify({
      schemaVersion:1,environments:envIds.map(id=>({id,name:id})),hosts:[],credentials:[],shortcuts:[],
      policies:{},providers:[],receipts:{},sourceLoginRefs:{}
    }));
  } finally {db.close();}
}

test('one-time upgrade only binds pre-upgrade environments; removals, new environments and owner edits win',t=>{
  const dir=temp(t);
  legacyCatalog(dir,['keep','gone','custom']);
  let store=new Store(dir);
  try {
    store.putEnvironment({id:'new',name:'new'});
    const old=store.previewRemoval('environment','gone');
    store.confirmRemoval('environment','gone',old.ticket);
    store.putEnvironment({id:'gone',name:'new environment using old ID'});
    store.linkWorkspace('custom','other');
    // Capture was made at the first (standalone) open; migration can be completed later by DSH.
    store.close();
    store=new Store(dir);
    assert.equal(store.migrateWorkspaceBindings('old:workspace'),1);
    assert.deepEqual(store.boundWorkspaces('keep'),['old:workspace']);
    assert.deepEqual(store.boundWorkspaces('gone'),[]);
    assert.deepEqual(store.boundWorkspaces('new'),[]);
    assert.deepEqual(store.boundWorkspaces('custom'),['other']);
    store.unlinkWorkspace('keep','old:workspace');
    store.close();
    store=new Store(dir);
    assert.equal(store.migrateWorkspaceBindings('old:workspace'),0);
    assert.deepEqual(store.boundEnvironmentIds('old:workspace'),[]);
  } finally {store.close();}
});

test('fresh, deleted and unpinned inventories never infer a workspace',t=>{
  const fresh=new Store(temp(t));t.after(()=>fresh.close());
  fresh.putEnvironment({id:'fresh',name:'fresh'});
  assert.equal(fresh.migrateWorkspaceBindings('later-config'),0);
  assert.deepEqual(fresh.boundWorkspaces('default'),[]);
  const oldDir=temp(t);legacyCatalog(oldDir,['existing']);
  const old=new Store(oldDir);t.after(()=>old.close());
  assert.equal(old.migrateWorkspaceBindings(null),0);
  assert.equal(old.migrateWorkspaceBindings('a'),0);
  assert.deepEqual(old.boundWorkspaces('existing'),[]);
  assert.throws(()=>old.linkWorkspace('missing','a'),/环境不存在/);
  assert.throws(()=>old.unlinkWorkspace('existing',''),/工作区/);
});

test('workspace links belong to their environment and stay out of portable/provider inventory',t=>{
  const s=new Store(temp(t));t.after(()=>s.close());
  s.putEnvironment({id:'env',name:'old'});
  assert.equal(s.linkWorkspace('env','ws-private-a'),true);
  assert.equal(s.linkWorkspace('env','ws-private-a'),false);
  s.linkWorkspace('default','ws-private-a');
  s.linkWorkspace('env','ws-private-b');
  assert.deepEqual(s.boundEnvironmentIds('ws-private-a'),['default','env']);
  assert.deepEqual(s.boundWorkspaces('env'),['ws-private-a','ws-private-b']);
  assert.throws(()=>s.putEnvironment({id:'env',name:'bad',workspaceIds:['arbitrary']}),/不支持字段/);
  const data={schemaVersion:1,environments:[{id:'env',name:'imported'}],hosts:[]};
  assert.throws(()=>s.importInventory('json',JSON.stringify({...data,environments:[{...data.environments[0],workspaceIds:['arbitrary']}]})),/不支持字段/);
  s.importInventory('json',JSON.stringify(data));
  s.putHost({id:'machine',name:'node',envId:'env',address:'127.0.0.1'});
  for(const format of ['json','csv'])assert.doesNotMatch(s.exportInventory(format),/ws-private|workspaceIds/);
  s.configureProvider({id:'upstream',environmentIds:['env'],credentialMap:{}});
  const host={name:'from provider',envId:'env',externalId:'remote-id',address:'127.0.0.1'};
  const sync={schemaVersion:1,mode:'full',revision:1,hosts:[host]};
  assert.throws(()=>s.syncProvider('upstream',{...sync,hosts:[{...host,workspaceIds:['arbitrary']}]}),/不支持字段/);
  s.syncProvider('upstream',sync);
  assert.deepEqual(s.boundWorkspaces('env'),['ws-private-a','ws-private-b']);
  const stale=s.previewRemoval('environment','env');
  assert.equal(s.unlinkWorkspace('env','ws-private-a'),true);
  assert.equal(s.unlinkWorkspace('env','ws-private-a'),false);
  assert.equal(s.getHost('machine').envId,'env');
  assert.throws(()=>s.confirmRemoval('environment','env',stale.ticket),/已变化/);
  const current=s.previewRemoval('environment','env');
  s.confirmRemoval('environment','env',current.ticket);
  s.putEnvironment({id:'env',name:'new'});
  assert.deepEqual(s.boundWorkspaces('env'),[]);
  assert.deepEqual(s.boundWorkspaces('default'),['ws-private-a']);
});

test('concurrent additive links do not overwrite a sibling workspace',async t=>{
  const dir=temp(t);
  const s=new Store(dir);t.after(()=>s.close());
  const module=new URL('../lib/store.mjs',import.meta.url).href;
  const script=`
    const {workerData}=require('node:worker_threads');
    (async()=>{
      const {Store}=await import(workerData.module);
      const s=new Store(workerData.dir);
      try {for(const ws of workerData.workspaces)s.linkWorkspace('default',ws);}
      finally {s.close();}
    })().catch(error=>{process.exitCode=1;console.error(error);});
  `;
  const run=workspaces=>new Promise((resolve,reject)=>{
    const w=new Worker(script,{eval:true,workerData:{dir,module,workspaces}});
    w.on('error',reject);w.on('exit',code=>code?reject(new Error('worker exited with '+code)):resolve());
  });
  await Promise.all([run(['a','shared','c']),run(['b','shared','d'])]);
  assert.deepEqual(s.boundWorkspaces('default'),['a','b','c','d','shared']);
});
