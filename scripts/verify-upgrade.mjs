// Compare with a user-supplied, trusted, extracted 0.1.12-rc.15 tree.
// Both versions operate on the same temporary plugin data, never on user data.
import {mkdtemp,readFile,rm,realpath} from 'node:fs/promises';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {tmpdir} from 'node:os';
import assert from 'node:assert/strict';
import {EnvironmentService} from '../lib/service.mjs';
import {WorkspaceGate} from '../dsh/workspace.js';
import {bindWorkspaceAdmin} from '../dsh/workspace-admin.js';

assert.ok(process.argv[2],'Pass the extracted rc.15 plugin root');
const previous=await realpath(process.argv[2]);
const meta=JSON.parse(await readFile(join(previous,'package.json'),'utf8'));
assert.equal(meta.name,'dsh-environment-manager');
assert.equal(meta.version,'0.1.12-rc.15');
const {EnvironmentService:Original}=await import(pathToFileURL(join(previous,'lib/service.mjs')));
const directory=await mkdtemp(join(tmpdir(),'env-rc15-'));
try{
  const original=new Original({directory});
  let data;
  try{
    original.store.putEnvironment({id:'lab',name:'联调'});
    original.store.putHost({id:'device',name:'设备一',envId:'lab',address:'127.0.0.1'});
    original.linkWorkspace('lab','one');
    original.linkWorkspace('lab','two');
    original.linkWorkspace('default','two');
    data=original.store.snapshot();
  }finally{await original.close();}
  const key=await readFile(join(directory,'vault.key'));
  for(const multi of [false,true,true]){
    const rows=['one','two','other'].map(id=>({id,title:'联调',sessionIds:[id+'-chat'],
      ...(multi?{defaultEnvironmentId:id}:{path:join(directory,id)})}));
    const registry={list:()=>rows,archivedSessionIds:[]};
    if(multi)registry.environments={
      mainDirectory:id=>join(directory,id),
      get:id=>({resources:[{kind:'dir',path:join(directory,id)},{kind:'dir',path:directory}]})
    };
    const updated=new EnvironmentService({directory});
    try{
      const gate=new WorkspaceGate(registry,directory);
      bindWorkspaceAdmin(updated,gate);
      updated.syncWorkspaceChats(gate.memberships());
      assert.deepEqual(updated.store.snapshot(),data);
      assert.deepEqual(await readFile(join(directory,'vault.key')),key);
      assert.equal(updated.store.workspaceMigrationPending(),false);
      const view=updated.workspaceAdmin.describe('lab');
      assert.deepEqual(view.bound.map(w=>w.id),['one','two']);
      assert.equal(view.bound[0].paths.length,multi?2:1);
      assert.deepEqual(updated.store.boundWorkspaces('default'),['two']);
      for(const id of ['one','two','other']){
        assert.deepEqual(updated.catalogForWorkspace(id).hosts.map(h=>h.id),id==='other'?[]:['device']);
      }
    }finally{await updated.close();}
  }
  console.log('rc.15 → current · inventory, vault key, bindings, authorization isolation and restart passed');
}finally{await rm(directory,{recursive:true,force:true});}
