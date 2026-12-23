import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {randomUUID} from 'node:crypto';
import {Store} from '../lib/store.mjs';
import {chatInventory} from '../lib/chat-inventory.mjs';

function setup(t) {
  const directory=mkdtempSync(join(tmpdir(),'vrp-inventory-'));
  const store=new Store(directory);
  t.after(()=>{store.close();rmSync(directory,{recursive:true,force:true});});
  return store;
}
const node={id:'tor',name:'TOR',address:'192.0.2.1',kind:'physical',identities:[{user:'root'}]};
const hostKey='SHA256:'+'B'.repeat(43);
const sourceNode={externalId:'switch-1',name:'TOR',address:'192.0.2.2'};

test('legacy terminals default to Bash and changing the terminal preserves pin and workspace',t=>{
  const s=setup(t);
  s.putHost({...node,hostKey,elevation:{user:'root'}});
  s.linkWorkspace('default','lab');
  s._write(state=>{delete state.hosts[0].terminalType;});
  assert.equal(s.getHost(node.id).terminalType,'bash');
  assert.equal(s.snapshot().hosts[0].terminalType,'bash');
  for(const value of ['network','',null,{},42])assert.throws(()=>s.putHost({id:node.id,terminalType:value}),/终端类型/);
  const updated=s.putHost({id:node.id,terminalType:'vrp'});
  assert.equal(updated.kind,'physical');
  assert.equal(updated.hostKey,hostKey);
  assert.deepEqual(s.boundWorkspaces('default'),['lab']);
  assert.equal(s.snapshot().hosts[0].elevation,null);
  assert.throws(()=>s.putHost({id:node.id,elevation:{user:'root'}}),/切换/);
  const targets=()=>[{hostId:node.id,identityId:'default',canSwitchRoot:true}];
  const grants={getMode:()=> 'ask',check:()=>({status:'ask'})};
  const [row]=chatInventory(s.snapshot(),targets,grants,'chat',{}).hosts;
  assert.equal(row.terminalType,'vrp');
  assert.equal(row.canSwitchRoot,false);
  assert.equal(row.identities[0].canSwitchRoot,false);
  s.putHost({id:node.id,terminalType:'bash'});
  assert.equal(s.snapshot().hosts[0].elevation.user,'root');
});

test('portable inventories carry terminal type and legacy rows never demote an existing switch',t=>{
  const s=setup(t);
  s.putHost({...node,terminalType:'vrp',hostKey});
  for(const format of ['csv','json']){
    const copy=setup(t);
    const input=s.exportInventory(format);
    assert.equal(s.importInventory(format,input).unchanged,1);
    assert.equal(copy.importInventory(format,input).created,1);
    assert.equal(copy.getHost(node.id).terminalType,'vrp');
    assert.equal(copy.getHost(node.id).hostKey,'');
  }
  s.importInventory('json',JSON.stringify({schemaVersion:1,hosts:[node]}));
  s.importInventory('csv','id,name,address\ntor,TOR,192.0.2.1\nold,Server,192.0.2.4');
  assert.equal(s.getHost(node.id).terminalType,'vrp');
  assert.equal(s.getHost('old').terminalType,'bash');
  assert.throws(()=>s.importInventory('csv','id,name,address,terminalType\ntor,TOR,192.0.2.1,other'),/终端类型/);
  assert.throws(()=>s.importInventory('csv','id,name,address,terminalType\ntor,TOR,192.0.2.1,bash\ntor,TOR,192.0.2.1,vrp'),/属性不一致/);
});

test('provider terminal declarations, per-environment overrides and reset survive repeated imports',t=>{
  const s=setup(t);
  s.putEnvironment({id:'other',name:'Other'});
  for(const id of ['lab','peer'])s.configureProvider({id,environmentIds:['default','other']});
  const prepare=(source,envId,changes={})=>s.prepareImport(source,{
    envId,mode:'replace',complete:true,requestId:randomUUID(),hosts:[{...sourceNode,...changes}],
    base:s.importTargets(source).find(target=>target.envId===envId).base
  });
  const sync=(source,envId,changes)=>s.finishImport(source,prepare(source,envId,changes)).changes[0].id;
  const id=sync('lab','default');
  const other=sync('lab','other');
  const peer=sync('peer','default');
  const pending=prepare('lab','default');
  s.putHost({id,terminalType:'vrp'});
  assert.throws(()=>s.finishImport('lab',pending),err=>err.code==='STALE_TARGET');
  assert.throws(()=>s.putHost({id,name:'renamed',terminalType:'bash'}),/来源插件管理/);
  s.putHost({id,hostKey});
  sync('lab','default',{name:'upstream rename'});
  assert.equal(s.getHost(id).terminalType,'vrp');
  assert.equal(s.getHost(id).sourceTerminalType,'bash');
  assert.equal(s.getHost(id).hostKey,hostKey);
  assert.equal(s.getHost(other).terminalType,'bash');
  assert.equal(s.getHost(peer).terminalType,'bash');
  for(const format of ['json','csv']){
    const serialized=s.exportInventory(format);
    assert.doesNotMatch(serialized,/sourceTerminalType/);
    assert.equal(s.importInventory(format,serialized).unchanged,3);
  }
  assert.throws(()=>prepare('lab','default',{terminalType:'other'}),/终端类型/);
  assert.throws(()=>prepare('lab','default',{sourceTerminalType:'bash'}),/不支持字段/);
  sync('lab','default',{terminalType:'vrp'});
  s.putHost({id,terminalType:'bash'});
  sync('lab','default');
  assert.equal(s.getHost(id).terminalType,'bash');
  assert.equal(s.getHost(id).sourceTerminalType,'vrp');
  const restored=s.putHost({id,terminalType:null});
  assert.equal(restored.terminalType,'vrp');
  assert.equal(restored.sourceTerminalType,undefined);
  sync('lab','default',{terminalType:'bash'});
  assert.equal(s.getHost(id).terminalType,'bash');
});

test('legacy provider updates retain an override and detach keeps the resolved terminal',t=>{
  const s=setup(t);
  s.configureProvider({id:'lab',environmentIds:['default']});
  const sync=(revision,changes={})=>s.syncProvider('lab',{schemaVersion:1,mode:'full',revision,
    hosts:[{...sourceNode,...changes}]}).changes[0].id;
  const id=sync(1,{terminalType:'vrp'});
  sync(2);
  assert.equal(s.getHost(id).terminalType,'vrp');
  s.putHost({id,terminalType:'vrp'});
  sync(3,{terminalType:'bash'});
  assert.equal(s.getHost(id).terminalType,'vrp');
  assert.equal(s.getHost(id).sourceTerminalType,'bash');
  s.removeProvider('lab');
  assert.equal(s.getHost(id).source,'manual');
  assert.equal(s.getHost(id).terminalType,'vrp');
  assert.equal(s.getHost(id).sourceTerminalType,undefined);
});
