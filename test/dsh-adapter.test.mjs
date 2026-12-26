import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {realpath} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Readable} from 'node:stream';
import {WorkspaceGate,isFullyQualified} from '../dsh/workspace.js';
import {HumanAnswers,ROUTE} from '../dsh/browser-route.js';

test('Windows data and workspace paths require a drive root or UNC share',()=>{
  for (const path of ['C:\\Work Space\\环境','d:/projects','\\\\server\\share\\project']) {
    assert.equal(isFullyQualified(path,'win32'),true,path);
  }
  for (const path of ['\\data','/data','C:data','.\\data','data']) {
    assert.equal(isFullyQualified(path,'win32'),false,path);
  }
  assert.equal(isFullyQualified('/data','linux'),true);
});

test('configured workspace matches the host registry canonical path',async()=>{
  const dir=mkdtempSync(join(tmpdir(),'Env-Workspace-'));
  try {
    const path=await realpath(dir);
    const registry={list:()=>[{id:'workspace',path,sessionIds:['chat']}],archivedSessionIds:[]};
    // A common spelling in Windows DSH configuration uses forward slashes and a lowercase drive.
    const configured=process.platform==='win32'?dir.replace(/^[A-Z]:/,d=>d.toLowerCase()).replaceAll('\\','/'):dir;
    const gate=new WorkspaceGate(registry,dir,{workspaceDirectory:configured+'/'});
    assert.equal(gate.legacyWorkspace(),'workspace');
    if (process.platform==='win32') {
      assert.equal(new WorkspaceGate(registry,dir,{workspaceDirectory:'\\data'}).legacyWorkspace(),null);
    }
  } finally {rmSync(dir,{recursive:true,force:true});}
});

test('live registry admits multiple workspaces, rejects archived and ambiguous chats, and uses old pins only for migration',()=>{
  const dir=mkdtempSync(join(tmpdir(),'env-dsh-'));
  try {
    const p={id:'one',path:dir,sessionIds:['a']},other={id:'two',path:'/else',sessionIds:['b']};
    let list=[p];const registry={list:()=>list,archivedSessionIds:[]};
    const gate=new WorkspaceGate(registry,dir);
    assert.equal(gate.accept({id:'a',session:{id:'a'}}),'one');
    assert.throws(()=>gate.accept({id:'b',session:{id:'a'}}));
    assert.equal(gate.legacyWorkspace(),null);
    list=[p,other];
    assert.equal(gate.workspaceFor('b'),'two');
    other.sessionIds.push('a');
    assert.equal(gate.workspaceFor('a'),null);
    assert.deepEqual([...gate.memberships()],[['b','two']]);
    other.sessionIds.pop();
    registry.archivedSessionIds=['a'];
    assert.equal(gate.sessionAllowed('a'),false);
    writeFileSync(join(dir,'workspace-binding.json'),JSON.stringify({workspaceId:'one'}));
    assert.equal(new WorkspaceGate(registry,dir,{workspaceId:'two'}).legacyWorkspace(),null);
    const restored=new WorkspaceGate(registry,dir);
    assert.equal(restored.legacyWorkspace(),'one');
    assert.equal(restored.workspaceFor('b'),'two');
    list=[other];
    assert.equal(restored.legacyWorkspace(),'one');
  } finally {rmSync(dir,{recursive:true,force:true});}
});

test('legacy migration requires agreement between the saved pin, configured id and canonical directory',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'env-legacy-conflict-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const second=mkdtempSync(join(dir,'other-'));
  const one=await realpath(dir),two=await realpath(second);
  const projects=[{id:'a',path:one},{id:'b',path:two}];
  const legacy=config=>new WorkspaceGate({list:()=>projects},dir,config).legacyWorkspace();
  assert.equal(legacy({workspaceDirectory:two}),'b');
  assert.equal(legacy({workspaceId:'a',workspaceDirectory:two}),null);
  assert.equal(legacy({workspaceId:'a',workspaceDirectory:one}),'a');
  assert.equal(legacy({workspaceId:'unknown'}),null);
  const file=join(dir,'workspace-binding.json');
  writeFileSync(file,JSON.stringify({workspaceId:'a'}));
  assert.equal(legacy({workspaceId:'b'}),null);
  assert.equal(legacy({workspaceDirectory:two}),null);
  assert.equal(legacy({workspaceId:'a',workspaceDirectory:two}),null);
  assert.equal(legacy({workspaceId:'a',workspaceDirectory:one}),'a');
  projects.shift();
  assert.equal(legacy({workspaceDirectory:one}),null);
  assert.equal(legacy({}),'a','an isolated durable pin is removable even if its workspace is gone');
  writeFileSync(file,JSON.stringify({workspaceId:' invalid '}));
  assert.equal(legacy({workspaceId:'b'}),null,'an invalid pin cannot fall through to a different workspace');
});

test('browser owner only, exact session and one-shot challenge, cancellation, independent pending requests',async()=>{
  const answers=new HumanAnswers();const browser={principal:{kind:'owner'}},automation={principal:{kind:'owner'}};
  let current=browser,allowed=true;
  const gate={sessionAllowed:id=>allowed && id==='c'};
  const handle=answers.handle({admit:()=>({peer:current}),browserPeer:browser},gate);
  async function call(method='GET',p=null,session='c',origin='http://127.0.0.1:3080'){
    const req=Readable.from(p?[Buffer.from(JSON.stringify(p))]:[]);
    Object.assign(req,{method,url:ROUTE+'?session='+session,headers:{host:'127.0.0.1:3080',
      ...(origin===null?{}:{origin}), 'content-type':'application/json','x-dsh-environment-ui':'1'}});
    const res={writeHead(code){this.code=code;},end(s){this.json=JSON.parse(s);}};
    await handle(req,res);return res;
  }
  const ac=new AbortController();
  const promise=answers.ask('c',{id:'p1',command:'uptime'},ac.signal);
  current=automation;assert.equal((await call()).code,403);current=browser;
  assert.deepEqual((await call('GET',null,'other')).json.requests,[]);
  const rows=(await call()).json.requests;assert.equal(rows.length,1);
  const p={id:'p1',chatId:'c',challenge:rows[0].challenge,allow:true};
  assert.equal((await call('POST',p,'c','https://third.party')).code,403);
  assert.equal((await call('POST',{...p,chatId:'other'})).code,409);
  assert.equal((await call('POST',{...p,challenge:'junk'})).code,409);
  allowed=false;assert.equal((await call('POST',p)).code,409);allowed=true;
  assert.equal((await call('POST',p)).code,200);
  assert.equal(await promise,true);
  assert.equal((await call('POST',p)).code,409);
  const desktop=answers.ask('c',{id:'p-desktop',command:'date'},ac.signal);
  const desktopRow=(await call()).json.requests.find(row=>row.id==='p-desktop');
  assert.equal((await call('POST',{id:'p-desktop',chatId:'c',challenge:desktopRow.challenge,allow:true},'c',null)).code,200);
  assert.equal(await desktop,true);
  assert.equal((await call('POST',{id:'p-desktop',chatId:'c',challenge:desktopRow.challenge,allow:true},'c',null)).code,409);
  const canceled=answers.ask('c',{id:'p2'},ac.signal);
  ac.abort();assert.equal(await canceled,undefined);
  assert.deepEqual((await call()).json.requests,[]);
  let bound=true;
  const unbound=answers.ask('c',{id:'p3'},undefined,()=>bound);
  const [offer]=(await call()).json.requests;
  bound=false;
  assert.deepEqual((await call()).json.requests,[]);
  assert.equal((await call('POST',{id:offer.id,chatId:'c',challenge:offer.challenge,allow:true})).code,409);
  answers.clear();assert.equal(await unbound,undefined);
});

test('native host binds providers to scoped capabilities, rejects stale tool context and cleans up routes',async()=>{
  const {apply}=await import('../dsh/host.js');
  const dir=mkdtempSync(join(tmpdir(),'env-dsh-host-'));
  const cleanups=[],definitions=new Map(),routes=new Map(),sections=new Map(),events=new Map();
  const agent={id:'c',session:{id:'c'}}, ambient={id:'alien',session:{id:'alien'}};
  const projects=[{id:'w',path:dir,sessionIds:['c']},{id:'other',path:'/other',sessionIds:[]}];
  const browser={principal:{kind:'owner'}};
  let sink,detached=false;
  const scope={
    workspaceRegistry:{list:()=>projects,archivedSessionIds:[]},
    agents:{get:id=>id==='c'?agent:ambient},
    tools:{register(tool,options){definitions.set(tool.name,{tool,options});},
      executable(name,scope,toolSet){return toolSet?.view(scope).get(name);}},
    systemPrompt:{section(s){sections.set(s.name,s);}},
    connection:{admit:()=>({peer:browser}),browserPeer:browser},
    webServer:{register({path,handler}){routes.set(path,handler);return ()=>routes.delete(path);}},
    inventorySource:{attachEnvironmentSink(s){sink=s;return ()=>{detached=true;};}},
    get(name){return this[name];},provide(name,value){this[name]=value;},
    inject(keys,create){if(keys.every(k=>this[k]))create(this);},
    on(name,listener){events.set(name,listener);},effect(effect){const dispose=effect();if(dispose)cleanups.push(dispose);}
  };
  try{
    await apply(scope,{dataDir:dir,consolePort:0,providerServices:{supplier:'inventorySource'}});
    assert.equal(definitions.size,13);
    assert.deepEqual(definitions.get('env_terminal_state').tool.parameters.required,['hostId','identityId']);
    assert.deepEqual(definitions.get('env_interact').tool.parameters.required,['hostId','identityId','runId','inputToken']);
    assert.equal(definitions.has('env_commands'),false);
    assert.ok(definitions.has('env_connect') && definitions.has('env_switch_root'));
    assert.equal(definitions.has('env_elevate'),false);
    const run=definitions.get('env_run').tool;
    assert.deepEqual(run.parameters.required,['hostId','identityId','command']);
    assert.deepEqual(Object.keys(run.parameters.properties),[...run.parameters.required,'mode','purpose','planId','timeout','expect_end_str']);
    const plan=definitions.get('env_approve_plan').tool;
    assert.deepEqual(plan.parameters.required,['hostId','identityId','commands']);
    assert.match(plan.parameters.properties.commands.description,/2 至 12 条/);
    assert.deepEqual(plan.parameters.properties.commands.items,{type:'string'});
    assert.equal(run.parameters.additionalProperties,false);
    assert.deepEqual(run.parameters.properties.mode.enum,['native','isolated']);
    assert.equal(existsSync(join(dir,'workspace-binding.json')),false,'a background sweep is not an operator workspace selection');
    assert.ok(routes.has('/dsh-environment-manager/console/'));
    assert.ok(routes.has('/dsh-environment-manager/browser'));
    const {tool,options}=definitions.get('env_targets');
    assert.equal(options.when({agent:ambient}),false);
    const execution={agent,signal:new AbortController().signal,callId:'call',token:Symbol('outer tool')};
    const discovery=definitions.get('env_inventory');
    const hint=sections.get('dsh-environment-manager:inventory').text;
    const toolSet={view:subject=>subject===agent?new Map([...definitions].map(([name,{tool}])=>[name,tool])):new Map()};
    assert.equal(hint({agent,scope:agent}), '');
    assert.equal(hint({agent:ambient,scope:ambient,toolSet}), '');
    assert.equal(hint({agent,scope:agent,toolSet:{view:()=>new Map()}}), '');
    const guidance=hint({agent,scope:agent,toolSet});
    for(const part of ['env_inventory','env_switch_root','环境变量','effectiveUser','loginUser','连接已重建','完整脚本','env_approve_plan','planId'])
      assert.ok(guidance.includes(part),part);
    assert.doesNotMatch(guidance,/runAs|env_elevate/);
    const onlyRun=hint({agent,scope:agent,toolSet:{view:()=>new Map([['env_run',run]])}});
    assert.match(onlyRun,/环境变量/);
    assert.doesNotMatch(onlyRun,/env_switch_root|env_inventory|env_approve_plan|env_interact|env_terminal_state|env_connect/);
    assert.equal(hint({agent,scope:agent,toolSet:{view:()=>new Map([['env_run',{name:'env_run'}]])}}),'');
    for(const commands of ['pwd',[],['pwd'],['pwd',{}],Array(13).fill('pwd')])
      await assert.rejects(plan.execute({hostId:'any',identityId:'login',commands},execution),/工具参数无效/);
    await assert.rejects(run.execute({hostId:'any',identityId:'login',command:'pwd',planId:[]},execution),/工具参数无效/);
    assert.deepEqual(discovery.tool.parameters.required,[]);
    assert.equal(discovery.options.when({agent}),true);
    assert.deepEqual(JSON.parse(await discovery.tool.execute({},execution)).hosts,[]);
    assert.equal(existsSync(join(dir,'workspace-binding.json')),false);
    await assert.rejects(discovery.tool.execute({cursor:15},execution),/参数/);
    assert.deepEqual(JSON.parse(await tool.execute({},execution)),[]);
    await assert.rejects(tool.execute({chatId:'alien'},execution),/参数/);
    await assert.rejects(tool.execute({},{...execution,agent:{...agent}}),/真实/);
    await assert.rejects(scope.environmentManager.invoke(execution,'targets',{}),/真实/);
    await events.get('tools/execute')(execution,async ()=>{
      await assert.rejects(scope.environmentManager.invoke(execution,'elevate',{}),/switch_root/);
      projects[0].sessionIds=[];projects[1].sessionIds=['c'];
      await assert.rejects(scope.environmentManager.invoke(execution,'targets',{}),/工作区已改变/);
      await assert.rejects(tool.execute({},execution),/工作区已改变/);
      projects[0].sessionIds=['c'];projects[1].sessionIds=[];
    });
    const owner=routes.get('/dsh-environment-manager/console/api');
    async function save(op,args) {
      const req=Readable.from([Buffer.from(JSON.stringify({op,args}))]);
      Object.assign(req,{method:'POST',url:'/dsh-environment-manager/console/api',
        headers:{host:'localhost',origin:'http://localhost','x-dsh-console':'1','content-type':'application/json'}});
      const res={writeHead(code){this.code=code;},end(value){this.json=JSON.parse(value);}};
      await owner(req,res);
      assert.equal(res.code,200,res.json?.error);
      return res.json.result;
    }
    await save('environment.put',{environment:{id:'lab',name:'联调环境'}});
    await save('credential.put',{credential:{id:'demo',name:'测试账号',type:'password',password:'local-fixture'}});
    await save('host.put',{host:{id:'pending-pin',envId:'lab',name:'待核验',address:'127.0.0.1',
      port:1,kind:'vm',defaultIdentityId:'ops',identities:[{id:'ops',user:'ops',credentialId:'demo'}]}});
    assert.deepEqual(JSON.parse(await discovery.tool.execute({},execution)).hosts,[]);
    await save('workspace.bind',{envId:'lab',workspaceId:'w'});
    const policy=definitions.get('env_check_command').tool;
    await assert.rejects(policy.execute({hostId:'pending-pin',identityId:'ops'},execution),/参数/);
    const checked=JSON.parse(await policy.execute({hostId:'pending-pin',identityId:'ops',command:'cat /etc/resolv.conf'},execution));
    assert.equal(checked.allowed,true);
    const [untrusted]=JSON.parse(await tool.execute({},execution));
    assert.equal(untrusted.hostKeyStatus,'unverified');
    assert.equal(untrusted.credentialConfigured,true);
    assert.equal(untrusted.ready,false);
    assert.equal(JSON.parse(await discovery.tool.execute({query:'联调环境'},execution)).hosts[0].hostId,'pending-pin');
    assert.equal(hint({agent,scope:agent,toolSet}).includes('联调环境'),false);
    await assert.rejects(run.execute({hostId:'pending-pin',identityId:'ops',command:'hostname',runAs:'root'},execution),
      /runAs 已移除.*env_switch_root/);
    await assert.rejects(run.execute({hostId:'pending-pin',identityId:'ops',command:'hostname'},execution),
      /尚未确认.*\.\/\?dshEnvVerifyHost=pending-pin/);
    const snapshot=await save('snapshot',{});
    assert.equal(snapshot.pending.length,0);
    assert.ok(!snapshot.hosts.find(h=>h.id==='pending-pin').hostKey);
    assert.equal(snapshot.connections.length,0);
    const envelope={schemaVersion:1,mode:'partial',revision:1,hosts:[]};
    assert.throws(()=>sink.sync(envelope,{preview:true}),/未配置此来源/);
    // 能力对象带绑定的来源标识，来源插件据此精确路由（见 dsh/host.js bindProviders）。
    assert.deepEqual(Object.keys(sink),['source','sync']);
    assert.equal(sink.source,'supplier');
    const {registerInventorySource}=await import('../dsh/provider.js');
    let connector;
    registerInventorySource(scope,'new-source',{name:'测试来源',mappingVersion:()=> 'mapping-1',
      collectInventory:async()=>({complete:true,hosts:[]}),
      attachEnvironmentSink(s){connector=s;return ()=>{if(connector===s)connector=null;};}});
    assert.deepEqual(await connector.listImportTargets(),[]);
    await save('provider.configure',{provider:{id:'new-source',environmentIds:['default']}});
    const [target]=await connector.listImportTargets();
    assert.equal(target.envId,'default');assert.equal(target.source,'new-source');
    const preview=await save('import.collect',{source:'new-source',envId:target.envId,requestId:'test-browser',mode:'replace'});
    assert.equal(preview.status,'preview');
    const result=await connector.commitImport({envId:target.envId,requestId:preview.requestId,ticket:preview.ticket});
    assert.equal(result.version,1);

  } finally {
    for(const dispose of cleanups.reverse())await dispose();
    rmSync(dir,{recursive:true,force:true});
  }
  assert.equal(routes.size,0);
  assert.equal(detached,true);
  assert.throws(()=>sink.sync({}),/disconnected/);
});

test('0.3 registry keeps tools scoped and guidance pinned to the live step',async t=>{
  const {apply}=await import('../dsh/host.js');
  const dir=mkdtempSync(join(tmpdir(),'env-dsh-030-'));
  const agent={id:'source',session:{id:'source'}};
  const other={id:'other',session:{id:'other'}};
  const registry={list:()=>[{id:'workspace',path:dir,sessionIds:['source']}],archivedSessionIds:[]};
  const cleanups=[];
  let source,hint,replacement;
  const ctx={
    agents:{get:id=>id===agent.id?agent:other},
    workspaceRegistry:registry,
    tools:{
      include(view){source=view;},
      get(name,scope){return replacement??source.get(name,scope);},
      setHosts(){}
    },
    systemPrompt:{section(section){hint=section.text;}},
    inject(keys,run){if(keys.every(k=>this[k]))run(this);},
    on(){},provide(name,value){this[name]=value;},
    effect(create){cleanups.push(create());}
  };
  t.after(async()=>{
    for(const cleanup of cleanups.reverse())await cleanup?.();
    rmSync(dir,{recursive:true,force:true});
  });
  await apply(ctx,{dataDir:dir,consolePort:0});
  assert.equal(source.getAll().length,13);
  assert.equal(source.getAll(agent).length,13);
  assert.deepEqual(source.getAll(other),[]);
  assert.equal(source.get('env_run',other),undefined);
  assert.equal(source.get('env_run',agent).host,'explicit');
  const inventory=source.get('env_inventory',agent);
  assert.equal(inventory.host,'independent');
  const toolStep={agent,declares:definition=>definition===inventory};
  const context={scope:agent,agent,toolStep};
  assert.match(hint(context),/env_inventory/);
  assert.doesNotMatch(hint(context),/env_run|env_connect/);
  const terminalHint=hint({...context,toolStep:{agent,declares:tool=>['env_terminal_state','env_interact'].includes(tool.name)}});
  assert.match(terminalHint,/env_terminal_state/);
  assert.match(terminalHint,/env_interact/);
  assert.match(terminalHint,/"inputs":\[\{"text":"1"\},\{"key":"Enter"\}\]/);
  assert.doesNotMatch(terminalHint,/env_run|env_connect|env_switch_root/);
  assert.equal(hint({...context,toolStep:{...toolStep,agent:other}}),'');
  replacement={...inventory};
  assert.equal(hint(context),'');
  replacement=undefined;
  registry.archivedSessionIds.push(agent.id);
  assert.deepEqual(source.getAll(agent),[]);
  assert.equal(hint(context),'');
  await assert.rejects(inventory.execute({},{agent}),/工作区/);
});

test('nested tool calls preserve the parent and the exact step across DSH releases',async()=>{
  const {nestedToolContext,resolveEnvironmentTool}=await import('../dsh/tool-access.js');
  const token=Symbol('parent'),agent={},host={id:'execution-host',cwd:'/work'};
  const definition={name:'env_inventory'};
  const toolStep={agent,declares:t=>t===definition};
  const outer={token,host,environment:host,toolStep,toolSet:{}};
  const tools={get:()=>definition,setHosts(){}};
  assert.deepEqual(nestedToolContext(tools,outer),{parent:{token,host},toolStep});
  assert.deepEqual(nestedToolContext({setEnvironments(){}},outer),{parent:{token,environment:host},toolStep});
  assert.deepEqual(nestedToolContext({},outer),{parent:token,toolStep});
  assert.deepEqual(nestedToolContext({executable(){}},outer),{parent:token,toolSet:outer.toolSet});
  assert.equal(resolveEnvironmentTool(tools,definition,agent,toolStep),definition);
  assert.equal(resolveEnvironmentTool(tools,definition,{},toolStep),undefined);
  assert.equal(resolveEnvironmentTool(tools,definition,agent,{agent,declares:()=>false}),undefined);
  assert.equal(resolveEnvironmentTool({...tools,get:()=>undefined},definition,agent,toolStep),undefined);
});
