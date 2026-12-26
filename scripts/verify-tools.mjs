// Component integration against the libraries resolved by an installed DSH CLI.
// Only a local session, its workspace list, and the program runner are fixtures.
import assert from 'node:assert/strict';
import {createRequire,registerHooks} from 'node:module';
import {mkdtemp,rm,realpath} from 'node:fs/promises';
import {randomUUID} from 'node:crypto';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {pathToFileURL} from 'node:url';

export async function verifyTools(bin,installed,version){
  const host=createRequire(bin);
  const load=name=>import(pathToFileURL(host.resolve('@deepseek-ai/'+name)));
  const {Context}=await load('cordis');
  const {ToolsService,assertObjectJsonSchema}=await load('dsh-tools');
  const {NativeToolRegistry,ToolStep}=await load('dsh-tools/pipeline');
  const {PtcToolRegistry,jsonSchemaToTs}=await load('dsh-tool-registry-ptc');
  const {getDshRuntimeVersion,evaluatePluginCompatibility}=await load('dsh-app-boot');
  assert.equal(getDshRuntimeVersion(),version);
  const metadata=createRequire(bin)(join(installed,'package.json'));
  assert.equal(metadata.engines.dsh,metadata.peerDependencies['@deepseek-ai/dsh-tools']);
  assert.equal(evaluatePluginCompatibility(metadata),undefined);
  assert.ok(evaluatePluginCompatibility(metadata,{},'0.5.0-alpha.1'));

  const plugin=await import(pathToFileURL(join(installed,'dsh/host.js')));
  const dataDir=await mkdtemp(join(tmpdir(),'dsh-tools-check-'));
  const ctx=new Context();
  const events=[],sections=new Map();
  const agent={ctx,id:'chat',session:{id:'chat',header:{},append(name,body){events.push({name,body});}}};
  const workspace={id:'ws',title:'测试',sessionIds:[agent.id]};
  const registry={list:()=>[workspace],archivedSessionIds:[]};
  if(version==='0.3.0-rc.5')workspace.path=dataDir;
  else{
    workspace.defaultEnvironmentId='main';
    registry.environments={mainDirectory:()=>dataDir,get:()=>({resources:[{kind:'dir',path:dataDir}]})};
  }
  ctx.provide('agents',{get:id=>id===agent.id?agent:undefined});
  ctx.provide('workingDirectory',{ensure:()=>dataDir});
  ctx.provide('workspaceRegistry',registry);
  ctx.provide('systemPrompt',{tools(){},section(s){sections.set(s.name,s);return ()=>sections.delete(s.name);}});
  let service,mounted,off,bridge;
  try{
    service=await ctx.plugin(ToolsService);
    off=ctx.tools.setRoot(new NativeToolRegistry());
    mounted=await ctx.plugin(plugin,{dataDir,consolePort:0});
    const capture=()=>ToolStep.capture(ctx.tools,agent);
    const call=async(name,args={},toolStep=capture())=>{
      const batch=await ctx.tools.execute({agent,toolStep,signal:AbortSignal.timeout(15000),
        calls:[{id:randomUUID(),type:'tool_call',name,arguments:JSON.stringify(args)}]});
      return batch.results[0].result;
    };
    const native=capture();
    assert.equal(native.declarations.length,13);
    for(const tool of native.declarations){
      assertObjectJsonSchema(tool.parameters);
      assert.notEqual(jsonSchemaToTs(tool.parameters),'unknown',tool.name);
    }
    assert.match(sections.get('dsh-environment-manager:inventory').text({scope:agent,agent,toolStep:native}),/env_inventory/);
    const result=await call('env_inventory');
    assert.equal(result.isError,false,result.error?.message);
    assert.deepEqual(JSON.parse(result.value).hosts,[]);
    assert.ok((await call('env_run',{hostId:'h',identityId:'i',command:'pwd',timeout:121})).isError);

    // The test runner is outside DSH's node_modules tree. Resolve just the
    // downstream adapter's import against the exact pipeline supplied by DSH.
    const adapter=pathToFileURL(await realpath(join(installed,'dsh/downstream.js'))).href;
    bridge=registerHooks({resolve(name,context,next){
      if(name==='@deepseek-ai/dsh-tools/pipeline' && context.parentURL===adapter)
        return next(pathToFileURL(host.resolve(name)).href,context);
      return next(name,context);
    }});
    const unregister=ctx.tools.register({name:'verify_nested',description:'验证嵌套调用',
      parameters:{type:'object',properties:{}},output:{schema:{type:'string'},render:(_,text)=>[{type:'text',text}]},
      async execute(_,exec){return JSON.stringify(await ctx.environmentManager.invoke(exec,'targets'));}});
    const nested=await call('verify_nested');
    assert.equal(nested.isError,false,nested.error?.message);
    assert.deepEqual(JSON.parse(nested.value),[]);
    assert.ok((await call('verify_nested',{},native)).isError);
    await unregister();
    await off();
    off=undefined;

    // Feed a fixed operation to DSH's actual program binding and execution
    // pipeline. No model or arbitrary code execution is required.
    const runtime={
      language:'typescript',programFormat:'function-body',retainsState:false,executionInstructions:'',
      resolve:request=>({...request,timeoutMs:null}),release:async()=>{},
      async run(spec){
        assert.equal(spec.program,'await tools.env_inventory({})');
        const text=await spec.bindings[0].functions.env_inventory({});
        return {output:[{type:'text',text}],outputTruncated:false};
      }
    };
    const ptc=new PtcToolRegistry(ctx,{name:'run_code',runtime});
    off=ctx.tools.setRoot(ptc);
    const step=capture();
    assert.deepEqual(step.declarations.map(d=>d.name),['run_code']);
    const sdk=ptc.renderSdk(step);
    assert.equal(ptc.bindings(agent,step).length,13);
    for(const tool of native.declarations)assert.ok(sdk.includes(tool.name),tool.name);
    assert.match(sdk,/hostId: string/);
    assert.doesNotMatch(sdk,/env_\w+: (?:\(args: )?unknown/);
    assert.ok((await call('env_inventory',{},step)).isError);
    const program=await call('run_code',{code:'await tools.env_inventory({})',description:'验证清单查询'},step);
    assert.equal(program.isError,false,program.error?.message);
    assert.deepEqual(JSON.parse(program.value.logs[0]).hosts,[]);
    assert.ok(events.some(e=>e.name==='tool/ptc-dispatch' && e.body.name==='env_inventory' && !e.body.isError));
    registry.archivedSessionIds.push(agent.id);
    assert.equal(ptc.bindings(agent,capture()).length,0);
    console.log(version+' · 13/13 typed bindings, native + nested calls, PTC dispatch and archive checks passed');
  }finally{
    bridge?.deregister();
    await mounted?.dispose();
    await off?.();
    await service?.dispose();
    await rm(dataDir,{recursive:true,force:true});
  }
}
