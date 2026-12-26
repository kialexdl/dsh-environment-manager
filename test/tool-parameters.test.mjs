import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {apply} from '../dsh/host.js';
import {inputsSchema} from '../lib/keyboard.mjs';

async function toolsForChat(t) {
  const dataDir=await mkdtemp(join(tmpdir(),'env-tool-parameters-'));
  const agent={id:'chat',session:{id:'chat'}};
  const cleanup=[];
  let source;
  const ctx={
    workspaceRegistry:{list:()=>[{id:'w',path:dataDir,sessionIds:[agent.id]}],archivedSessionIds:[]},
    agents:{get:id=>id===agent.id?agent:undefined},
    tools:{include(view){source=view;},setHosts(){}},
    on(){},provide(){},inject(){},effect(create){cleanup.push(create());}
  };
  t.after(async()=>{
    for(const dispose of cleanup.reverse())await dispose?.();
    await rm(dataDir,{recursive:true,force:true});
  });
  await apply(ctx,{dataDir,consolePort:0});
  return {agent,tools:new Map(source.getAll(agent).map(tool=>[tool.name,tool]))};
}

// Exercise all nested fields. DSH's PTC renderer falls back to unknown for
// the whole signature if any one child uses a keyword outside its subset.
function checkSchema(schema,where) {
  const keywords=['type','enum','description','properties','required','additionalProperties','items'];
  for(const key of Object.keys(schema))assert.ok(keywords.includes(key),where+'.'+key);
  assert.ok(['string','number','integer','boolean','object','array'].includes(schema.type),where);
  if(schema.type==='array')checkSchema(schema.items,where+'[]');
  if(schema.type==='object'){
    assert.equal(schema.additionalProperties,false,where);
    for(const field of schema.required??[])assert.ok(Object.hasOwn(schema.properties,field),where+'.'+field);
    for(const [field,child] of Object.entries(schema.properties))checkSchema(child,where+'.'+field);
  }
}

test('all environment tools expose typed PTC arguments, including nested keys and command lists',async t=>{
  const {tools}=await toolsForChat(t);
  assert.equal(tools.size,13);
  for(const [name,{parameters}] of tools){
    assert.deepEqual(JSON.parse(JSON.stringify(parameters)),parameters);
    checkSchema(parameters,name);
    if(!['env_inventory','env_targets'].includes(name)){
      assert.ok(parameters.required.includes('hostId') && parameters.required.includes('identityId'),name);
    }
  }
  const run=tools.get('env_run').parameters.properties;
  assert.deepEqual(run.mode.enum,['native','isolated']);
  assert.match(run.timeout.description,/0 至 120/);
  assert.match(run.expect_end_str.description,/512/);
  assert.equal(tools.get('env_approve_plan').parameters.properties.commands.items.type,'string');
  const keyboard=tools.get('env_interact').parameters.properties.inputs;
  assert.deepEqual(keyboard.items.properties.key.enum,inputsSchema.items.properties.key.enum);
  assert.notEqual(keyboard.items.properties.key.enum,inputsSchema.items.properties.key.enum);
  assert.match(keyboard.description,/32 项.*1024 字节/);
});

test('model declarations cannot change host-side limits or required fields',async t=>{
  const {tools,agent}=await toolsForChat(t);
  const run=tools.get('env_run');
  const plan=tools.get('env_approve_plan');
  const state=tools.get('env_terminal_state');
  const target={hostId:'missing',identityId:'login'};
  const argv={...target,command:'pwd'};
  const call=(tool,args)=>tool.execute(args,{agent});
  const invalid=(tool,args)=>assert.rejects(call(tool,args),/工具参数无效/);
  // An accepted argument list reaches inventory resolution. No host exists.
  const accepted=(tool,args)=>assert.rejects(call(tool,args),/节点或登录身份不存在/);
  run.parameters.required.length=0;
  run.parameters.properties.mode.enum.push('other');
  run.parameters.properties.timeout.maximum=500;
  plan.parameters.properties.commands.minItems=1;
  await invalid(run,target);
  await assert.rejects(call(run,{...argv,timeout:121}),/timeout.*120/);
  await assert.rejects(call(run,{...argv,privateValue:'confidential'}),error=>{
    assert.match(error.message,/未声明/);
    assert.doesNotMatch(error.message,/privateValue|confidential/);
    return true;
  });
  for(const patch of [{mode:'other'},{hostId:''},{identityId:''},{planId:''},{command:''},
    {command:'a'.repeat(2049)},{purpose:'a'.repeat(1001)},{unexpected:true},
    {timeout:-1},{timeout:121},{timeout:NaN},{timeout:Infinity},{timeout:'1'},
    {expect_end_str:''},{expect_end_str:'x'.repeat(513)}])await invalid(run,{...argv,...patch});
  await accepted(run,{...argv,timeout:0,mode:'isolated',purpose:'a'.repeat(1000)});
  await accepted(run,{...argv,timeout:120,mode:'native',expect_end_str:'x'.repeat(512)});
  for(const cursor of [-1,0.5,Number.MAX_SAFE_INTEGER+1])await invalid(state,{...target,cursor});
  await accepted(state,{...target,cursor:0,timeout:0.1});
  for(const commands of [['pwd'],['pwd',''],['pwd','a'.repeat(2049)],new Array(2),Array(13).fill('pwd')])
    await invalid(plan,{...target,commands});
  await accepted(plan,{...target,commands:['pwd','a'.repeat(2048)]});
  await accepted(plan,{...target,commands:Array(12).fill('pwd')});
});
