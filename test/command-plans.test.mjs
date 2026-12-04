import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {CommandPlans,reviewedCommands} from '../lib/command-plans.mjs';
import {EnvironmentService} from '../lib/service.mjs';

const target={hostId:'host',identityId:'ops'};
const commands=['uptime','df -h','uptime'];
function shell(){
  return {id:'current',state:'open',hostId:'host',identityId:'ops',chatId:'chat',user:'ops',effectiveUser:'ops',
    effectiveUid:1000,inputEpoch:0,identityEpoch:1,terminalState:'ready',cwd:'/tmp'};
}
async function setup(t,workspaceId) {
  const directory=await mkdtemp(join(tmpdir(),'reviewed-steps-')),terminal=shell(),sent=[],prompts=[];
  const transport={
    listHuman:()=>[],listAI:()=>[terminal],getShared:()=>terminal,sharedTerminal:(_t,_c,verify)=>{verify();return {...terminal};},
    invalidate(){},release(){terminal.state='closed';},shutdown(){},
    runShared:async(_id,command,{verify})=>{verify();terminal.inputEpoch++;sent.push(command);return {exitCode:0};}
  };
  const service=new EnvironmentService({directory,transport});
  t.after(async()=>{await service.close();await rm(directory,{recursive:true,force:true});});
  await service.human('host.put',{host:{id:'host',name:'host',address:'192.0.2.1',envId:'default',port:22,kind:'vm',hostKey:'SHA256:'+'A'.repeat(43),
    defaultIdentityId:'ops',identities:[{id:'ops',user:'ops',authMode:'hostPassword',password:'fixture'}]}});
  if(workspaceId){
    service.workspaceAdmin={workspaceForChat:chat=>chat==='chat'?workspaceId:null};
    service.linkWorkspace('default',workspaceId);
  }
  const context={chatId:'chat',workspaceId,approve(d){
    prompts.push(d);return d.kind==='command_plan'?{allow:true,reviewedPlan:true}:true;
  }};
  await service.ai(context,'connect',target);prompts.length=0;
  const approve=async(list=commands)=>(await service.ai(context,'approve_plan',{...target,commands:list})).result.planId;
  const run=(planId,command,ctx=context)=>service.ai(ctx,'run',{...target,command,planId});
  return {service,terminal,transport,sent,prompts,context,approve,run};
}

test('one visible review applies to the exact ordered run calls and duplicate lines only once per item',async t=>{
  const {approve,run,prompts,sent,context}=await setup(t);
  const id=await approve();
  assert.deepEqual(sent,[]);assert.deepEqual(prompts.map(p=>p.kind),['command_plan']);
  assert.deepEqual(prompts[0].commands,commands);assert.equal(prompts[0].expectedUser,'ops');
  await assert.rejects(run(id,commands[1]),/下一条/);
  await assert.rejects(run(id,'hostname'),/下一条/);
  await assert.rejects(run(id,commands[0],{...context,chatId:'foreign'}),/不属于/);
  assert.deepEqual(sent,[]);assert.equal(prompts.length,1);
  for(const command of commands)await run(id,command);
  assert.deepEqual(sent,commands);assert.equal(prompts.length,1);
  await assert.rejects(run(id,commands[0]),/已失效/);
});

test('stale owner UI cannot approve just a summary of a command plan',async t=>{
  const {service,context}=await setup(t);
  let started;
  const ask=new Promise(resolve=>{started=resolve;});
  const request=service.ai({...context,approve:d=>{started(d);}},'approve_plan',{...target,commands});
  const d=await ask;
  assert.equal(d.kind,'command_plan');
  await assert.rejects(service.human('access.decide',{id:d.id,allow:true}),/查看完整命令组/);
  assert.deepEqual(service.snapshot().pending[0].action.commands,commands);
  await service.human('access.decide',{id:d.id,allow:false});
  await assert.rejects(request);
});

test('an owner input change, role change, policy change or node revocation retires the reviewed plan',async t=>{
  const {service,approve,run,terminal,sent}=await setup(t);
  let id=await approve();terminal.inputEpoch++;
  await assert.rejects(run(id,commands[0]),/已失效/);
  id=await approve();terminal.identityEpoch++;terminal.effectiveUser='root';
  await assert.rejects(run(id,commands[0]),/已失效/);
  id=await approve();
  await service.human('policy.set',{scope:'host:host',rule:{allow:[],allowEnabled:false,deny:[commands[1]]}});
  await service.human('policy.set',{scope:'host:host',rule:{allow:[],allowEnabled:false,deny:[]}});
  await assert.rejects(run(id,commands[0]),/已失效/);
  id=await approve();
  await service.human('access.revoke',{...target,chatId:'chat'});
  await service.human('access.restore',{...target,chatId:'chat'});
  await assert.rejects(run(id,commands[0]));
  assert.deepEqual(sent,[]);
});

test('same approved item cannot run concurrently or outlive an indeterminate result',async t=>{
  const {approve,run,transport,terminal,sent}=await setup(t);
  const id=await approve();
  const entered=Promise.withResolvers(),release=Promise.withResolvers();
  transport.runShared=async(_id,command,{verify})=>{
    verify();sent.push(command);terminal.inputEpoch++;
    entered.resolve();await release.promise;throw new Error('connection lost after dispatch');
  };
  const first=run(id,commands[0]);
  await entered.promise;
  await assert.rejects(run(id,commands[0]),/尚未结束/);
  release.resolve();
  await assert.rejects(first,/connection lost/);
  await assert.rejects(run(id,commands[0]),/已失效/);
  assert.deepEqual(sent,[commands[0]]);
});

test('command display and lifetime bounds hold before a plan is consumed',t=>{
  assert.throws(()=>reviewedCommands(['pwd']),/2 至 12/);
  for(const text of ['a\nb','abc\u202e',' '] )assert.throws(()=>reviewedCommands(['pwd',text]));
  assert.throws(()=>reviewedCommands(['字'.repeat(1500),'pwd']),/4096/);
  assert.throws(()=>reviewedCommands(Array(13).fill('pwd')));
  t.mock.timers.enable({apis:['Date','setTimeout'],now:10});
  const plans=new CommandPlans(),owner={chatId:'chat',workspaceId:'space',...target,signature:'v1'};
  const {planId}=plans.open(owner,commands,shell());
  t.mock.timers.tick(300000);
  assert.throws(()=>plans.lookup(planId,owner),/已失效/);
  assert.equal(plans.rows.size,0);
});

test('removing and restoring a workspace binding never restores a reviewed plan',async t=>{
  const {service,context:ctx,sent}=await setup(t,'A');
  const {result}=await service.ai(ctx,'approve_plan',{...target,commands});
  service.unlinkWorkspace('default','A');
  service.linkWorkspace('default','A');
  await assert.rejects(service.ai(ctx,'run',{...target,command:commands[0],planId:result.planId}),/已失效/);
  assert.deepEqual(sent,[]);
});

test('a nonzero exit stops the group and a lost connection cannot be rebuilt using its token',async t=>{
  const {approve,run,service,terminal,transport}=await setup(t);
  let id=await approve();
  transport.runShared=async()=>{terminal.inputEpoch++;return {exitCode:3};};
  assert.equal((await run(id,commands[0])).result.exitCode,3);
  await assert.rejects(run(id,commands[1]),/已失效/);
  id=await approve();terminal.state='closed';
  transport.sharedTerminal=()=>{throw new Error('must never reconnect');};
  await assert.rejects(run(id,commands[0]),/连接已经结束/);
  assert.equal(service.commandPlans.rows.size,0);
});
