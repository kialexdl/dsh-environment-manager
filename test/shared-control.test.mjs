import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir,userInfo} from 'node:os';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';
import {localEndpoint} from './fixtures/loopback-shell.mjs';

const target={hostId:'host',identityId:'login'};
const options={skip:process.platform!=='linux',timeout:30000};
const decoded=frame=>Buffer.from(frame.data,'base64').toString();

async function fixture(t,backend='node'){
  const home=await mkdtemp(join(tmpdir(),'dsh-control-'));
  const endpoint=await localEndpoint(home,userInfo().username);
  const service=new EnvironmentService({
    directory:join(home,'store'),transport:new SSHTransport({backend}),terminalReadyTimeoutMs:1000
  });
  t.after(async()=>{
    await service.close();
    await endpoint.close();
    await rm(home,{recursive:true,force:true});
  });
  await service.human('host.put',{host:{...endpoint.host,id:target.hostId,name:'loopback'}});
  await service.human('access.mode',{hostId:target.hostId,mode:'all'});
  const context={chatId:'chat',consumeUserCommand:()=>true,approve:()=>true};
  const ai=(op,args={})=>service.ai(context,op,{...target,...args}).then(reply=>reply.result);
  const {id}=await ai('connect');
  const run=(command,settings={})=>ai('run',{command,timeout:5,...settings});
  const state=task=>ai('terminal_state',{runId:task.runId});
  const send=(task,args)=>ai('interact',{runId:task.runId,inputToken:task.inputToken,timeout:5,...args});
  const human=(op,args={})=>service.human('terminal.'+op,{id,...args});
  const attach=()=>human('attachManaged',{connectionId:id,cols:67,rows:15});
  const take=(view,replace=false)=>human('takeControl',{controlEpoch:view.controlEpoch,replace});
  const release=owner=>human('releaseControl',{controlToken:owner.controlToken});
  const input=(owner,text)=>human('input',{controlToken:owner.controlToken,data:Buffer.from(text).toString('base64')});
  return {home,service,events:endpoint.events,run,state,send,human,attach,take,release,input};
}

async function waitForFrame(human,owner,condition){
  let offset=owner.controlOffset,output='';
  for(let i=0;i<200;i++){
    const frame=await human('read',{offset,controlToken:owner.controlToken});
    offset=frame.offset;
    output+=decoded(frame);
    if(condition(frame,output))return {frame,output};
    await delay(25);
  }
  assert.fail('Expected terminal update did not arrive');
}

test('command history follows the connection through clear, repeated submissions and viewer reattachment',options,async t=>{
  const {run,attach,human}=await fixture(t);
  await attach();
  assert.equal((await human('read')).recentCommands,undefined);
  const commands=Array.from({length:19},(_,i)=>': step-'+i);
  commands.push("printf '\\033[2J\\033[H'","echo '第一行'\necho '第二行'",'true','true');
  for(const command of commands)assert.equal((await run(command)).exitCode,0);
  const live=await human('read');
  assert.deepEqual(live.recentCommands.map(c=>c.command),commands.slice(-20));
  assert.equal(new Set(live.recentCommands.map(c=>c.id)).size,20);
  const cursor={lastCommandId:live.recentCommands.at(-1).id};
  assert.equal((await human('read',cursor)).recentCommands,undefined);
  await human('close');
  await attach();
  const replay=await human('read');
  assert.deepEqual(replay.recentCommands,live.recentCommands);
  assert.equal(replay.controlMode,'observe');
});

for(const backend of ['node','native']){
  test(backend+' opening a shared Vim session is passive, handback restores the original foreground job',options,async t=>{
    const vim=['/usr/bin/vim.tiny','/usr/bin/vim'].find(path=>spawnSync(path,['--version']).status===0);
    if(!vim)return t.skip('Vim unavailable');
    if(backend==='native' && spawnSync('python3',['-B','-c','import ssh_native; assert ssh_native.init(0)==0'],
      {cwd:new URL('../lib/',import.meta.url)}).status!==0)return t.skip('libssh2 unavailable');
    const {home,events,run,state,send,human,attach,take,release,input}=await fixture(t,backend);
    const path=join(home,'example.txt');
    await writeFile(path,'ORIGINAL_LINE\n');
    for(const mode of ['native','isolated']){
      const started=await run(vim+' -Nu NONE -i NONE -n example.txt',{mode,expect_end_str:'ORIGINAL_LINE'});
      assert.equal(started.canKeyboard,true,started.keyboardUnavailableReason);
      const view=await attach();
      assert.equal(view.controlMode,'observe');
      const frame=await human('read');
      assert.equal(frame.controlMode,'observe');
      assert.equal(frame.recentCommands.at(-1).command,vim+' -Nu NONE -i NONE -n example.txt');
      assert.equal(frame.recentCommands.length,mode==='native'?1:2);
      assert.equal((await attach()).inputEpoch,view.inputEpoch);
      const observed=await state(started);
      assert.equal(observed.status,'running');
      assert.equal(observed.inputToken,started.inputToken);
      const owner=await take(view);
      assert.equal(owner.controlMode,'manual');
      const held=await state(started);
      assert.equal(held.status,'taken_over');
      assert.equal(held.canKeyboard,false);
      assert.equal(held.inputToken,undefined);
      const quit={inputs:[{key:'Escape'},{text:':q!'},{key:'Enter'}]};
      await assert.rejects(send(observed,quit));
      await input(owner,'iunsaved');
      await waitForFrame(human,owner,(_,text)=>text.includes('unsaved'));
      assert.equal((await release(owner)).controlMode,'observe');
      const resumed=await state(started);
      assert.equal(resumed.status,'running');
      assert.equal(resumed.canKeyboard,true,resumed.keyboardUnavailableReason);
      assert.notEqual(resumed.inputToken,observed.inputToken);
      await assert.rejects(send(observed,quit));
      const result=await send(resumed,quit);
      assert.equal(result.runId,started.runId);
      assert.equal(result.status,'completed');
      assert.equal(result.exitCode,0);
      assert.equal(await readFile(path,'utf8'),'ORIGINAL_LINE\n');
    }
    assert.deepEqual(events,{logins:1,shells:1});
  });
}

test('viewers can open and read while the original AI reply stays usable',options,async t=>{
  const {run,state,send,human,attach,events}=await fixture(t);
  const started=await run("read -r -p 'Choose: ' choice; echo selected=$choice",{mode:'isolated',expect_end_str:'Choose: '});
  assert.ok(started.canInput);
  const a=await attach();
  const b=await attach();
  const output=await human('read');
  assert.match(decoded(output),/Choose: /);
  assert.equal(b.inputEpoch,a.inputEpoch);
  assert.equal(output.inputEpoch,a.inputEpoch);
  assert.equal((await state(started)).inputToken,started.inputToken);
  const finished=await send(started,{text:'42',enter:true});
  assert.equal(finished.status,'completed');
  assert.match(finished.output,/selected=42/);
  assert.deepEqual(events,{logins:1,shells:1});
});

test('isolated replies resume with a fresh token and manual output stays private to the controller',options,async t=>{
  const {home,run,state,send,human,attach,take,release,input}=await fixture(t);
  await writeFile(join(home,'answers.py'),[
    'input("First: ")',
    'print("Second: ",end="",flush=True)',
    'print("last="+input(),flush=True)'
  ].join('\n'));
  const task=await run('/usr/bin/python3 answers.py',{mode:'isolated',expect_end_str:'First: '});
  assert.equal(task.canInput,true);
  const owner=await take(await attach());
  assert.equal((await state(task)).canInput,false);
  const answer={text:'42',enter:true};
  await assert.rejects(send(task,answer));
  await input(owner,'manual-only\r');
  // Let a newly attached observer poll first at the exact offset of the owner.
  const observer=await attach();
  assert.equal(observer.controlMode,'manual');
  assert.equal(observer.controlToken,undefined);
  const seen=await waitForFrame(human,{controlOffset:owner.controlOffset},frame=>frame.offset>owner.controlOffset);
  assert.doesNotMatch(seen.output,/manual-only/);
  assert.deepEqual(seen.frame.recentCommands.map(c=>c.command),['/usr/bin/python3 answers.py']);
  const live=await waitForFrame(human,owner,(_,text)=>text.includes('Second: '));
  assert.match(live.output,/manual-only/);
  await release(owner);
  const resumed=await state(task);
  assert.equal(resumed.canInput,true,resumed.inputUnavailableReason);
  assert.notEqual(resumed.inputToken,task.inputToken);
  assert.doesNotMatch(resumed.lastLine,/First:/);
  assert.equal(resumed.manualOutputHidden,true);
  await assert.rejects(send(task,answer));
  const result=await send(resumed,answer);
  assert.equal(result.status,'completed');
  assert.match(result.output,/last=42/);
  assert.doesNotMatch(JSON.stringify([resumed,result]),/manual-only/);
  const replay=await human('read');
  assert.doesNotMatch(decoded(replay),/manual-only/);
  assert.deepEqual(replay.recentCommands.map(c=>c.command),['/usr/bin/python3 answers.py']);
});

test('when a job exits during takeover, handback exposes its actual exit code and no input',options,async t=>{
  const {home,run,state,human,attach,take,release,input}=await fixture(t);
  await writeFile(join(home,'answer.py'),'import sys\ninput("Answer: ")\nsys.exit(19)\n');
  const task=await run('/usr/bin/python3 answer.py',{expect_end_str:'Answer: '});
  const owner=await take(await attach());
  await input(owner,'manual-only\r');
  await waitForFrame(human,owner,frame=>frame.terminalState==='ready');
  assert.equal((await state(task)).status,'taken_over');
  await assert.rejects(run('echo blocked'));
  await release(owner);
  const result=await state(task);
  assert.equal(result.status,'completed');
  assert.equal(result.exitCode,19);
  assert.equal(result.canKeyboard,false);
  assert.equal(result.inputToken,undefined);
  assert.doesNotMatch(JSON.stringify(result),/manual-only/);
  assert.equal((await run('echo ready')).stdout.trim(),'ready');
});

for(const change of ['handback','replacement']){
  test('immediate '+change+' keeps pending remote echo private to the first controller',options,async t=>{
    const {home,run,state,human,attach,take,release,input}=await fixture(t);
    await writeFile(join(home,'prompt.py'),'input("Answer: ")\n');
    const task=await run('/usr/bin/python3 prompt.py',{expect_end_str:'Answer: '});
    const owner=await take(await attach());
    const observer=await attach();
    await input(owner,'manual-only\r');
    // The local SSH write may complete before the remote PTY produces its echo.
    const next=change==='replacement'?await take(observer,true):await release(owner);
    const reader={controlOffset:owner.controlOffset,controlToken:next.controlToken};
    const {output}=await waitForFrame(human,reader,frame=>frame.terminalState==='ready');
    if(change==='replacement')await release(next);
    const result=await state(task);
    assert.equal(result.status,'completed');
    assert.doesNotMatch(output,/manual-only/);
    assert.doesNotMatch(JSON.stringify(result),/manual-only/);
  });
}

test('handback never submits or discards an unfinished shell command on behalf of the operator',options,async t=>{
  const {run,human,attach,take,release,input}=await fixture(t);
  const owner=await take(await attach());
  await input(owner,'touch must-not-exist');
  await waitForFrame(human,owner,(frame,text)=>frame.terminalState==='editing' && text.includes('must-not-exist'));
  await assert.rejects(release(owner),/Ctrl\+C|未提交|人工输入/);
  const held=await human('read',{controlToken:owner.controlToken});
  assert.equal(held.controlMode,'manual');
  assert.equal(held.terminalState,'editing');
  await input(owner,'\x03');
  await waitForFrame(human,owner,frame=>frame.terminalState==='ready');
  await assert.rejects(run('echo blocked'));
  assert.equal((await release(owner)).controlMode,'observe');
  assert.equal((await run('test ! -e must-not-exist')).exitCode,0);
});

test('observer calls are inert and a replacement invalidates the other view without exposing control tokens',options,async t=>{
  const {service,run,human,attach,take,release,input}=await fixture(t);
  const before=(await run('stty size')).stdout.trim();
  const view=await attach();
  assert.ok(Number.isSafeInteger(view.controlEpoch));
  assert.equal((await run('stty size')).stdout.trim(),before);
  await assert.rejects(input(view,'\x1b[1;1R'),/只读|接管/);
  await assert.rejects(human('resize',{cols:57,rows:18}),/只读|接管/);
  const [login]=await human('passwordOptions');
  await assert.rejects(human('pastePassword',{optionId:login.id}),/只读|接管/);
  assert.equal((await run('stty size')).stdout.trim(),before);
  const first=await take(view);
  assert.ok(first.controlToken);
  await assert.rejects(run('echo blocked'));
  const next=await attach();
  assert.equal(next.controlEpoch,first.controlEpoch);
  assert.notEqual(next.controlEpoch,view.controlEpoch);
  const publicData=[next,await human('list'),await human('read'),service.snapshot()];
  assert.equal(JSON.stringify(publicData).includes(first.controlToken),false);
  await assert.rejects(take(view,true));
  await assert.rejects(take(next));
  await assert.rejects(release(next));
  await assert.rejects(input(next,'x'));
  // A write and ownership change from separate browser windows may race.
  await Promise.all([
    human('resize',{cols:87,rows:23,controlToken:first.controlToken}),
    assert.rejects(release(first)),
    assert.rejects(take(next,true))
  ]);
  const second=await take(next,true);
  assert.notEqual(second.controlToken,first.controlToken);
  await assert.rejects(input(first,'stale'));
  await assert.rejects(human('resize',{cols:57,rows:18,controlToken:first.controlToken}));
  await assert.rejects(release(first));
  const handedBack=await release(second);
  assert.equal(handedBack.controlMode,'observe');
  assert.notEqual(handedBack.controlEpoch,second.controlEpoch);
  await assert.rejects(input(second,'late'));
  await assert.rejects(take(next,true));
  assert.equal((await run('echo ready')).stdout.trim(),'ready');
});
