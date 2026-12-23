import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtemp,mkdir,writeFile,readFile,rm} from 'node:fs/promises';
import {tmpdir,userInfo} from 'node:os';
import {join} from 'node:path';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';
import {localEndpoint} from './fixtures/loopback-shell.mjs';
import {takeControl} from './fixtures/shared-owner.mjs';

const target={hostId:'host',identityId:'login'};
const chatId='chat';
const interrupt=[{key:'Ctrl+C'}];

async function fixture(t,backend) {
  const home=await mkdtemp(join(tmpdir(),'dsh-keyboard-'));
  const endpoint=await localEndpoint(home,userInfo().username);
  const service=new EnvironmentService({
    directory:join(home,'store'),transport:new SSHTransport({backend}),approvalTimeoutMs:5000
  });
  t.after(async()=>{
    await service.close();
    await endpoint.close();
    await rm(home,{recursive:true,force:true});
  });
  await service.human('host.put',{host:{...endpoint.host,id:target.hostId,name:'loopback'}});
  await service.human('access.mode',{hostId:target.hostId,mode:'all'});
  const approvals=[];
  const context={chatId,consumeUserCommand:()=>true,approve:details=>{
    if(details.kind==='run' || details.kind==='connect')return true;
    approvals.push(details.kind);
    return true;
  }};
  const call=(op,args={})=>service.ai(context,op,{...target,...args}).then(reply=>reply.result);
  const connection=await call('connect');
  const run=(command,options={})=>call('run',{command,timeout:5,...options});
  const state=task=>call('terminal_state',{runId:task.runId});
  const send=(task,inputs,options={})=>call('interact',{
    runId:task.runId,inputToken:task.inputToken,inputs,timeout:5,...options
  });
  const human=async text=>{
    const view=await service.human('terminal.attachManaged',{connectionId:connection.id});
    const owner=await takeControl(service,view.id);
    await service.human('terminal.input',{...owner,data:Buffer.from(text).toString('base64')});
    return ()=>service.human('terminal.releaseControl',owner);
  };
  return {home,service,context,approvals,run,state,send,human,events:endpoint.events};
}

function assertKeyboard(task) {
  assert.equal(task.status,'running');
  assert.equal(task.canKeyboard,true,task.keyboardUnavailableReason);
  assert.ok(task.inputToken);
}

for(const backend of ['node','native']){
  const check=(title,fn)=>test(backend+' keyboard '+title,{timeout:45000},async t=>{
    if(process.platform!=='linux')return t.skip('Linux loopback PTY fixture');
    if(backend==='native' && spawnSync('python3',['-B','-c','import ssh_native; assert ssh_native.init(0)==0'],
      {cwd:new URL('../lib/',import.meta.url)}).status!==0)return t.skip('libssh2 unavailable');
    return fn(t);
  });

  check('exits an actual Vim from insert mode in both dispatch modes without changing the file or login',async t=>{
    const vim=['/usr/bin/vim.tiny','/usr/bin/vim'].find(path=>spawnSync(path,['--version']).status===0);
    if(!vim)return t.skip('Vim unavailable');
    const {home,run,state,send,approvals,events}=await fixture(t,backend);
    const work=join(home,'work');
    await mkdir(work);
    await writeFile(join(work,'sample.txt'),'ORIGINAL_LINE\n');
    const setup=await run('cd work && export KEYBOARD_PROBE=retained');
    assert.equal(setup.exitCode,0);
    for(const mode of ['native','isolated']){
      const started=await run(vim+' -Nu NONE -i NONE -n sample.txt',{mode,expect_end_str:'ORIGINAL_LINE'});
      assert.match(started.output,/ORIGINAL_LINE/);
      const edit=await state(started);
      assertKeyboard(edit);
      assert.equal(edit.canInput,false,'an editor with echo disabled cannot receive line replies');
      assert.equal(edit.keyboardAccess,'ask');
      const typed=await send(edit,[{text:'iunsaved'}],{expect_end_str:'unsaved'});
      assert.match(typed.output,/unsaved/);
      const inserted=await state(typed);
      assertKeyboard(inserted);
      assert.notEqual(inserted.inputToken,edit.inputToken);
      await assert.rejects(send(edit,[{text:'stale'}]));
      const done=await send(inserted,[{key:'Escape'},{text:':q!'},{key:'Enter'}]);
      assert.equal(done.runId,started.runId);
      assert.equal(done.status,'completed');
      assert.equal(done.commandExited,true);
      assert.equal(done.exitCode,0);
      assert.equal(done.inputToken,undefined);
      await assert.rejects(send(inserted,[{key:'Enter'}]));
      assert.equal(await readFile(join(work,'sample.txt'),'utf8'),'ORIGINAL_LINE\n');
      const after=await run('echo "$KEYBOARD_PROBE"');
      assert.equal(after.stdout.trim(),'retained');
      assert.equal(after.cwd,work);
      assert.equal(after.connectionId,setup.connectionId);
    }
    assert.equal(approvals.length,4,'one approval per sequence, no approval for stale tokens');
    assert.deepEqual(events,{logins:1,shells:1});
  });

  check('denial is revocable, an explicit session grant covers subsequent foreground tasks',async t=>{
    const {home,run,state,send,service,context,events}=await fixture(t,backend);
    await writeFile(join(home,'wait.py'),[
      'import signal,sys',
      'signal.signal(signal.SIGINT, lambda *_: sys.exit(19))',
      'print("Awaiting signal",flush=True)',
      'signal.pause()'
    ].join('\n'));
    const start=()=>run('/usr/bin/python3 wait.py',{expect_end_str:'Awaiting signal'});
    let decisions=0;
    context.approve=details=>{
      if(details.kind==='run' || details.kind==='connect')return true;
      decisions++;
      return decisions===1?{allow:false,keyboard:'deny'}:{allow:true,keyboard:'session'};
    };
    const task=await start();
    assertKeyboard(task);
    await assert.rejects(send(task,interrupt));
    const blocked=await state(task);
    assert.equal(blocked.keyboardAccess,'denied');
    assert.equal(blocked.canKeyboard,false);
    await assert.rejects(send(task,interrupt));
    assert.equal(decisions,1);
    await service.human('access.revokeKeyboard',{chatId,...target});
    const retry=await state(task);
    assertKeyboard(retry);
    assert.equal(retry.keyboardAccess,'ask');
    assert.equal((await send(retry,interrupt)).exitCode,19);
    const next=await start();
    assertKeyboard(next);
    assert.equal(next.keyboardAccess,'allowed');
    assert.equal((await send(next,interrupt)).exitCode,19);
    assert.equal(decisions,2);
    assert.deepEqual(events,{logins:1,shells:1});
  });

  check('private canonical input and human takeover block pending keyboard sequences',async t=>{
    const {home,run,state,send,human,context,approvals}=await fixture(t,backend);
    await writeFile(join(home,'hidden.py'),[
      'import termios',
      'flags=termios.tcgetattr(0)',
      'flags[3] &= ~termios.ECHO',
      'termios.tcsetattr(0,termios.TCSANOW,flags)',
      'input("Field: ")'
    ].join('\n'));
    const hidden=await run('/usr/bin/python3 hidden.py',{mode:'isolated',expect_end_str:'Field: '});
    assert.equal(hidden.status,'running');
    assert.equal(hidden.canKeyboard,false);
    assert.equal(hidden.canInput,false);
    assert.equal(hidden.inputToken,undefined);
    await assert.rejects(send({...hidden,inputToken:'forged'},[{text:'refuse'},{key:'Enter'}]));
    assert.equal(approvals.length,0);
    const releasePrivate=await human('local-only\r');
    await releasePrivate();

    await writeFile(join(home,'owner.py'),'with open("answer","w") as f: f.write(input("Answer: "))\n');
    const task=await run('/usr/bin/python3 owner.py',{expect_end_str:'Answer: '});
    assertKeyboard(task);
    let operatorInput;
    context.approve=async()=>{
      operatorInput=human('operator\r');
      await operatorInput;
      return true;
    };
    await assert.rejects(send(task,[{text:'late'},{key:'Enter'}]));
    // Taking control cancels the keyboard review before input is acknowledged.
    const release=await operatorInput;
    assert.equal(typeof release,'function');
    assert.equal((await state(task)).status,'taken_over');
    await assert.rejects(send(task,[{key:'Enter'}]));
    await release();
    assert.equal((await run('echo ready')).stdout.trim(),'ready');
    assert.equal(await readFile(join(home,'answer'),'utf8'),'operator');
  });
}

test('a repainting foreground command keeps an interrupt usable while the owner reviews it',
  {skip:process.platform!=='linux',timeout:18000},async t=>{
  const {home,run,send,context,service}=await fixture(t,'node');
  const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));
  await writeFile(join(home,'live.py'),[
    'import signal,sys,time',
    'signal.signal(signal.SIGINT,lambda *_: sys.exit(16))',
    'while True:',
    '    print("progress",flush=True)',
    '    time.sleep(.035)'
  ].join('\n'));
  const started=await run('/usr/bin/python3 live.py',{expect_end_str:'progress'});
  assertKeyboard(started);
  assert.equal(started.interruptOnly,true);
  assert.match(started.foreground.program,/^python/);
  await assert.rejects(send(started,[{text:'wrong target'}]),/Ctrl\+C/);
  let visible;
  context.approve=async details=>{
    await delay(230);
    visible=service.snapshot().pending.find(item=>item.id===details.id);
    return {allow:true,keyboard:'session'};
  };
  const stopped=await send(started,interrupt);
  assert.equal(stopped.exitCode,16);
  assert.match(visible.action.replyLabel,/Ctrl\+C/);
  assert.equal(visible.action.keyboard,true);
  assert.equal(visible.action.allowSessionKeyboard,true);
  assert.equal(service.snapshot().grants[0].keyboardAccess,'allowed');
  await service.human('connection.release',{chatId,...target});
  assert.equal(service.snapshot().grants[0].keyboardAccess,'ask');
});

test('a queued keyboard review is cancelled on expiry of the original foreground task or manual revocation',
  {skip:process.platform!=='linux',timeout:20000},async t=>{
  const {home,run,send,state,context,service}=await fixture(t,'node');
  const query=()=>service.snapshot().pending.find(x=>x.action.keyboard);
  await writeFile(join(home,'expiry.py'),[
    'import time,os',
    'print("WAIT",flush=True)',
    'while not os.path.exists("finish"):time.sleep(.015)'
  ].join('\n'));
  const start=()=>run('/usr/bin/python3 expiry.py',{expect_end_str:'WAIT'});
  let requestId;
  context.approve=async details=>{
    requestId=details.id;
    await service.human('access.revokeKeyboard',{chatId,...target});
    return {allow:true,keyboard:'session'};
  };
  const first=await start();
  assertKeyboard(first);
  await assert.rejects(send(first,interrupt));
  assert.equal(query(),undefined);
  assert.equal(service.snapshot().grants[0].keyboardAccess,'ask');
  const current=await state(first);
  assertKeyboard(current);
  assert.notEqual(current.inputToken,first.inputToken);
  context.approve=async details=>{
    requestId=details.id;
    await writeFile(join(home,'finish'),'');
  };
  await assert.rejects(send(current,interrupt));
  assert.equal((await state(current)).status,'completed');
  assert.equal(query(),undefined);
  await assert.rejects(service.human('access.decide',{id:requestId,allow:true,keyboard:'session'}));
  assert.equal((await run('echo safe')).stdout.trim(),'safe');
});

test('keyboard review enforces visible deny rules, forced single approval and independent authorization',
  {skip:process.platform!=='linux',timeout:20000},async t=>{
  const {home,run,send,state,context,service}=await fixture(t,'node');
  await writeFile(join(home,'line.py'),'print("typed="+input("Label: "),flush=True)\n');
  const setPolicy=forceAllApproval=>service.human('policy.set',{scope:'global',rule:{
    allowEnabled:false,allow:[],deny:['forbidden'],requireApproval:[],forceAllApproval
  }});
  await setPolicy(false);
  const launch=()=>run('/usr/bin/python3 line.py',{expect_end_str:'Label: '});
  const submit=(task,text)=>send(task,[{text},{key:'Enter'}]);
  const first=await launch();
  assertKeyboard(first);
  await assert.rejects(submit(first,'forbidden'),/黑名单/);
  let approval;
  context.approve=d=>{
    if(d.kind==='run')return true;
    approval=d;
    return d.allowSessionKeyboard?{allow:true,keyboard:'session'}:true;
  };
  const done=await submit(await state(first),'test-label');
  assert.match(done.stdout,/typed=test-label/);
  assert.equal(approval.allowSessionKeyboard,true);
  assert.equal(approval.keyboard,true);
  assert.match(approval.command,/test-label/);
  assert.equal(service.snapshot().grants[0].keyboardAccess,'allowed');
  await setPolicy(true);
  approval=null;
  const next=await launch();
  const result=await submit(next,'second');
  assert.match(result.stdout,/typed=second/);
  assert.equal(approval.allowSessionKeyboard,false);
  assert.match(approval.approvalReason,/全量人工审批/);
  assert.doesNotMatch(JSON.stringify(service.snapshot().audit),/test-label/);
});

test('a generic terminal menu accepts navigation and confirmation as one reviewed operation after a zero timeout',
  {skip:process.platform!=='linux',timeout:20000},async t=>{
  const {home,run,service,send,context}=await fixture(t,'node');
  await writeFile(join(home,'menu.py'),[
    'import os,termios,tty',
    'saved=termios.tcgetattr(0)',
    'try:',
    '    tty.setraw(0)',
    '    print("MENU_OPEN",flush=True)',
    '    keys=b""',
    '    while len(keys)<8: keys+=os.read(0,8-len(keys))',
    '    print("keys="+keys.hex(),flush=True)',
    'finally:',
    '    termios.tcsetattr(0,termios.TCSANOW,saved)'
  ].join('\n'));
  const first=await run('/usr/bin/python3 menu.py',{timeout:0});
  assert.equal(first.status,'running');
  const {result:task}=await service.ai(context,'terminal_state',{...target,runId:first.runId,expect_end_str:'MENU_OPEN',timeout:4});
  assertKeyboard(task);
  const choices=['ArrowDown','ArrowDown','Space','Enter'].map(key=>({key}));
  const {promise:pending,resolve}=Promise.withResolvers();
  context.approve=d=>{resolve(d);};
  const result=send(task,choices);
  const approval=await pending;
  const snapshot=service.snapshot();
  assert.equal(snapshot.pending.length,1);
  const review=snapshot.pending[0];
  assert.equal(review.id,approval.id);
  assert.equal(review.action.replyLabel,'[ArrowDown] → [ArrowDown] → [Space] → [Enter]');
  assert.doesNotMatch(JSON.stringify(review),new RegExp(task.inputToken));
  await assert.rejects(send(task,choices),/待处理审批/);
  const choice=await service.human('access.decide',{id:approval.id,allow:true,keyboard:'session'});
  assert.equal(choice.status,'approved');
  const done=await result;
  assert.match(done.output,/keys=1b5b421b5b42200d/);
  assert.equal(done.commandExited,true);
  assert.equal(service.snapshot().grants[0].keyboardAccess,'allowed');
  await service.human('access.revokeKeyboard',{chatId,...target});
  assert.equal(service.snapshot().grants[0].keyboardAccess,'ask');
});
