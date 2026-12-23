import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir,userInfo} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {setTimeout as delay} from 'node:timers/promises';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';
import {localEndpoint} from './fixtures/loopback-shell.mjs';
import {takeControl} from './fixtures/shared-owner.mjs';
import {clientFor,foreground,reconnect} from './fixtures/switched-programs.mjs';

// SSH principal names can differ from the resulting OS user. Nothing here
// changes a host account or fakes /proc, the prompt markers or a keyboard proof.
const login='ssh-login';
const target={hostId:'local',identityId:'login'};
const nestedPty='exec /usr/bin/python3 -Ic \'import os,pty,sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(["/bin/bash"]+sys.argv[1:])))\' "$@"';
async function fixture(t,backend,{root=false,innerPty=false}={}) {
  const home=await mkdtemp(join(tmpdir(),'dsh-switched-'));
  if(root)await writeFile(join(home,'start-target-test'),'exec "$@"\n');
  else{
    // Emulate only the session launcher, retaining our unprivileged UID.
    // A real second controlling terminal covers the topology of sudo use_pty.
    const launch=innerPty?nestedPty:'exec /bin/bash "$@"';
    await writeFile(join(home,'su'),[
      '#!/bin/sh',
      'test "$1" = -s && test "$2" = /bin/bash && test "$3" = -- && test "$4" = "$(id -un)" || exit 99',
      'shift 4',launch,''
    ].join('\n'),{mode:0o700});
  }
  const endpoint=await localEndpoint(home,login,root);
  const service=new EnvironmentService({directory:join(home,'store'),transport:new SSHTransport({backend})});
  t.after(async()=>{
    await service.close();
    await endpoint.close();
    await rm(home,{recursive:true,force:true});
  });
  await service.human('host.put',{host:{...endpoint.host,id:target.hostId,name:'local',elevation:{user:'root',command:'sudo su'}}});
  await service.human('access.mode',{hostId:target.hostId,mode:'all'});
  const call=clientFor(service,target,'nested-terminal');
  const {session}=await call('connect');
  assert.equal(session.loginUser,login);
  return {call,session,events:endpoint.events,service,home};
}

async function shellPid(call) {
  const {result}=await call('run',{command:'echo $$',timeout:6});
  assert.equal(result.status,'completed',result.message);
  const pid=result.stdout.trim();
  assert.match(pid,/^[0-9]+$/);
  return pid;
}

async function finishInState(call,command){
  const {result:started}=await call('run',{command,timeout:0});
  assert.equal(started.status,'running',started.message);
  const {result}=await call('terminal_state',{runId:started.runId,timeout:6,expect_end_str:'UNPRINTED_SENTINEL'});
  assert.equal(result.status,'completed',result.message);
  return result;
}

async function discardVimEdit(call,home,vim) {
  const file=join(home,'example.txt');
  await writeFile(file,'ORIGINAL_LINE\n');
  const {result:opened}=await call('run',{
    command:vim+' -Nu NONE -i NONE -n example.txt',timeout:6,expect_end_str:'ORIGINAL_LINE'
  });
  assert.equal(opened.status,'running',opened.message);
  assert.match(opened.output,/ORIGINAL_LINE/);
  const interact=async(inputs,options={})=>{
    const {runId}=opened;
    const {result}=await call('terminal_state',{runId});
    assert.equal(result.canKeyboard,true,result.keyboardUnavailableReason);
    const reply=await call('interact',{runId,inputToken:result.inputToken,inputs,timeout:6,...options});
    return reply.result;
  };
  const edit=await interact([{text:'iunsaved'}],{expect_end_str:'unsaved'});
  assert.match(edit.output,/unsaved/);
  const done=await interact([{key:'Escape'},{text:':q!'},{key:'Enter'}]);
  assert.equal(done.status,'completed',done.message);
  assert.equal(done.runId,opened.runId);
  assert.equal(done.exitCode,0);
  assert.equal(await readFile(file,'utf8'),'ORIGINAL_LINE\n');
}

for(const backend of ['node','native']){
  const check=(title,fn)=>test(backend+' SSH '+title,{timeout:45000},async t=>{
    if(process.platform!=='linux')return t.skip('Linux loopback PTY required');
    if(backend==='native' && spawnSync('python3',['-B','-c','import ssh_native; assert ssh_native.init(0)==0'],
      {cwd:new URL('../lib/',import.meta.url)}).status!==0)return t.skip('libssh2 unavailable');
    await fn(t);
  });
  check('repeated connect preserves the effective root shell, its directory and variables',async t=>{
    if(spawnSync('/usr/bin/unshare',['--user','--mount','--map-root-user','true']).status!==0)
      return t.skip('requires an isolated user namespace');
    const {call,session,events}=await fixture(t,backend,{root:true});
    const first=await call('switch_root');
    assert.equal(first.result.effectiveUid,0);
    const setup=await call('run',{command:'cd /tmp && export STILL_HERE=yes && echo $$'});
    const pid=setup.result.stdout.trim();
    assert.match(pid,/^[0-9]+$/);
    for(let i=0;i<2;i++){
      const current=await reconnect(call,session,'root');
      assert.equal(current.session.cwd,'/tmp');
      assert.equal(current.result.status,'ready');
      assert.match(current.result.message,/已连接.*root/);
    }
    await foreground(call,session,'root','native','menu');
    const probe=await call('run',{command:'echo "$$ $PWD $STILL_HERE"'});
    assert.equal(probe.result.stdout.trim(),pid+' /tmp yes');
    assert.deepEqual(events,{logins:1,shells:1});
  });

  check('manual managed sudo su runs the root wrapper on another PTY, then exits to the original shell',async t=>{
    if(spawnSync('/usr/bin/unshare',['--user','--mount','--map-root-user','true']).status!==0)
      return t.skip('requires an isolated user namespace');
    const {call,session,events,service,home}=await fixture(t,backend,{root:true});
    // Both shells have namespace UID zero. Substitute just the authenticators,
    // checking their argv before passing the production startup to real Bash.
    await writeFile(join(home,'sudo'),'#!/bin/sh\ntest "$1" = su || exit 97\nshift\nexec "$HOME/su" "$@"\n',{mode:0o700});
    await writeFile(join(home,'su'),[
      '#!/bin/sh',
      'test "$1" = -- && test "$2" = root && test "$3" = --noprofile && test "$4" = --norc && test "$5" = -pc || exit 98',
      'shift 2',nestedPty,''
    ].join('\n'),{mode:0o700});
    const parent=await shellPid(call);
    const {id}=await service.human('terminal.attachManaged',{connectionId:session.connectionId});
    const owner=await takeControl(service,id);
    await service.human('terminal.elevate.begin',owner);
    let state;
    for(let i=0;i<300;i++){
      state=await service.human('terminal.read',owner);
      if(state.elevation?.phase!=='switching')break;
      await delay(25);
    }
    assert.equal(state.elevation?.phase,'verified',state.elevation?.handoffReason);
    assert.equal(state.effectiveUid,0);
    await service.human('terminal.releaseControl',owner);
    await reconnect(call,session,'root');
    assert.notEqual(await shellPid(call),parent);
    await foreground(call,session,'root','native','menu');
    await foreground(call,session,'root','isolated','line');
    assert.equal((await call('run',{command:'exit',timeout:6})).result.status,'completed');
    assert.equal(await shellPid(call),parent);
    assert.deepEqual(events,{logins:1,shells:1});
  });

  check('two managed Bash switches route input to the innermost PTY and unwind in order',async t=>{
    const {username,uid}=userInfo();
    if(uid===0)return t.skip('requires a non-root target user');
    const {call,session,events,home}=await fixture(t,backend,{innerPty:true});
    const pids=[await shellPid(call)];
    for(let i=0;i<2;i++){
      const switched=await finishInState(call,'su -s /bin/bash '+username);
      assert.equal(switched.shellReady,true,switched.message);
      assert.match(switched.nextStep,/session\.effectiveUser.*identityId.*env_run/);
      pids.push(await shellPid(call));
    }
    assert.equal(new Set(pids).size,3);
    const vim=['/usr/bin/vim.tiny','/usr/bin/vim'].find(path=>spawnSync(path,['--version']).status===0);
    if(vim)await discardVimEdit(call,home,vim);
    else await foreground(call,session,username,'native','menu');
    assert.equal(await shellPid(call),pids[2]);
    for(const expected of [pids[1],pids[0]]){
      await finishInState(call,'exit');
      assert.equal(await shellPid(call),expected);
      await reconnect(call,session,username);
      await foreground(call,session,username,'native','menu');
    }
    assert.deepEqual(events,{logins:1,shells:1});
  });

  for(const innerPty of [false,true]){
    check('managed Bash on '+(innerPty?'a second PTY':'the original PTY')+' keeps interactive input in the switched shell',async t=>{
      const {username,uid}=userInfo();
      if(uid===0)return t.skip('requires a non-root target user');
      const {call,session,events}=await fixture(t,backend,{innerPty});
      const parent=(await call('run',{command:'echo $$'})).result.stdout.trim();
      const switched=await call('run',{command:'export TMOUT=0; cd /tmp && su -s /bin/bash '+username,timeout:8});
      assert.equal(switched.result.shellReady,true,switched.result.message);
      assert.match(switched.result.nextStep,/session\.effectiveUser.*identityId.*env_run/);
      assert.equal(switched.session.effectiveUser,username);
      const child=(await call('run',{command:'echo $$'})).result.stdout.trim();
      assert.notEqual(child,parent);
      assert.match(child,/^[0-9]+$/);
      await reconnect(call,session,username);
      await foreground(call,session,username,'native','menu');
      await foreground(call,session,username,'native','interrupt');
      await foreground(call,session,username,'isolated','menu');
      await foreground(call,session,username,'isolated','line');
      await foreground(call,session,username,'isolated','interrupt');
      assert.equal((await call('run',{command:'echo $$'})).result.stdout.trim(),child);
      assert.equal((await call('run',{command:'exit',timeout:6})).result.status,'completed');
      assert.equal((await call('run',{command:'echo $$'})).result.stdout.trim(),parent);
      await foreground(call,session,username,'native','menu');
      assert.deepEqual(events,{logins:1,shells:1});
    });
  }
}
