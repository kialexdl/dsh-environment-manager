import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import {tmpdir,userInfo} from 'node:os';
import {join} from 'node:path';
import {setTimeout as sleep} from 'node:timers/promises';
import {SharedShell} from '../lib/shared-shell.mjs';

const noPty=process.platform!=='linux'||spawnSync('script',['--version']).status!==0;
async function interactive(t,profile,{ordinary=false,noFd=false,command,term='xterm-256color'}={}) {
  const home=await mkdtemp(join(tmpdir(),'dsh-prompt-'));
  await writeFile(join(home,'.bashrc'),"PS1='SITE_READY > '\n"+profile+'\n');
  const screen=[],writes=[];
  let child;
  const shell=new SharedShell({ordinary,output:bytes=>screen.push(Buffer.from(bytes)),write:async(op,value)=>{
    if(op==='switch.end')return;
    assert.equal(op,'input');
    const data=Buffer.from(value.data,'base64');writes.push(data.toString());child.stdin.write(data);
  }});
  const startup=noFd?shell.startup.replace('[ -r /dev/fd/3 ]','false'):shell.startup;
  child=spawn('script',['-eqfc',command || (ordinary?'exec bash --rcfile ~/.bashrc -i':startup),'/dev/null'],
    {env:{...process.env,TERM:term,HOME:home,HISTFILE:'/dev/null'}});
  child.stdout.on('data',bytes=>shell.consume(bytes));
  child.stderr.resume();
  child.once('close',()=>shell.close());
  t.after(async()=>{
    if(child.exitCode===null && child.signalCode===null){
      child.stdin.end('exit\r');
      await Promise.race([new Promise(r=>child.once('close',r)),sleep(150)]);
      if(child.exitCode===null && child.signalCode===null)child.kill('SIGKILL');
    }
    await rm(home,{recursive:true,force:true});
  });
  async function until(predicate){
    const end=Date.now()+3500;
    while(!predicate() && Date.now()<end)await sleep(12);
    assert.ok(predicate(),'expected terminal state or output was never observed');
  }
  return {shell,screen:()=>Buffer.concat(screen).toString(),until,writes};
}

for(const ordinary of [false,true]){
  const mode=ordinary?'already open owner terminal':'managed terminal';
  test(mode+' initializes hardened Bash and preserves the command status, site prompt and identity',{skip:noPty,timeout:12000},async t=>{
    const profile="unset PS0 PROMPT_COMMAND; PROMPT_COMMAND='PS1=\"SITE_READY > \";'; set -u; PATH=/unpopulated/site-bin";
    const {shell,screen,until}=await interactive(t,profile,{ordinary});
    if(ordinary) {
      await until(()=>screen().includes('SITE_READY > '));
      await shell.prepareOrdinarySwitch(2400);
    }else await shell.waitReady(2400);
    assert.equal(shell.effectiveUser,userInfo().username);
    assert.equal(shell.state,'ready');
    assert.equal((await shell.run('false',{verify:()=>{},timeoutMs:2000})).exitCode,1);
    assert.equal((await shell.run("printf 'reply:%s\\n' ok",{verify:()=>{},timeoutMs:2000})).stdout.trim(),'reply:ok');
  });
}

test('read-only PS1 preserves the site prompt and the actual exit status',{skip:noPty,timeout:8000},async t=>{
  const {shell}=await interactive(t,'readonly PS1');
  await shell.waitReady(2400);
  const result=await shell.run('false',{verify:()=>{},timeoutMs:2000});
  assert.equal(result.exitCode,1);
  assert.equal(result.effectiveUser,userInfo().username);
});

for(const [ordinary,noFd,asArray] of [[true,false,false],[false,false,true],[false,true,false]]) {
  test(`locked site hook preserves command status and original shell (ordinary=${ordinary}, noFd=${noFd})`,{skip:noPty,timeout:12000},async t=>{
    const profile=[
      'PS1=\'[fsp@ENS-NGINX-02 ~]$ $(true)$(false)\'',
      'audit() { printf "%s\\n" "$?" >> "$HOME/audit"; true; }',
      asArray?"PROMPT_COMMAND=('audit' ':')":"PROMPT_COMMAND='audit; :'",
      'readonly PROMPT_COMMAND',
      'set -u'
    ].join('\n');
    const {shell,screen,until,writes}=await interactive(t,profile,{ordinary,noFd});
    if(ordinary){
      await until(()=>screen().includes('[fsp@ENS-NGINX-02 ~]$'));
      await shell.prepareOrdinarySwitch(2400);
    }else await shell.waitReady(2400);
    assert.equal(shell.effectiveUser,userInfo().username);
    const originalPid=shell.shellPid;
    const run=cmd=>shell.run(cmd,{verify:()=>{},timeoutMs:2000});
    const failures="(exit 37) # approved literal";
    assert.equal((await run(failures)).exitCode,37);
    if(!noFd)assert.ok(writes.includes(failures+'\r'),'calibrated shell must dispatch the approved command verbatim');
    assert.equal((await run('tail -1 "$HOME/audit"')).stdout.trim(),'37');
    assert.equal((await run('not_a_dsh_test_command')).exitCode,127);
    assert.equal((await run('false | true')).exitCode,0);
    assert.equal((await run('set -o pipefail; false | true')).exitCode,1);
    assert.equal((await run('cd /tmp; export DSH_CASE=visible')).cwd,'/tmp');
    assert.equal((await run('printf "%s:%s" "$DSH_CASE" "$$"')).stdout.trim(),'visible:'+originalPid);
    assert.match((await run('declare -p PROMPT_COMMAND')).stdout,/declare -[^ ]*r[^ ]* PROMPT_COMMAND=.*audit/);
    await shell.send('input','partial');
    await assert.rejects(shell.beginSwitch('sudo su','root'),/尚未提交/);
    assert.ok(!writes.includes('sudo su\r'));
  });
}

for(const noFd of [false,true]){
  test('interrupt in a locked site shell never reports success, fd fallback '+noFd,{skip:noPty,timeout:8000},async t=>{
    const {shell,until,screen}=await interactive(t,"PROMPT_COMMAND=':'; readonly PROMPT_COMMAND",{noFd});
    await shell.waitReady(1800);
    const running=shell.run("printf 'sleep-%s\\n' started; sleep 8",{verify:()=>{},timeoutMs:3200});
    const observed=running.then(result=>result.exitCode,e=>e.message);
    await until(()=>screen().includes('sleep-started\r\n'));
    await shell.owner(Buffer.from([3]).toString('base64'));
    if(noFd)assert.match(String(await observed),/^(130|.*未收到该命令的退出状态.*)$/);
    else assert.equal(await observed,130);
    assert.equal((await shell.run('true',{verify:()=>{},timeoutMs:1500})).exitCode,0);
  });
}

for(const ordinary of [false,true]){
  test('initializing locked hook retains errexit and does not terminate the login, ordinary '+ordinary,{skip:noPty,timeout:7000},async t=>{
    const {shell,until,screen}=await interactive(t,"PROMPT_COMMAND=':'; readonly PROMPT_COMMAND; set -e",{ordinary});
    if(ordinary){
      await until(()=>screen().includes('SITE_READY > '));
      await shell.prepareOrdinarySwitch(1800);
    }else await shell.waitReady(1800);
    const result=await shell.run('printf "flags=%s\\n" "$-" # retained',{verify:()=>{},timeoutMs:2000});
    assert.equal(result.exitCode,0);
    assert.match(result.stdout,/flags=[^\n]*e/);
  });
}

test('locked prompt command and unavailable PS1 fail explicitly without changing the owner shell',{skip:noPty},async t=>{
  const {shell,until,screen}=await interactive(t,"PROMPT_COMMAND=':'; readonly PROMPT_COMMAND PS1",{ordinary:true});
  await until(()=>screen().includes('SITE_READY > '));
  await assert.rejects(shell.prepareOrdinarySwitch(800),error=>error.code==='SSH_PROMPT_UNSUPPORTED' && /PS1/.test(error.message));
  await shell.owner(Buffer.from("printf 'still-%s\\n' usable\r").toString('base64'));
  await until(()=>screen().includes('still-usable\r\n'));
});

test('site rewriting PS1 is identified and never dispatches a switch',{skip:noPty},async t=>{
  const {shell,until,screen,writes}=await interactive(t,`PROMPT_COMMAND='PS1="SITE_READY > "'; readonly PROMPT_COMMAND`,{ordinary:true});
  await until(()=>screen().includes('SITE_READY > '));
  await assert.rejects(shell.prepareOrdinarySwitch(280),error=>error.code==='SSH_PROMPT_TIMEOUT' && /重写/.test(error.message));
  assert.equal(shell.effectiveUser,null);
  assert.ok(!writes.includes('sudo su\r'));
});

test('startup fallback is a real persistent interactive Bash and sources the profile once',{skip:noPty,timeout:8000},async t=>{
  const {shell}=await interactive(t,'SITE_INIT=$((${SITE_INIT:-0}+1)); set -u',{noFd:true});
  await shell.waitReady(2400);
  const result=await shell.run('printf "%s:%s\\n" "$SITE_INIT" "$BASH_VERSION"',{verify:()=>{},timeoutMs:2000});
  assert.match(result.stdout.trim(),/^1:\d+\./);
});

test('unsupported owner login leaves manual input usable and a later Bash retry succeeds',{skip:noPty,timeout:9000},async t=>{
  const {shell,screen,until}=await interactive(t,'',{ordinary:true,command:"PS1='SITE_READY > ' exec /bin/sh -i"});
  await until(()=>screen().includes('SITE_READY > '));
  await assert.rejects(shell.prepareOrdinarySwitch(1800),{code:'SSH_PROMPT_UNSUPPORTED'});
  assert.equal(shell.private,false);assert.equal(shell.state,'untracked');
  await shell.owner(Buffer.from("printf 'manual-%s\\n' usable\r").toString('base64'));
  await until(()=>screen().includes('manual-usable'));
  await shell.owner(Buffer.from("exec bash --rcfile ~/.bashrc -i\r").toString('base64'));
  await until(()=>screen().slice(screen().indexOf('exec bash --rcfile')).includes('SITE_READY > '));
  await shell.prepareOrdinarySwitch(1800);
  assert.equal(shell.state,'ready');
});

test('an early disconnect or foreground keystrokes cannot satisfy the first-prompt handshake',async()=>{
  const shell=new SharedShell({write:async()=>{},output:()=>{}});
  await shell.owner(Buffer.from('a').toString('base64'));
  await assert.rejects(shell.waitReady(15),{code:'SSH_PROMPT_TIMEOUT'});
  const pending=shell.waitReady(1000);
  shell.close();
  await assert.rejects(pending,{code:'SSH_DISCONNECTED'});
  await assert.rejects(shell.waitReady(10),{code:'SSH_DISCONNECTED'});
});

test('a truncated setup frame cannot swallow owner output after ordinary startup times out',async()=>{
  const visible=[];
  const shell=new SharedShell({ordinary:true,output:bytes=>visible.push(bytes),write:async()=>{
    shell.consume(Buffer.concat([shell.prefix,Buffer.from('setup;')]));
  }});
  await assert.rejects(shell.prepareOrdinarySwitch(15),{code:'SSH_PROMPT_TIMEOUT'});
  shell.consume(Buffer.from('manual output\r\n'));
  assert.equal(Buffer.concat(visible).toString(),'manual output\r\n');
});

for(const ordinary of [false,true]){
  test('a horizontally clipped prompt still verifies the input line before switching, ordinary '+ordinary,{skip:noPty,timeout:12000},async t=>{
    const profile='stty cols 36; PS1="a prompt that is much longer than the available terminal width > "';
    const {shell,until,screen}=await interactive(t,profile,{ordinary,term:'dumb'});
    if(ordinary){
      // A printable profile sentinel confirms the real shell started, even on
      // terminals where Readline crops the whole first prompt off the screen.
      await shell.owner(Buffer.from("printf '%s-%s\\n' owner started\r").toString('base64'));
      await until(()=>screen().includes('owner-started\r\n'));
      await shell.prepareOrdinarySwitch(2400);
    }else await shell.waitReady(2400);
    const result=await shell.run('false',{verify:()=>{},timeoutMs:2400});
    assert.equal(result.exitCode,1);
    assert.equal(result.effectiveUser,userInfo().username);
    // Simulate a second terminal writer, bypassing the local inputEpoch: only
    // the real Readline buffer proof can catch an already edited command here.
    await shell.send('input','partial');
    await assert.rejects(shell.beginSwitch('sudo su','root'),/尚未提交/);
    assert.equal(shell.state,'editing');
    assert.equal(shell.private,false);
  });
}

test('both insert modes preserve partial input when a site changes modes or redirects stdout',
  {skip:noPty,timeout:12000},async t=>{
    for(const profile of [
      "readonly PROMPT_COMMAND='set -o vi'; exec >/dev/null",
      "set -o vi; PROMPT_COMMAND='set -o emacs'",
      String.raw`site_reset() { builtin bind -r '\C-x\C-]'; }; PROMPT_COMMAND=site_reset`
    ]){
      const {shell,writes,screen}=await interactive(t,profile);
      await shell.waitReady(2000);
      const run=command=>shell.run(command,{verify(){},timeoutMs:1500});
      const proof=await run("printf 'reply:%s\\n' ok >&2");
      assert.equal(proof.stdout.trim(),'reply:ok',profile);
      assert.equal((await run('false')).exitCode,1);
      assert.deepEqual(writes.filter((_,i)=>i%2===0),['\x18\x1d','\x18\x1d']);
      await shell.send('input','partial');
      await assert.rejects(run('echo NOT_AUTHORIZED'),/尚未提交/);
      assert.equal(shell.state,'editing');
      assert.equal(writes.at(-1),'\x18\x1d');
      assert.doesNotMatch(screen(),/bash_execute_unix_command|NOT_AUTHORIZED/);
      await shell.send('input','\x03');
    }
  });

test('a disabled line editor never receives the empty-line probe or the requested command',
  {skip:noPty,timeout:5000},async t=>{
    const {shell,writes}=await interactive(t,"PROMPT_COMMAND='set +o emacs'");
    await assert.rejects(shell.waitReady(2000),/行编辑/);
    assert.throws(()=>shell.run('never',{verify(){}}),/行编辑/);
    assert.deepEqual(writes,[]);
  });
