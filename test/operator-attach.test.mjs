import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {userInfo,tmpdir} from 'node:os';
import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {setTimeout as wait} from 'node:timers/promises';
import {SharedShell} from '../lib/shared-shell.mjs';
import {SSHTransport} from '../lib/transport.mjs';

test('owner and approved conversation use one foreground shell including cwd, variables, exit status, replay and input ownership',
  {skip:process.platform!=='linux',timeout:14000},async t=>{
    const user=userInfo().username, target={id:'h',address:'local',port:22,hostKey:'local',
      identity:{id:'i',user,credentialId:'c'},credential:{id:'c',type:'password',revision:1}};
    const home=await mkdtemp(join(tmpdir(),'dsh-readline-'));
    t.after(()=>rm(home,{recursive:true,force:true}));
    await writeFile(join(home,'.bashrc'),`PROMPT_COMMAND=('PS1="custom $PWD > "')\n`);
    let shells=0;
    const tx=new SSHTransport({backend:'node'});t.after(()=>tx.shutdown());
    tx.createWorker=(out,close)=>{
      let child;
      return {closed:false,async call(op,body){
        if(op==='connect'){
          assert.ok(body.startup);shells++;
          child=spawn('script',['-eqfc',body.startup,'/dev/null'],{cwd:home,env:{...process.env,HOME:home,TERM:'dumb'}});
          child.stdout.on('data',out);child.stderr.on('data',out);
          child.on('close',()=>this.stop());return {};
        }
        if(op==='resize' || op==='switch.end')return {};
        if(op==='run.input' && body.action==='drainOwner')return null; // plain PTY without a guard
        if(op==='input'){child.stdin.write(Buffer.from(body.data,'base64'));return {};}
        throw Error(op);
      },stop(){if(this.closed)return;this.closed=true;child.kill();close('terminated');}};
    };
    const verify=()=>{}, first=await tx.sharedTerminal(target,'chat',verify);
    const a=await tx.attachManaged(first.id), b=await tx.attachManaged(first.id);
    assert.equal(a.id,b.id);assert.equal(a.id,first.id);assert.equal(shells,1);
    // The first prompt expansion and the following screen paint can arrive in
    // separate transport packets. Observe the rendered short prompt before replay.
    const journal=()=>Buffer.from(tx.read(a.id,0).data,'base64').toString();
    for(let i=0;i<80 && !journal().includes('custom ');i++)await wait(25);
    assert.match(journal(),/custom /);
    const take=()=>tx.takeControl(a.id,{controlEpoch:tx.getShared(a.id).controlEpoch});
    let control=await take();
    const input=s=>tx.input(a.id,Buffer.from(s).toString('base64'),control.controlToken);
    const run=(cmd,opts={})=>tx.runShared(first.id,cmd,{verify,expectedUser:user,...opts});
    const ready=async()=>{for(let i=0;i<80;i++){if(tx.getShared(first.id).terminalState==='ready')return;await wait(25);}assert.fail('primary prompt missing');};
    await input('cd /var; shared_value=operator\r');await ready();
    await tx.releaseControl(a.id,{controlToken:control.controlToken});
    assert.equal((await run('pwd')).stdout.trim(),'/var');
    assert.equal((await run('printf "%s\\n" "$shared_value"')).stdout.trim(),'operator');
    const preserved=tx.getShared(first.id),tty=(await run('tty')).stdout.trim();
    assert.match(tty,/^\/dev\//);
    await assert.rejects(run('true',{inputEpoch:preserved.inputEpoch}),/变化/);
    assert.equal((await run('cd /tmp')).cwd,'/tmp');
    assert.equal((await run('false')).exitCode,1);
    assert.equal((await run("printf first\\n\nprintf second")).stdout.includes('second'),true);
    control=await take();
    const before=tx.read(first.id,0,control.controlToken).cursor;
    await input('pwd; tty\r');await ready();
    const screen=Buffer.from(tx.read(first.id,before,control.controlToken).data,'base64').toString();
    assert.match(screen,/\/tmp/);assert.ok(screen.includes(tty));
    await input('printf editing');
    await assert.rejects(async()=>tx.releaseControl(a.id,{controlToken:control.controlToken}),/未提交/);
    assert.equal(tx.getShared(a.id).controlMode,'manual');
    await assert.rejects(run('true'),/尚未发送|接管/);
    await input('\x03');await ready();
    await tx.releaseControl(a.id,{controlToken:control.controlToken});
    const active=run("printf 'foreground-%s\\n' started; sleep 6");
    const began=()=>Buffer.from(tx.read(first.id,0).data,'base64').includes('foreground-started');
    for(let i=0;i<200 && !began();i++)await wait(15);
    assert.equal(began(),true,'the long-running command must actually start before the operator interrupts it');
    await assert.rejects(run('true'),/尚未发送/);
    control=await take();
    await input('\x03');assert.notEqual((await active).exitCode,0);
    await tx.releaseControl(a.id,{controlToken:control.controlToken});
    assert.ok(tx.closeHuman(first.id));assert.throws(()=>tx.read(first.id),/不存在/);
    assert.equal((await tx.attachManaged(first.id)).id,first.id);
    assert.equal((await run('pwd')).stdout.trim(),'/tmp');
    assert.equal(shells,1);
    assert.ok(tx.release('chat','h','i'));assert.throws(()=>tx.read(first.id));
  });

test('prompt parser streams torn frames and excludes owner private input/output from command results',async()=>{
  const packets=[],publicBytes=[],privateBytes=[];
  const sh=new SharedShell({write:async(op,body)=>{packets.push([op,body]);},
    output:(bytes,privateOutput)=>(privateOutput?privateBytes:publicBytes).push(bytes)});
  const frame=(exit=0,user='alice')=>Buffer.concat([sh.prefix,Buffer.from(exit+';1000;'+Buffer.from(user).toString('base64')+';Lw==;1234\x07'),sh.prefix,Buffer.from('readline\x07')]);
  sh.consume(frame().subarray(0,4));sh.consume(frame().subarray(4));
  const call=sh.run('read value',{verify:()=>{},expectedUser:'alice'});await wait(0);
  sh.consume(Buffer.concat([sh.prefix,Buffer.from('check;1\x07')]));
  await sh.owner(Buffer.from('owner-input\r').toString('base64'));
  await assert.rejects(call,/接管/);
  sh.consume(Buffer.from('private-user-output'));sh.consume(frame());assert.equal(sh.state,'ready');
  assert.equal(Buffer.concat(publicBytes).length,0);
  assert.equal(Buffer.concat(privateBytes).toString(),'private-user-output');
  const change=sh.beginSwitch('sudo su','root');
  sh.consume(Buffer.concat([sh.prefix,Buffer.from('check;1\x07')]));await change;
  assert.equal(packets.at(-1)[0],'switch.begin');assert.equal(Buffer.from(packets.at(-1)[1].data,'base64').toString(),'sudo su\r');
  assert.equal(sh.state,'private');assert.rejects(async()=>sh.run('echo no',{verify:()=>{}}),/尚未发送/);
  await sh.installAtConfirmedPrompt();sh.consume(frame(0,'root'));
  assert.equal(sh.effectiveUser,'root');
  assert.equal(sh.state,'ready');
});

test('buffer check never writes into an already edited remote line, or settles a later call after cancellation',async()=>{
  const writes=[];
  let rejectLate;
  const sh=new SharedShell({output:()=>{},write:(op,{data})=>{
    const bytes=Buffer.from(data,'base64').toString();writes.push(bytes);
    if(bytes==='delayed\r')return new Promise((_,reject)=>{rejectLate=reject;});
    return Promise.resolve();
  }});
  const signal=(text)=>sh.consume(Buffer.concat([sh.prefix,Buffer.from(text+'\x07')]));
  const prompt=()=>{signal('0;1000;dXNlcg==;Lw==;123');signal('readline');};
  prompt();
  let checks=0;
  const denied=sh.run('denied',{verify:()=>{if(++checks===2)throw Error('revoked');}});
  await assert.rejects(denied,/revoked/);assert.equal(sh.state,'ready');assert.deepEqual(writes,[]);
  await sh.owner(Buffer.from('q').toString('base64'));
  prompt();assert.equal(sh.state,'ready'); // A foreground pager returned to the shell.
  const stale=sh.run('never-sent',{verify:()=>{}});
  signal('check;0');await assert.rejects(stale,/尚未提交/);
  assert.ok(!writes.includes('never-sent\r'));assert.equal(sh.state,'editing');
  prompt();
  const first=sh.run('delayed',{verify:()=>{}});signal('check;1');prompt();await first;
  const next=sh.run('second',{verify:()=>{}});rejectLate(Error('old failure'));await wait(0);
  signal('check;1');prompt();assert.equal((await next).exitCode,0);
});

test('a split Bash keymap diagnostic or an unanswered check cannot submit, retry, or authorize a later line',async()=>{
  for(const diagnostic of ['无法为命令找到键映射','cannot find keymap for command',null]){
    const writes=[];
    const shell=new SharedShell({write:async(op,{data})=>writes.push(Buffer.from(data,'base64').toString()),output:()=>{}});
    const mark=value=>shell.consume(Buffer.concat([shell.prefix,Buffer.from(value+'\x07')]));
    const prompt=(short=true)=>{
      mark('0;0;cm9vdA==;Lw==;42');
      mark(short?'readline;short':'readline');
    };
    prompt();
    const code=diagnostic?'SSH_READLINE_KEYMAP':'SSH_READLINE_TIMEOUT';
    const failed=assert.rejects(shell.run('never',{verify(){},timeoutMs:diagnostic?5000:15}),
      error=>error.code===code && /命令未发送/.test(error.message));
    if(diagnostic){
      shell.consume(Buffer.from('bash: bash_exec'));
      shell.consume(Buffer.from('ute_unix_command: '+diagnostic+'\r\n'));
    }else await wait(35);
    await failed;
    assert.equal(shell.state,'untracked');
    mark('check;1');
    assert.throws(()=>shell.run('also never',{verify(){}}),{code});
    assert.deepEqual(writes,['\x18\x1d']);
    // An existing site hook can still use the legacy protocol. The next
    // prompt selects its own key, even on return to a previously seen shell.
    for(const short of [false,true]){
      prompt(short);
      const next=shell.run('true',{verify(){}});
      assert.equal(writes.at(-1),short?'\x18\x1d':'\x1b[137;9~');
      mark('check;1');
      assert.equal(writes.at(-1),'true\r');
      shell.consume(Buffer.from('bash_execute_unix_command: part of ordinary program output\r\n'));
      prompt(short);
      assert.equal((await next).exitCode,0);
    }
    shell.close();
  }
});
