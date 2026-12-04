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
    const input=s=>tx.input(a.id,Buffer.from(s).toString('base64'));
    const run=(cmd,opts={})=>tx.runShared(first.id,cmd,{verify,expectedUser:user,...opts});
    const ready=async()=>{for(let i=0;i<80;i++){if(tx.getShared(first.id).terminalState==='ready')return;await wait(25);}assert.fail('primary prompt missing');};
    await input('cd /var; shared_value=operator\r');await ready();
    assert.equal((await run('pwd')).stdout.trim(),'/var');
    assert.equal((await run('printf "%s\\n" "$shared_value"')).stdout.trim(),'operator');
    const preserved=tx.getShared(first.id),tty=(await run('tty')).stdout.trim();
    assert.match(tty,/^\/dev\//);
    await assert.rejects(run('true',{inputEpoch:preserved.inputEpoch}),/变化/);
    assert.equal((await run('cd /tmp')).cwd,'/tmp');
    assert.equal((await run('false')).exitCode,1);
    assert.equal((await run("printf first\\n\nprintf second")).stdout.includes('second'),true);
    await input('pwd; tty\r');await ready();
    assert.match(Buffer.from(tx.read(first.id,0).data,'base64').toString(),/\/tmp/);
    await input('printf editing');await assert.rejects(run('true'),/尚未发送/);
    await input('\x03');await ready();
    const active=run("printf 'foreground-%s\\n' started; sleep 6");
    const began=()=>Buffer.from(tx.read(first.id,0).data,'base64').includes('foreground-started');
    for(let i=0;i<200 && !began();i++)await wait(15);
    assert.equal(began(),true,'the long-running command must actually start before the operator interrupts it');
    await assert.rejects(run('true'),/尚未发送/);
    await input('\x03');assert.notEqual((await active).exitCode,0);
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
