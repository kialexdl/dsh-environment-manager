import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {lstat,mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir,userInfo} from 'node:os';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';
import {localEndpoint} from './fixtures/loopback-shell.mjs';

// Direct worker requests exercise remote checks independently of model-side
// validation. The target is the disposable loopback account from the fixture.
for(const backend of ['node','native']){
  test(backend+' guard binds keyboard proofs to one PTY, process, task, account and write',{timeout:30000},async t=>{
    if(process.platform!=='linux')return t.skip('Linux job control');
    if(backend==='native' && spawnSync('python3',['-B','-c','import ssh_native; assert ssh_native.init(0)==0'],
      {cwd:new URL('../lib/',import.meta.url)}).status!==0)return t.skip('libssh2 unavailable');
    const home=await mkdtemp(join(tmpdir(),'dsh-guard-'));
    const endpoint=await localEndpoint(home,userInfo().username);
    const transport=new SSHTransport({backend});
    const service=new EnvironmentService({directory:join(home,'store'),transport});
    t.after(async()=>{await service.close();await endpoint.close();await rm(home,{recursive:true,force:true});});
    await service.human('host.put',{host:{...endpoint.host,id:'host',name:'loopback'}});
    await service.human('access.mode',{hostId:'host',mode:'all'});
    const call=(op,args={})=>service.ai({chatId:'chat',approve:()=>true},op,{
      hostId:'host',identityId:'login',...args
    }).then(reply=>reply.result);
    await call('connect');
    const {worker,sharedShell}=transport.textTerminal('chat','host','login');
    const probe=(task,action,extra={})=>worker.call('run.input',{action,runId:task.runId,
      data:{mode:task.mode,shellPid:sharedShell.shellPid,uid:sharedShell.uid,...extra}});
    const reservation={runId:'4'.repeat(32),mode:'native'};
    const account={user:userInfo().username};
    assert.equal(await probe(reservation,'prepareSwitch',{...account,uid:sharedShell.uid+1}),null);
    assert.equal(await probe(reservation,'open',{uid:sharedShell.uid+1}),null);
    const link=await probe(reservation,'prepareSwitch',account);
    assert.match(link.address,/^[0-9a-f]{40}$/);
    const path='/tmp/.dsh-pty-'+link.address;
    await probe({...reservation,runId:'5'.repeat(32)},'cancelSwitch');
    for(const name of ['up','down']){
      const file=await lstat(join(path,name));
      assert.ok(file.isFIFO());
      assert.equal(file.mode&0o777,0o600);
    }
    await probe(reservation,'cancelSwitch');
    await assert.rejects(lstat(path),{code:'ENOENT'});
    const state=task=>probe(task,'keyboardState');
    const send=(task,proof,text,extra={})=>probe(task,'keyboardSend',{
      bytes:Buffer.from(text).toString('base64'),proof,...extra
    });
    const wait=(task,expect_end_str)=>call('terminal_state',{runId:task.runId,expect_end_str,timeout:4});
    await writeFile(join(home,'raw.py'),[
      'import os, termios, tty',
      'original = termios.tcgetattr(0)',
      'try:',
      '    tty.setraw(0)',
      '    print("RAW_READY", flush=True)',
      '    assert os.read(0, 1) == b"x"',
      '    print("Password: ", end="", flush=True)',
      '    assert os.read(0, 1) == b"y"',
      'finally:',
      '    termios.tcsetattr(0, termios.TCSANOW, original)'
    ].join('\n'));
    for(const mode of ['native','isolated']){
      const task=await call('run',{command:'/usr/bin/python3 raw.py',mode,expect_end_str:'RAW_READY',timeout:4});
      const first=await state(task);
      assert.ok(first.proof,first.reason);
      assert.equal(first.echo,false);
      assert.equal(first.canonical,false);
      assert.equal((await state(task)).proof,first.proof);
      assert.equal(await send({...task,runId:'0'.repeat(32)},first.proof,'x'),false);
      assert.equal(await send(task,first.proof,'x',{uid:sharedShell.uid+1}),false);
      for(const text of ['x'.repeat(1025),'x\ry','x\x03']){
        const current=await state(task);
        assert.ok(current.proof);
        assert.equal(await send(task,current.proof,text),false);
      }
      const current=await state(task);
      assert.equal(await send(task,current.proof,'x'),true);
      assert.equal(await send(task,current.proof,'y'),false);
      assert.match((await wait(task,'Password: ')).output,/Password: /);
      assert.match((await state(task)).reason,/私密/);
      const data=Buffer.from('y').toString('base64');
      if(mode==='native')await worker.call('input',{data});
      else await worker.call('run.input',{action:'owner',runId:task.runId,data});
      assert.equal((await wait(task,'never')).exitCode,0);
      assert.equal((await state(task)).proof,undefined);
    }
    const sleep=await call('run',{command:'echo SLEEPING; sleep 15',expect_end_str:'SLEEPING',timeout:4});
    // The echo may arrive before job control has switched to the new process.
    const deadline=Date.now()+3000;
    let proof;
    do{proof=await state(sleep);}while(!proof.proof && Date.now()<deadline);
    assert.equal(proof.interruptOnly,true,proof.reason);
    assert.equal(await send(sleep,proof.proof,'unexpected command\r'),false);
    assert.equal(await send(sleep,(await state(sleep)).proof,'\x03'),true);
    assert.equal((await wait(sleep,'never')).status,'completed');
    assert.equal((await call('run',{command:'echo safe'})).stdout.trim(),'safe');
    const vim=['/usr/bin/vim.tiny','/usr/bin/vim'].find(p=>spawnSync(p,['--version']).status===0);
    if(vim && spawnSync('git',['--version']).status===0){
      const contents='[test]\n  value = EDITOR_CONTENT\n';
      await writeFile(join(home,'config'),contents);
      const edit=await call('run',{command:'GIT_EDITOR='+vim+' git config --file config --edit',
        expect_end_str:'EDITOR_CONTENT',timeout:5});
      assert.match(edit.output,/EDITOR_CONTENT/);
      // A visible line may precede the rest of the first repaint. Input
      // must still be refused while terminal output is pending.
      const run=transport.textTerminal('chat','host','login').textRun;
      const renderedBy=Date.now()+2000;
      while(Date.now()-run.lastData<80 && Date.now()<renderedBy)await delay(20);
      const editor=await state(edit);
      assert.ok(editor.proof,editor.reason);
      assert.equal(editor.canonical,false);
      assert.equal(await send(edit,editor.proof,'\x1b:q!\r'),true);
      assert.equal((await wait(edit,'never')).exitCode,0);
      assert.equal(await readFile(join(home,'config'),'utf8'),contents);
    }
  });
}
