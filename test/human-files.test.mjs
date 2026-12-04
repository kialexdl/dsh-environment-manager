import test from 'node:test';
import assert from 'node:assert/strict';
import {access,chmod,mkdir,mkdtemp,readFile,rm,stat,symlink,writeFile} from 'node:fs/promises';
import {spawn} from 'node:child_process';
import {EventEmitter,once} from 'node:events';
import {randomBytes,randomUUID} from 'node:crypto';
import {tmpdir,userInfo} from 'node:os';
import {join} from 'node:path';
import ssh2 from '../vendor/ssh2.cjs';
import {SSHTransport} from '../lib/transport.mjs';
import {HumanFileChannel} from '../lib/human-files.mjs';
import {consoleError} from '../lib/console-server.mjs';
import {guardedProgram} from '../lib/human-files.mjs';
import {guardProgram} from '../lib/guarded-terminal.mjs';
import {testEd25519Key} from './fixtures/ssh-key.mjs';

test('independent owner panels transfer a full 8 MiB under a verified real uid and close on elevation change', {timeout:80000},async t=>{
  if(process.platform!=='linux')return t.skip('requires Linux file and PTY interfaces');
  try{await access('/usr/bin/python3');}catch{return t.skip('requires /usr/bin/python3');}
  const {username,uid,homedir}=userInfo(),key=testEd25519Key(),password=randomUUID();
  const bootstrapPrefix=guardedProgram(['test']).start.replace(/'\d+' '[a-f0-9]{64}'$/,'');
  const commands=[],children=new Set(),peers=new Set();let logins=0,sftpRequests=0;
  const server=new ssh2.Server({hostKeys:[key.private]},client=>{
    peers.add(client);client.on('error',()=>{});client.on('close',()=>peers.delete(client));
    client.on('authentication',ctx=>{
      if(ctx.method==='password' && ctx.username===username && ctx.password===password){logins++;ctx.accept();}
      else ctx.reject(['password']);
    });
    client.on('session',accept=>{
      const session=accept();
      session.on('pty',accept=>accept());
      session.on('shell',accept=>accept().resume());
      session.on('sftp',(_accept,reject)=>{sftpRequests++;reject();});
      session.on('exec',(accept,reject,{command})=>{
        const interactivePrefix=guardProgram('',80,24).command.replace(/ \d+ [a-f0-9]{64}$/,' ');
        const interactive=command.startsWith(interactivePrefix) && /^\d+ [a-f0-9]{64}$/.test(command.slice(interactivePrefix.length));
        if(!interactive){
          if(!command.startsWith(bootstrapPrefix) || !/^'\d+' '[a-f0-9]{64}'$/.test(command.slice(bootstrapPrefix.length)))return reject();
          commands.push(command);
        }
        const channel=accept(),child=spawn('/bin/sh',['-c',command],{stdio:['pipe','pipe','pipe']});
        children.add(child);child.stdin.on('error',()=>{});child.stderr.resume();
        channel.pipe(child.stdin);child.stdout.pipe(channel,{end:false});
        channel.on('close',()=>child.kill());
        child.on('close',code=>{children.delete(child);if(channel.writable){channel.exit(code??1);channel.end();}});
      });
    });
  });
  server.listen(0,'127.0.0.1');await once(server,'listening');
  const tx=new SSHTransport({backend:'node'});
  const dir=await mkdtemp(join(tmpdir(),'dsh-owner-files-'));
  t.after(async()=>{tx.shutdown();for(const p of peers)p.end();for(const child of children)child.kill();server.close();await rm(dir,{force:true,recursive:true});});
  const target={id:'node',identity:{id:'account',credentialId:'credential',user:username},
    address:'127.0.0.1',port:server.address().port,hostKey:key.public,credential:{id:'credential',type:'password',password}};
  const login=await tx.openHuman(target);
  // Exercise the interactive switch with a passwordless shell as the fixture's current user.
  const profile={user:username,command:'bash --noprofile --norc -i',revision:'r1',hasPassword:false};
  const {terminal}=await tx.openElevation(login.id,target,profile,{});
  const wait=async text=>{
    for(let i=0;i<75;i++){
      const out=await tx.read(terminal.id,i===0?0:cursor);
      cursor=out.cursor;seen+=Buffer.from(out.data,'base64').toString();
      if(text.test(seen))return;
      await new Promise(resolve=>setTimeout(resolve,60));
    }
    throw new Error('local fixture did not reach shell prompt');
  };
  let cursor=0,seen='';
  await wait(/bash-[0-9.]+[$#]/);
  await tx.confirmElevation(terminal.id);
  await tx.elevationResult(terminal.id);
  assert.equal(terminal.id,login.id);
  let secretsRead=0;
  const enter=()=>tx.openHumanFiles(terminal.id,profile,()=>{secretsRead++;return password;});
  const a=await enter(),b=await enter();
  assert.notEqual(a.handle,b.handle);assert.equal(logins,1);assert.equal(commands.length,2);assert.equal(secretsRead,0);
  assert.deepEqual([a.effectiveUser,a.effectiveUid,a.home],[username,uid,homedir]);
  const run=(op,path,extra={},handle=a.handle)=>tx.files(terminal.id,op,{path,...extra},handle);
  assert.equal((await run('list','.')).path,homedir);
  assert.ok((await run('list','/')).entries.some(f=>f.name==='etc' && f.type==='directory'));
  const path=join(dir,'new.bin'),raw=randomBytes(8*1024*1024),data=raw.toString('base64');
  assert.equal((await run('write',path,{data})).size,raw.length);
  assert.deepEqual(await readFile(path),raw);assert.equal((await stat(path)).mode & 0o777,0o600);
  const download=await run('read',path,{},b.handle);
  assert.equal(download.effectiveUid,uid);assert.equal(download.data,data);
  await assert.rejects(run('write',path,{data:''}),/已存在/);
  await symlink(path,join(dir,'link'));await assert.rejects(run('read',join(dir,'link')),/普通文件/);
  assert.throws(()=>run('list',dir+'/../'),/路径/);
  await writeFile(join(dir,'too-large'),Buffer.alloc(raw.length+1));
  await assert.rejects(run('read',join(dir,'too-large')),/8 MiB/);
  assert.throws(()=>run('write',join(dir,'too-large-2'),{data:Buffer.alloc(raw.length+1).toString('base64')}),/Base64/);
  assert.throws(()=>tx.files(login.id,'list',{path:'.'},'wrong-handle'),/已关闭/);
  assert.equal(tx.closeHumanFiles(terminal.id,a.handle).closed,true);
  assert.throws(()=>run('list',dir),/文件面板/);
  assert.ok((await run('list',dir,{},b.handle)).entries.some(f=>f.name==='new.bin'));
  if(uid!==0){
    const wrong=new HumanFileChannel('root',{user:'root',command:'su - root'},()=>{});
    await assert.rejects(wrong.open(tx.human(terminal.id).worker.client,()=>password),/实际文件进程的身份/);
    const restricted=join(dir,'restricted');await mkdir(restricted,{mode:0});
    try{await assert.rejects(run('list',restricted,{},b.handle),/权限/);}
    finally{await chmod(restricted,0o700);}
  }
  tx.invalidateElevation(target.id);
  assert.throws(()=>run('list',dir,{},b.handle),/不存在|关闭|断开/);
  assert.equal(logins,1);assert.equal(sftpRequests,0);
});

test('file credentials are requested only after protected authentication and never returned to the panel',async()=>{
  class Stream extends EventEmitter{
    stderr={resume(){}};sent=[];
    close(){} setEncoding(){}
    write(data,callback){
      if(!Buffer.isBuffer(data))this.sent.push(JSON.parse(data));
      callback();
    }
    frame(type,value){this.emit('data',JSON.stringify([type,value])+'\n');}
  }
  const profile={user:'root',command:'su - root'},secret=randomUUID();
  for(const password of [undefined,secret]){
    let calls=0;const stream=new Stream();
    const panel=new HumanFileChannel('ops',profile,()=>{});
    const result=panel.open({exec(_cmd,callback){callback(null,stream);}},()=>{calls++;return password;});
    stream.frame('ready',true);
    stream.frame('out',Buffer.from('Password: ').toString('base64'));
    assert.equal(calls,0);stream.frame('canSend',true);assert.equal(calls,1);
    if(password){
      assert.deepEqual(stream.sent,[['password',Buffer.from(secret).toString('base64')]]);
      stream.frame('receipt',true);
      stream.frame('out',Buffer.from('unknown peer line '+secret+'\n').toString('base64'));
      stream.emit('close');
    }else assert.deepEqual(stream.sent,[]);
    await assert.rejects(result,error=>{const body=consoleError(error);
      return body.code==='FILE_PASSWORD_REQUIRED' && !JSON.stringify(body).includes(secret);
    });
  }
  assert.throws(()=>new HumanFileChannel('ops',{user:'root',command:'su - maintenance'},()=>{}),/自定义切换命令/);
  assert.throws(()=>new HumanFileChannel('ops',{user:'nova',command:'su - root'},()=>{}),/自定义切换命令/);
});
