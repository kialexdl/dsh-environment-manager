import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {access,chmod,mkdtemp,readFile,readdir,rm,stat,symlink,writeFile} from 'node:fs/promises';
import {createServer} from 'node:net';
import {join} from 'node:path';
import {tmpdir,userInfo} from 'node:os';
import {randomBytes} from 'node:crypto';
import ssh2 from '../vendor/ssh2.cjs';
import {testEd25519Key} from './fixtures/ssh-key.mjs';
import {NodeSftpFiles} from '../lib/node-sftp.mjs';

test('Node SFTP interoperates with OpenSSH while keeping workspace files and conversations isolated', {timeout:30000}, async t=>{
  if (process.platform!=='linux') return t.skip('fixture requires a Linux OpenSSH server');
  const sshd=process.env.DSH_SSHD || '/usr/sbin/sshd';
  try { await access(sshd); } catch { return t.skip('OpenSSH server unavailable'); }
  const root=await mkdtemp(join(tmpdir(),'dsh-node-sftp-'));
  const disk=await mkdtemp(join(root,'remote-'));
  const host=testEd25519Key();
  const login=testEd25519Key();
  const clients=[];
  let server;
  t.after(async()=>{
    for (const client of clients) client.destroy();
    if (server && server.exitCode===null && !server.signalCode) {
      const done=new Promise(resolve=>server.once('close',resolve));server.kill();await done;
    }
    await rm(root,{recursive:true,force:true});
  });
  await writeFile(join(root,'host'),host.private,{mode:0o600});
  await writeFile(join(root,'authorized'),login.public);
  const socket=createServer();
  await new Promise((ok,bad)=>socket.once('error',bad).listen(0,'127.0.0.1',ok));
  const port=socket.address().port;
  await new Promise(ok=>socket.close(ok));
  const config=join(root,'config');
  await writeFile(config,[
    'ListenAddress 127.0.0.1','Port '+port,'HostKey '+join(root,'host'),
    'AuthorizedKeysFile '+join(root,'authorized'),'PidFile '+join(root,'sshd.pid'),
    'StrictModes no','UsePAM no','PasswordAuthentication no','AllowUsers '+userInfo().username,
    'Subsystem sftp internal-sftp -d '+disk
  ].join('\n')+'\n');
  server=spawn(sshd,['-e','-D','-f',config],{stdio:['ignore','ignore','pipe']});
  await new Promise((ok,bad)=>{
    let log='';
    server.once('error',bad);
    server.once('exit',()=>bad(new Error('OpenSSH failed to start: '+log)));
    server.stderr.on('data',chunk=>{log+=chunk;if(log.includes('Server listening'))ok();});
  });
  async function connect() {
    const client=new ssh2.Client();
    clients.push(client);
    await new Promise((ok,bad)=>client.once('ready',ok).once('error',bad).connect({
      host:'127.0.0.1',port,username:userInfo().username,privateKey:login.private,
      hostVerifier:key=>key.equals(ssh2.utils.parseKey(host.private).getPublicSSH())
    }));
    return new NodeSftpFiles(client);
  }
  const human=await connect(), ai=await connect(), other=await connect();
  const bytes=randomBytes(393217), data=bytes.toString('base64');
  await human.run('write',{path:'upload.bin',data},false);
  assert.deepEqual(await readFile(join(disk,'upload.bin')),bytes);
  assert.equal((await stat(join(disk,'upload.bin'))).mode & 0o777,0o600);
  assert.equal((await human.run('read',{path:'upload.bin'},false)).data,data);
  assert.deepEqual((await human.run('list',{path:'.'},false)).entries.map(x=>x.name),['upload.bin']);
  await assert.rejects(human.run('write',{path:'upload.bin',data:''},false),/已存在/);
  await symlink(root,join(disk,'link'));
  await assert.rejects(human.run('read',{path:'link/host'},false),/链接/);
  await assert.rejects(human.run('read',{path:'../host'},false),/相对路径/);
  await assert.rejects(human.run('read',{path:'C:\\outside'},false),/相对路径/);
  assert.equal((await ai.run('list',{path:'.'},true)).entries.length,0);
  await Promise.all([ai.run('write',{path:'output.txt',data},true),ai.run('write',{path:'empty.log',data:''},true)]);
  assert.equal((await ai.run('read',{path:'output.txt'},true)).data,data);
  assert.equal((await ai.run('read',{path:'empty.log'},true)).size,0);
  assert.equal((await ai.run('list',{},true)).entries.length,2);
  await assert.rejects(other.run('read',{path:'output.txt'},true),/发布/);
  await assert.rejects(ai.run('read',{path:'upload.bin'},true),/交换文件/);
  await assert.rejects(ai.run('read',{path:'../output.txt'},true),/交换文件/);
  const base=join(disk,'dsh-exchange');
  const exchange=join(base,(await readdir(base))[0]);
  await writeFile(join(exchange,'output.txt'),'changed on server');
  await assert.rejects(ai.run('read',{path:'output.txt'},true),/已改变/);
  await chmod(base,0o777);
  await assert.rejects(other.run('write',{path:'output.txt',data},true),/不可被其他账号写入/);
});
