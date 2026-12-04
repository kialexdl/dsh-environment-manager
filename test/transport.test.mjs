import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync, spawn} from 'node:child_process';
import {mkdtemp,readFile,writeFile,rm,symlink,access,readdir,rmdir} from 'node:fs/promises';
import {join,basename} from 'node:path';
import {tmpdir,homedir,userInfo,hostname} from 'node:os';
import {createServer} from 'node:net';
import {randomUUID} from 'node:crypto';
import {SSHTransport} from '../lib/transport.mjs';
import {EnvironmentService} from '../lib/service.mjs';

const pause = ms=>new Promise(r=>setTimeout(r,ms));
async function freePort() {
  const server=createServer();
  await new Promise((ok,fail)=>server.once('error',fail).listen(0,'127.0.0.1',ok));
  const port=server.address().port;
  await new Promise(ok=>server.close(ok));
  return port;
}
async function serveOpenSSH(t,sshd,temp,serverKey,clientKey,port) {
  const config=join(temp,'sshd_config-'+port);
  await writeFile(config,['Port '+port,'ListenAddress 127.0.0.1','HostKey '+serverKey,
    'AuthorizedKeysFile '+clientKey+'.pub','PidFile '+join(temp,'sshd-'+port+'.pid'),'PasswordAuthentication no',
    'StrictModes no','UsePAM no','UseDNS no','LogLevel DEBUG1','AllowUsers '+userInfo().username,'Subsystem sftp internal-sftp'].join('\n')+'\n');
  const server=spawn(sshd,['-D','-e','-f',config],{stdio:['ignore','ignore','pipe']});
  let stderr='';
  const closed=new Promise(resolve=>server.once('close',resolve));
  t.after(()=>server.kill());
  await new Promise((ok,fail)=>{
    const ready=setTimeout(()=>fail(Error('sshd did not start')),4500);
    server.stderr.on('data',b=>{stderr+=b;if(stderr.includes('Server listening')){clearTimeout(ready);ok();}});
    server.on('exit',code=>{clearTimeout(ready);fail(Error('sshd '+code+': '+stderr));});
  });
  return {log:()=>stderr,stop:async()=>{server.kill();await closed;}};
}
test('local OpenSSH: pinned auth, shared terminal, per-chat cwd, SFTP and revocation', {timeout:90_000},async t=>{
  if(process.platform!=='linux')return t.skip('requires local Linux OpenSSH server');
  const sshd=process.env.DSH_SSHD || '/usr/sbin/sshd';
  try{await access(sshd);execFileSync('python3',['-B','-c','import ssh_native; assert ssh_native.init(0)==0'],{cwd:new URL('../lib/',import.meta.url)});}
  catch{return t.skip('test host needs OpenSSH server, python3, libssh2');}
  const temp=await mkdtemp(join(tmpdir(),'dsh-sshd-'));
  const fixture=await mkdtemp(join(homedir(),'.dsh-ssh-test-'));
  const exchange=join(homedir(),'dsh-exchange');
  let initialExchange=false;
  try{await access(exchange);initialExchange=true;}catch{}
  const uploadedName='test-'+randomUUID()+'.txt';
  t.after(async()=>{
    await rm(temp,{recursive:true,force:true});await rm(fixture,{recursive:true,force:true});
    for(const dir of await readdir(exchange,{withFileTypes:true}).catch(()=>[])){
      if(!dir.isDirectory())continue;
      const location=join(exchange,dir.name);
      if((await readdir(location)).includes(uploadedName)){
        await rm(join(location,uploadedName),{force:true});
        await rmdir(location).catch(()=>{});
      }
    }
    if(!initialExchange)await rmdir(exchange).catch(()=>{});
  });
  const port=await freePort(), serverKey=join(temp,'server'),clientKey=join(temp,'client');
  execFileSync('ssh-keygen',['-q','-t','ed25519','-N','','-f',serverKey]);
  execFileSync('ssh-keygen',['-q','-t','rsa','-b','2048','-N','','-f',clientKey]);
  const hostKey=execFileSync('ssh-keygen',['-lf',serverKey+'.pub','-E','sha256'],{encoding:'utf8'}).split(' ')[1];
  await serveOpenSSH(t,sshd,temp,serverKey,clientKey,port);
  const transport=new SSHTransport();t.after(()=>transport.shutdown());
  const identity={id:'ops',user:userInfo().username,credentialId:'c'};
  const target={id:'host',address:'127.0.0.1',port,identity,hostKey,
    credential:{id:'c',type:'key',privateKey:await readFile(clientKey,'utf8'),revision:1}};
  await t.test('probe works without native discovery tools or SFTP symbols',async sub=>{
    const python=join(temp,'minimal-runtime.py');
    await writeFile(python,`#!/usr/bin/env python3
import ctypes, ctypes.util, os, runpy, sys
ctypes.util.find_library = lambda name: None
original = ctypes.CDLL
class CoreLibrary:
    def __init__(self, path):
        self.native = original(path)
    def __getattr__(self, name):
        if name.startswith(("libssh2_sftp_", "libssh2_userauth_")):
            raise AttributeError(name)
        return getattr(self.native, name)
ctypes.CDLL = CoreLibrary
script = sys.argv[-1]
sys.path.insert(0, os.path.dirname(script))
runpy.run_path(script, run_name="__main__")
`,{mode:0o700});
    const tx=new SSHTransport({backend:'native',python});sub.after(()=>tx.shutdown());
    assert.deepEqual(await tx.probeHostKey({address:target.address,port}),{fingerprint:hostKey,algorithm:'ssh-ed25519'});
  });
  await t.test('probe before authentication, detect a rotated key at the same address and port, then repin',async sub=>{
    const rotationPort=await freePort();
    const endpoint={address:'127.0.0.1',port:rotationPort};
    const first=await serveOpenSSH(sub,sshd,temp,serverKey,clientKey,rotationPort);
    const firstKey=await transport.probeHostKey(endpoint);
    assert.deepEqual(firstKey,{fingerprint:hostKey,algorithm:'ssh-ed25519'});
    await first.stop();
    const authentication=/userauth-request|Accepted publickey|Failed (?:password|publickey)/i;
    assert.doesNotMatch(first.log(),authentication,'first probe must not initiate user authentication');

    const nextKey=join(temp,'rotated-server');
    execFileSync('ssh-keygen',['-q','-t','ed25519','-N','','-f',nextKey]);
    const nextPin=execFileSync('ssh-keygen',['-lf',nextKey+'.pub','-E','sha256'],{encoding:'utf8'}).split(' ')[1];
    assert.notEqual(nextPin,firstKey.fingerprint);
    const second=await serveOpenSSH(sub,sshd,temp,nextKey,clientKey,rotationPort);
    const oldTarget={...target,...endpoint};
    for (const credential of [target.credential,{id:'c',type:'password',password:randomUUID(),revision:2}]) {
      await assert.rejects(transport.openHuman({...oldTarget,credential}),{
        code:'HOST_KEY_MISMATCH',fingerprint:nextPin,algorithm:'ssh-ed25519'
      });
    }
    assert.deepEqual(await transport.probeHostKey(endpoint),{fingerprint:nextPin,algorithm:'ssh-ed25519'});
    assert.doesNotMatch(second.log(),authentication,'both mismatches and the refresh must stop before authentication');
    // This unprivileged sshd may authenticate successfully but fail to chown its PTY.
    try{await transport.openHuman({...oldTarget,hostKey:nextPin});}
    catch(error){assert.match(error.message,/分配终端|PTY/i);}
    assert.match(second.log(),/Accepted publickey/);
    transport.release('rotated-host-chat',target.id,target.identity.id);
  });
  await assert.rejects(transport.openHuman({...target,hostKey:'SHA256:wrong'}),/指纹/);
  let session;
  try { session=await transport.openHuman(target,{cols:90,rows:29}); }
  catch(e) {
    if (!e.message.includes('分配终端') || !/1000\s+0\s+1/.test(await readFile('/proc/self/gid_map','utf8'))) throw e;
    t.diagnostic('Local unprivileged OpenSSH cannot chown its PTY to group tty in this user namespace. Independent real PTY test runs below.');
  }
  if(session) {
  await transport.resize(session.id,110,37);
  const cmd="printf 'dsh-check-%s\\n' readback; stty size\r";
  await transport.input(session.id,Buffer.from(cmd).toString('base64'));
  let output='',cursor=0;
  for(let i=0;i<120;i++){
    const row=transport.read(session.id,cursor);cursor=row.cursor;output+=Buffer.from(row.data,'base64').toString();
    if(output.includes('dsh-check-readback') && output.includes('37 110'))break;
    await pause(35);
  }
  assert.match(output,/dsh-check-readback/);assert.match(output,/37 110/);
  assert.match(Buffer.from(transport.read(session.id,0).data,'base64').toString(),/dsh-check-readback/);
  }
  const run=async(chat,command,verify=()=>{})=>{
    const row=await transport.sharedTerminal(target,chat,verify);
    return transport.runShared(row.id,command,{verify,expectedUser:identity.user});
  };
  let a;
  if(session) {
    a=await run('chat-A','hostname');
    const b=await run('chat-A','whoami');
    assert.equal(a.stdout.trim(),hostname());assert.equal(a.exitCode,0);assert.equal(a.reused,false);
    assert.equal(b.stdout.trim(),identity.user);assert.equal(b.connectionId,a.connectionId);assert.equal(b.reused,true);
    const other=await run('chat-B','hostname');assert.notEqual(a.connectionId,other.connectionId);
    await run('chat-A','cd /tmp');
    assert.equal((await run('chat-A','pwd')).stdout.trim(),'/tmp');
    assert.notEqual((await run('chat-B','pwd')).stdout.trim(),'/tmp');
    let checks=0;
    await assert.rejects(run('chat-A','hostname',()=>{if(++checks===2)throw Error('revoked');}),/revoked/);
  }
  const relative=basename(fixture), plain=Buffer.from('hello ☁').toString('base64');
  if(session) {
  await transport.files(session.id,'write',{path:relative+'/notes.txt',data:plain});
  assert.equal((await transport.files(session.id,'read',{path:relative+'/notes.txt'})).data,plain);
  assert.equal((await transport.files(session.id,'list',{path:relative})).entries[0].name,'notes.txt');
  await assert.rejects(transport.files(session.id,'write',{path:relative+'/notes.txt',data:plain}));
  await symlink('/etc/passwd',join(fixture,'outside.txt'));
  await assert.rejects(transport.files(session.id,'read',{path:relative+'/outside.txt'}),/链接/);
  assert.throws(()=>transport.files(session.id,'read',{path:'../foo'}),/相对路径/);
  } else {
    await symlink('/etc/passwd',join(fixture,'outside.txt'));
    const config={address:target.address,port:target.port,user:identity.user,hostKey,credential:target.credential};
    execFileSync('python3',[new URL('./fixtures/sftp_probe.py',import.meta.url).pathname],
      {input:JSON.stringify({target:config,relative}),timeout:15000});
  }
  if(!session){t.diagnostic('Additional shared terminal coverage runs against the independent OS PTY fixture.');return;}
  const sent=await transport.publishForTarget(target,'chat-A',{name:uploadedName,data:plain},()=>{});
  assert.equal(sent.connectionId,a.connectionId);
  assert.equal((await transport.filesForTarget(target,'chat-A','read',{path:uploadedName},()=>{})).data,plain);
  await assert.rejects(transport.filesForTarget(target,'chat-A','read',{path:'not-published.txt'},()=>{}),/发布/);
  assert.equal(transport.release('chat-A','host','ops'),true);
  assert.equal(transport.listAI().length,1);
  const newConn=await run('chat-A','hostname');assert.notEqual(a.connectionId,newConn.connectionId);
  const inFlight=run('chat-C','hostname');
  assert.equal(transport.release('chat-C','host','ops'),true);await assert.rejects(inFlight);
  if(session){transport.closeHuman(session.id);assert.throws(()=>transport.read(session.id,0));}
  await t.test('EnvironmentService: one authorized chat uses two independently pinned SSH endpoints, A→B→A',async integration=>{
    const keyB=join(temp,'server-b');
    execFileSync('ssh-keygen',['-q','-t','ed25519','-N','','-f',keyB]);
    const pinB=execFileSync('ssh-keygen',['-lf',keyB+'.pub','-E','sha256'],{encoding:'utf8'}).split(' ')[1];
    const portB=await freePort();
    assert.notEqual(portB,port);
    assert.notEqual(pinB,hostKey);
    await serveOpenSSH(integration,sshd,temp,keyB,clientKey,portB);

    const directory=join(temp,'environment-service');
    const service=new EnvironmentService({directory,approvalTimeoutMs:5000});
    integration.after(()=>service.close());
    await service.human('credential.put',{credential:{id:target.credential.id,type:'key',privateKey:target.credential.privateKey,name:'Loopback-only key'}});
    for (const [id,endPort,pin] of [['compute',port,hostKey],['network',portB,pinB]]) {
      await service.human('host.put',{host:{id,name:id,envId:'default',kind:'vm',
        address:'127.0.0.1',port:endPort,hostKey:pin,defaultIdentityId:identity.id,identities:[identity]}});
    }
    const chatId='two-node-conversation',approved=[];
    let written;
    const context={chatId,consumeUserCommand:act=>{
      if(!written || written.hostId!==act.hostId || written.command!==act.command)return false;
      written=null;return true;
    },approve:async request=>{
      // Simulated human input uses the real production decision, grant persistence and waiter.
      approved.push(request.hostId);
      const item=service.snapshot().pending.find(p=>p.id===request.id);
      assert.equal(item.chatId,chatId);
      assert.equal(item.hostId,request.hostId);
      await service.human('access.decide',{id:request.id,allow:true});
    }};
    const run=(hostId,command)=>{written={hostId,command};return service.ai(context,'run',{hostId,identityId:identity.id,command});};
    const firstA=await run('compute','cd /tmp');
    const firstB=await run('network','pwd');
    const secondA=await run('compute','pwd');
    assert.equal(firstA.result.reused,false);
    assert.equal(firstB.result.reused,false);
    assert.notEqual(firstA.result.connectionId,firstB.result.connectionId);
    assert.notEqual(firstB.result.stdout.trim(),'/tmp');
    assert.equal(secondA.result.stdout.trim(),'/tmp');
    assert.equal(secondA.result.connectionId,firstA.result.connectionId);
    assert.equal(secondA.result.reused,true);
    assert.deepEqual(approved,['compute','network']);
    // The file can be a symlink to the system resolver's runtime configuration.
    const dns=await run('compute','  cat   /etc/resolv.conf  ');
    assert.equal(dns.result.exitCode,0);
    assert.equal(dns.result.stdout,await readFile('/etc/resolv.conf','utf8'));
    assert.equal(dns.result.connectionId,firstA.result.connectionId);
    const before=service.snapshot();
    assert.equal(before.grants.filter(g=>g.chatId===chatId).length,2);
    assert.deepEqual(new Set(before.connections.map(c=>c.hostId)),new Set(['compute','network']));
    await service.human('access.revoke',{chatId,hostId:'network',identityId:identity.id});
    await assert.rejects(run('network','hostname'));
    const finalA=await run('compute','hostname');
    assert.equal(finalA.result.connectionId,firstA.result.connectionId);
    assert.equal(finalA.result.stdout.trim(),hostname());
    assert.deepEqual(approved,['compute','network']);
    const after=service.snapshot();
    assert.equal(after.pending.length,0);
    assert.deepEqual(after.connections.map(c=>c.hostId),['compute']);
  });
});

test('password SSH and real OS PTY allocation, resize, input, replay against libssh loopback',{timeout:30000},async t=>{
  if(process.platform!=='linux')return t.skip('Linux PTY test');
  try{execFileSync('python3',['-c','import ctypes.util; assert ctypes.util.find_library("ssh")']);}
  catch{return t.skip('independent test server requires libssh.so');}
  const d=await mkdtemp(join(tmpdir(),'dsh-ssh-pty-'));t.after(()=>rm(d,{recursive:true,force:true}));
  const key=join(d,'host');
  execFileSync('ssh-keygen',['-q','-t','ed25519','-N','','-f',key]);
  const server=spawn('python3',[new URL('./fixtures/pty_server.py',import.meta.url).pathname,key]);
  const password=randomUUID();
  server.stdin.end(password+'\n');
  t.after(()=>server.kill());
  let errors='';server.stderr.on('data',b=>errors+=b);
  const port=await new Promise((ok,fail)=>{
    server.on('exit',()=>fail(Error(errors)));
    server.stdout.once('data',b=>ok(Number(String(b).trim())));
  });
  const target={id:'h',address:'127.0.0.1',port,
    hostKey:execFileSync('ssh-keygen',['-lf',key+'.pub'],{encoding:'utf8'}).split(' ')[1],
    identity:{id:'i',user:'probe',credentialId:'c'},credential:{id:'c',type:'password',password,revision:1}};
  const transport=new SSHTransport();t.after(()=>transport.shutdown());
  const human=await transport.openHuman(target,{cols:90,rows:24});
  await transport.resize(human.id,107,34);
  await transport.input(human.id,Buffer.from('real-test\r').toString('base64'));
  let cursor=0,output='';
  for(let i=0;i<100;i++){
    const slice=transport.read(human.id,cursor);
    cursor=slice.cursor;output+=Buffer.from(slice.data,'base64').toString();
    if(output.includes('real-terminal-34x107'))break;
    await pause(30);
  }
  assert.match(output,/real-terminal-34x107/,errors);
  assert.match(Buffer.from(transport.read(human.id,0).data,'base64').toString(),/real-test/);
  transport.closeHuman(human.id);assert.throws(()=>transport.read(human.id,cursor));
});
