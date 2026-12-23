import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir,userInfo} from 'node:os';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import test from 'node:test';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';
import {localEndpoint} from './fixtures/loopback-shell.mjs';
import {takeControl} from './fixtures/shared-owner.mjs';

async function setup(t,backend,startup) {
  const dir=await mkdtemp(join(tmpdir(),'env-login-recovery-')),user=userInfo().username;
  await writeFile(join(dir,'.bashrc'),startup);
  const ssh=await localEndpoint(dir,user);
  const service=new EnvironmentService({directory:join(dir,'state'),transport:new SSHTransport({backend})});
  t.after(async()=>{try{await service.close();}finally{await ssh.close();await rm(dir,{recursive:true,force:true});}});
  const target={hostId:'node',identityId:'login'},chatId='waiting';
  await service.human('host.put',{host:{...ssh.host,id:target.hostId,name:'node'}});
  await service.human('access.mode',{hostId:target.hostId,mode:'all'});
  return {dir,ssh,service,target,chatId};
}

for(const backend of ['node','native']){
  test(backend+': owner can complete Bash startup in the original SSH terminal after a tool timeout',
    {skip:process.platform!=='linux',timeout:25000},async t=>{
    if(backend==='native' && spawnSync('python3',['-B','-c','import ssh_native; assert ssh_native.init(0)==0'],{cwd:new URL('../lib/',import.meta.url)}).status!==0)
      return t.skip('native libssh2 not installed');
    const {dir,ssh,service,target,chatId}=await setup(t,backend,"printf 'Login profile question> '; IFS= read -r answer; unset answer\n");
    let approvals=0;
    const ctx={chatId,consumeUserCommand:()=>{approvals++;return true;}};
    await assert.rejects(service.ai(ctx,'run',{...target,command:'cd /'}),/提示符|握手|初始化/);
    assert.equal(approvals,0);
    const [live]=service.snapshot().connections;
    assert.ok(live?.online && live.awaitingInitialPrompt);
    const {id}=await service.human('terminal.attachManaged',{connectionId:live.id});
    const read=offset=>service.human('terminal.read',{id,offset});
    const first=await read(0);
    assert.match(Buffer.from(first.data,'base64').toString(),/Login profile question/);
    const token='owner-input-private-probe';
    const owner=await takeControl(service,id);
    await service.human('terminal.input',{...owner,data:Buffer.from(token+'\r').toString('base64')});
    const before=Date.now();
    while(Date.now()-before<5000 && service.transport.getShared(id).awaitingInitialPrompt)await delay(25);
    await service.human('terminal.releaseControl',owner);
    const {result}=await service.ai(ctx,'run',{...target,command:'pwd'});
    assert.equal(result.connectionId,live.id);
    assert.equal(result.stdout.trim(),dir,'the timed-out cd must never have been sent');
    assert.equal(approvals,1);
    assert.deepEqual(ssh.events,{logins:1,shells:1});
    // Private input while the startup script owned the terminal is not kept in replay.
    assert.doesNotMatch(Buffer.from((await read(0)).data,'base64').toString(),new RegExp(token));
  });
}

test('remote startup exits before a prompt: report disconnection and discard the dead row',
  {skip:process.platform!=='linux',timeout:20000},async t=>{
    const {service,target,chatId}=await setup(t,'node','exit 7\n');
    await assert.rejects(service.ai({chatId},'connect',target),/已关闭|失效|断开|退出/);
    assert.equal(service.snapshot().connections.length,0);
    assert.deepEqual(await service.human('terminal.list'),[]);
  });
