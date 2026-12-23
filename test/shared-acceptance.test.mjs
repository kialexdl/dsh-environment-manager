import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {access,mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir,userInfo} from 'node:os';
import {join} from 'node:path';
import {setTimeout as sleep} from 'node:timers/promises';
import test from 'node:test';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';

import {localEndpoint} from './fixtures/loopback-shell.mjs';
import {takeControl} from './fixtures/shared-owner.mjs';

async function waitForOutput(service,{id,controlToken,offset=0},pattern) {
  let screen='';
  for(let n=0;n<250;n++){
    const part=await service.human('terminal.read',{id,controlToken,offset});
    offset=part.cursor;
    screen+=Buffer.from(part.data,'base64').toString('utf8');
    if(pattern.test(screen))return screen;
    await sleep(20);
  }
  assert.match(screen,pattern);
}

async function waitForFile(file) {
  for(let n=0;n<250;n++){
    try{await access(file);return;}catch{await sleep(20);}
  }
  await access(file);
}

async function waitForReady(service,id,user) {
  for(let n=0;n<250;n++){
    const row=(await service.human('terminal.list',{})).find(item=>item.id===id);
    if(row?.effectiveUser===user && row.terminalState==='ready')return;
    await sleep(20);
  }
  assert.fail('the same foreground shell did not become ready under '+user);
}

for(const backend of ['node','native']){
  test(backend+' real SSH service: human and approved commands share one foreground shell',{timeout:35000},async t=>{
    if(process.platform!=='linux' || spawnSync('/usr/bin/script',['--version']).status!==0)return t.skip('requires Linux util-linux script');
    if(backend==='native' && spawnSync('python3',['-B','-c','import ssh_native; assert ssh_native.init(0)==0'],{cwd:new URL('../lib/',import.meta.url)}).status!==0)
      return t.skip('native libssh2 not available');
    const directory=await mkdtemp(join(tmpdir(),'dsh-shared-acceptance-'));
    const user=userInfo().username;
    const a=await localEndpoint(directory,user), b=await localEndpoint(directory,user);
    const service=new EnvironmentService({directory:join(directory,'state'),transport:new SSHTransport({backend}),approvalTimeoutMs:3000});
    t.after(async()=>{await service.close();await Promise.all([a.close(),b.close()]);await rm(directory,{recursive:true,force:true});});
    for(const [id,endpoint] of [['first',a],['second',b]]){
      await service.human('host.put',{host:{...endpoint.host,id,name:id,elevation:{user:'root',command:'sudo su',startupMode:'literal'}}});
      await service.human('access.mode',{hostId:id,mode:'all'});
    }
    await service.human('policy.set',{scope:'global',rule:{allowEnabled:true,allow:[],deny:[]}});
    const chatId='shared-chat';
    const run=(hostId,command)=>{
      let unused=true;
      return service.ai({chatId,consumeUserCommand:claim=>{
        assert.deepEqual(claim,{chatId,hostId,identityId:'login',user,command});
        assert.equal(unused,true);
        unused=false;
        return true;
      }},'run',{hostId,identityId:'login',command}).then(r=>r.result);
    };
    const first=await run('first','pwd');
    assert.equal(first.exitCode,0);
    assert.match(first.stdout,new RegExp(directory));
    const connectionId=first.connectionId;
    const terminal=await service.human('terminal.attachManaged',{connectionId,cols:90,rows:28});
    let control=await takeControl(service,terminal.id);
    const type=async (text,pattern)=>{
      const {cursor}=await service.human('terminal.read',control);
      await service.human('terminal.input',{...control,data:Buffer.from(text).toString('base64')});
      if(pattern)await waitForOutput(service,{...control,offset:cursor},pattern);
    };
    await type("cd /usr/bin && shared_test=success; printf 'changed-%s\\n' directory\r",/changed-directory/);
    await waitForReady(service,terminal.id,user);
    await service.human('terminal.releaseControl',control);
    assert.match((await run('first','pwd')).stdout,/\/usr\/bin/);
    const state=await run('first',"printf '%s\\n' \"$shared_test\" | tr 'a-z' 'A-Z'");
    assert.match(state.stdout,/SUCCESS/);
    assert.equal(state.connectionId,connectionId);
    await run('first','cd /tmp');
    control=await takeControl(service,terminal.id);
    await type("printf 'owner-cwd=%s\\n' \"$PWD\"\r",/owner-cwd=\/tmp/);
    await waitForReady(service,terminal.id,user);
    await type("printf 'partial-");
    const lateFile=join(directory,'after-owner-finishes');
    const afterOwner="printf 'ready' > "+lateFile;
    await assert.rejects(run('first',afterOwner),/接管|交还/);
    await assert.rejects(access(lateFile),{code:'ENOENT'});
    await type("line\\n'\r",/partial-line/);
    await waitForReady(service,terminal.id,user);
    await service.human('terminal.releaseControl',control);
    await assert.rejects(access(lateFile),{code:'ENOENT'});
    assert.equal((await run('first',afterOwner)).exitCode,0);
    assert.equal(await readFile(lateFile,'utf8'),'ready');
    const foreground=run('first',"printf 'foreground-%s\\n' started && sleep 12");
    foreground.catch(()=>{});
    await waitForOutput(service,terminal,/foreground-started/);
    control=await takeControl(service,terminal.id);
    const paused=await foreground;
    assert.equal(paused.status,'taken_over');
    await type('\x03');
    await waitForReady(service,terminal.id,user);
    await service.human('terminal.releaseControl',control);
    const ended=await service.ai({chatId},'terminal_state',{hostId:'first',identityId:'login',runId:paused.runId});
    assert.equal(ended.result.exitCode,130);
    await service.human('terminal.close',{id:terminal.id});
    const reopened=await service.human('terminal.attachManaged',{connectionId});
    assert.equal(reopened.id,terminal.id);
    assert.match((await run('first','pwd')).stdout,/\/tmp/);
    assert.deepEqual(a.events,{logins:1,shells:1});
    const second=await run('second','pwd');
    assert.notEqual(second.connectionId,connectionId);
    assert.match(second.stdout,new RegExp(directory));
    assert.deepEqual(b.events,{logins:1,shells:1});
    const rejectCommand="printf 'unauthorized-output' > "+join(directory,'should-not-exist');
    let prompt;
    await assert.rejects(service.ai({chatId,approve:async details=>{prompt=details;return false;}},
      'run',{hostId:'first',identityId:'login',command:rejectCommand}));
    assert.equal(prompt.command,rejectCommand);
    await assert.rejects(access(join(directory,'should-not-exist')),{code:'ENOENT'});
    const nsAvailable=spawnSync('/usr/bin/unshare',['--user','--mount','--map-root-user','true']).status===0;
    if(nsAvailable) {
      await t.test('owner-initiated password challenge and an idempotent AI switch in the same namespace-root terminal',async sub=>{
        const home=await mkdtemp(join(tmpdir(),'dsh-guarded-namespace-'));
        // This server and its kernel-identity guard share one unprivileged user
        // namespace. It cannot confer root privileges in the host namespace.
        const secret=randomUUID();
        await writeFile(join(home,'test-password'),secret+'\n',{mode:0o600});
        await writeFile(join(home,'sudo'), `#!/bin/sh
test "$#" = 1 && test "$1" = su || exit 61
stty -echo
printf '[sudo] password for %s: ' "$USER"
touch "$HOME/asked"
IFS= read -r supplied
stty echo
test "$supplied" = "$(cat "$HOME/test-password")" || exit 62
exec /bin/bash --rcfile "$HOME/elevated-rc" -i
`,{mode:0o700});
        await writeFile(join(home,'elevated-rc'), `test "$EUID" = 0 && touch "$HOME/entered"\n`);
        await writeFile(join(home,'start-target-test'),'exec "$@"\n');
        const root=await localEndpoint(home,'root',true);
        sub.after(async()=>{await root.close();await rm(home,{recursive:true,force:true});});
        const target={hostId:'namespace',identityId:'login'};
        await service.human('host.put',{host:{...root.host,id:target.hostId,name:'namespaced SSH',
          elevation:{user:'root',command:'sudo su',startupMode:'literal'}}});
        await service.human('access.mode',{hostId:target.hostId,mode:'all'});
        const opened=await service.ai({chatId},'connect',target);
        const attached=await service.human('terminal.attachManaged',{connectionId:opened.result.id});
        let owner=await takeControl(service,attached.id);
        const ownerTypes=text=>service.human('terminal.input',{...owner,data:Buffer.from(text).toString('base64')});
        const context={chatId,approve:async details=>{assert.match(details.command,/sudo su|id -un/);return true;}};
        const initiated=await service.human('terminal.elevate.begin',owner);
        assert.equal(initiated.terminal.id,attached.id);
        await waitForFile(join(home,'asked'));
        const pending=await service.human('terminal.read',owner);
        assert.equal(pending.elevation.phase,'switching');
        assert.equal(pending.elevation.canSend,false); // test script is not the system authentication program
        await ownerTypes(secret+'\r');
        await waitForFile(join(home,'entered'));
        await service.human('terminal.elevate.verify',owner);
        await waitForReady(service,attached.id,'root');
        await service.human('terminal.releaseControl',owner);
        const elevated=await service.ai(context,'switch_root',target);
        assert.equal(elevated.result.effectiveUid,0);
        assert.equal(elevated.result.effectiveUser,'root');
        await assert.rejects(service.ai(context,'run',{...target,runAs:'nobody',command:'id -un'}),/runAs|移除/);
        const outcome=await service.ai(context,'run',{...target,command:'id -un'});
        assert.equal(outcome.result.stdout.trim(),'root');
        assert.equal(outcome.result.connectionId,attached.id);
        owner=await takeControl(service,attached.id);
        await ownerTypes('exit\r');
        await waitForReady(service,attached.id,'root');
        await service.human('terminal.releaseControl',owner);
        const replay=await service.human('terminal.read',{id:attached.id,offset:0});
        assert.ok(!Buffer.from(replay.data,'base64').toString().includes(secret));
        assert.ok(!JSON.stringify(service.snapshot()).includes(secret));
        assert.deepEqual(root.events,{logins:1,shells:1});
        await service.human('connection.release',{chatId,...target});
      });
    }
    await service.human('policy.set',{scope:'host:first',rule:{allowEnabled:true,allow:[],deny:['hostname']}});
    await assert.rejects(run('first','pwd | hostname'),/黑名单/);
    assert.equal((await run('first','false')).exitCode,1);
    if(nsAvailable && user!=='root'){
      await t.test('a child-namespace root does not count as root on the registered host',async()=>{
        // The child can report EUID 0 to its parent but has no elevated UID in
        // the SSH guard's namespace. Neither the switch nor any later command
        // may trust that unverified identity.
        await writeFile(join(directory,'sudo'), `#!/bin/sh
test "$#" = 1 && test "$1" = su || exit 61
exec /usr/bin/unshare --user --map-root-user /bin/bash --rcfile "$HOME/inner-rc" -i
`,{mode:0o700});
        await writeFile(join(directory,'inner-rc'), `touch "$HOME/inner-active"\n`);
        const context={chatId,approve:async details=>{assert.equal(details.runAs,'root');return true;}};
        const switching=service.ai(context,'switch_root',{hostId:'first',identityId:'login'});
        switching.catch(()=>{});
        await Promise.race([waitForFile(join(directory,'inner-active')),switching]);
        control=await takeControl(service,terminal.id);
        await service.human('terminal.elevate.verify',control);
        await assert.rejects(switching,/核验|身份/);
        await service.human('terminal.releaseControl',control);
        await assert.rejects(service.ai({chatId,consumeUserCommand:claim=>claim.command==='id -u'},
          'run',{hostId:'first',identityId:'login',command:'id -u'}),/身份|核验/);
        control=await takeControl(service,terminal.id);
        await type('exit\r');
        await waitForReady(service,terminal.id,user);
        await service.human('terminal.releaseControl',control);
        const stale=await run('first','id -un');
        assert.equal(stale.status,'context_changed');
        assert.equal(stale.commandSent,false);
        const refreshed=await service.ai({chatId},'connect',{hostId:'first',identityId:'login'});
        assert.equal(refreshed.session.effectiveUser,user);
        assert.match((await run('first','id -un')).stdout,new RegExp(user));
      });
    }
    await service.human('access.revoke',{hostId:'first',identityId:'login',chatId});
    await assert.rejects(service.human('terminal.read',{id:terminal.id}));
    assert.equal((await run('second','pwd')).connectionId,second.connectionId);
  });
}
