import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {access,mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {setTimeout as pause} from 'node:timers/promises';
import test from 'node:test';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';
import {localEndpoint} from './fixtures/loopback-shell.mjs';

async function poll(check,description) {
  const deadline=Date.now()+5000;
  while(Date.now()<deadline) {
    const value=await check();
    if(value)return value;
    await pause(25);
  }
  assert.fail(description);
}
const nativeOk=()=>spawnSync('python3',['-B','-c','import ssh_native; assert ssh_native.init(0)==0'],
  {cwd:new URL('../lib/',import.meta.url)}).status===0;
const isolated=process.platform==='linux' && spawnSync('/usr/bin/unshare',['--user','--mount','--map-root-user','true']).status===0;
for(const backend of ['node','native'])for(const route of ['human','conversation'])for(const readOnlyHook of [false,true]){
  const profile=readOnlyHook?'readonly site audit hook and Bash nounset':'Bash nounset';
  test(backend+' '+route+' verifies the administrator under '+profile,
    {timeout:45000},async t=>{
    if(!isolated || (backend==='native' && !nativeOk()))return t.skip('requires Linux user namespaces and the selected SSH backend');
    const dir=await mkdtemp(join(tmpdir(),'dsh-prompt-route-'));
    // Both SSH and the foreground-process guard run in one disposable UID namespace.
    // This fixture checks the protocol and the exact sudo arguments without assuming system PAM.
    await writeFile(join(dir,'start-target-test'),'exec "$@"\n');
    await writeFile(join(dir,'.bash_profile'),'source "$HOME/.bashrc"\n');
    await writeFile(join(dir,'.bashrc'),[
      'export PATH="$HOME:$PATH"',
      'unset PS0',
      'unset PROMPT_COMMAND',
      'PS1="[fsp@ENS-NGINX-02 ~]$ "',
      ...(readOnlyHook?[
        'site_audit() { printf "%s %s\\n" "$$" "$?" >> "$HOME/site-audit"; :; }',
        route==='human'?'PROMPT_COMMAND=site_audit':'PROMPT_COMMAND=(site_audit ":")',
        'readonly PROMPT_COMMAND',
        'declare -p PROMPT_COMMAND > "$HOME/original-hook-$$"',
      ]:[]),
      'set -u',
      'printf "source-%s\\n" "$$" >> "$HOME/shells-seen"',
    ].join('\n')+'\n');
    await writeFile(join(dir,'sudo'),[
      '#!/bin/sh',
      'test "$#" = 1 && test "$1" = su || exit 64',
      'echo invoked >> "$HOME/invocations"',
      'exec /bin/bash --rcfile "$HOME/.bashrc" -i',
    ].join('\n')+'\n',{mode:0o700});
    const endpoint=await localEndpoint(dir,'root',true);
    const service=new EnvironmentService({directory:join(dir,'store'),transport:new SSHTransport({backend})});
    t.after(async()=>{await service.close();await endpoint.close();await rm(dir,{force:true,recursive:true});});
    const dest={hostId:'isolated',identityId:'login'};
    await service.human('host.put',{host:{...endpoint.host,id:dest.hostId,name:'isolated',
      elevation:{user:'root',command:'sudo su',startupMode:'literal'}}});
    await service.human('access.mode',{hostId:dest.hostId,mode:'all'});
    const context={chatId:'test',approve:async row=>{assert.equal(row.runAs,'root');return true;}};
    let id;
    if(route==='human'){
      const personal=await service.human('terminal.open',dest);
      id=personal.id;
      await poll(()=>readFile(join(dir,'shells-seen'),'utf8').catch(()=>''),'the personal login shell must really start');
      const result=await service.human('terminal.elevate.begin',{id});
      assert.equal(result.terminal.id,id);
    }else{
      const connected=await service.ai(context,'connect',dest);
      id=connected.result.id;
      await service.human('terminal.attachManaged',{connectionId:id});
      // The system identity inside this fixture namespace is already root.
      // Asking to switch must verify and reuse its current shell, even if a
      // host configured a different launch command for ordinary accounts.
      const before=await service.human('terminal.read',{id});
      const switched=await service.ai(context,'switch_root',dest);
      assert.equal(switched.result.effectiveUid,0);
      const after=await service.human('terminal.read',{id});
      assert.equal(after.shellPid,before.shellPid);
      assert.equal((await readFile(join(dir,'shells-seen'),'utf8')).trim().split('\n').length,1);
      await assert.rejects(access(join(dir,'invocations')),{code:'ENOENT'});
      const check=await service.ai({chatId:context.chatId,consumeUserCommand:r=>r.command==='false'},'run',{...dest,command:'false'});
      assert.equal(check.result.exitCode,1);
      assert.deepEqual(endpoint.events,{logins:1,shells:1});
      return;
    }
    await poll(()=>readFile(join(dir,'shells-seen'),'utf8').then(text=>text.trim().split('\n').length>=2,()=>false),'the switched shell must have actually started');
    assert.equal(await readFile(join(dir,'invocations'),'utf8'),'invoked\n');
    await service.human('terminal.elevate.verify',{id});
    const state=await poll(async()=>{
      const row=await service.human('terminal.read',{id});
      return row.elevation?.phase==='verified'&&row;
    },'the new foreground shell must pass identity verification');
    const [loginPid, switchedPid]=(await readFile(join(dir,'shells-seen'),'utf8')).trim()
      .split('\n').map(row=>Number(row.replace('source-','')));
    assert.notEqual(loginPid,switchedPid,'the login and switched Bash must be distinct processes');
    assert.equal(state.effectiveUid,0);
    assert.equal(state.shellPid,switchedPid,'verification must describe the foreground switched shell');
    const proofCommand="printf '%s %s\\n' \"$EUID\" \"$-\" > \"$HOME/switch-proof\"";
    await service.human('terminal.input',{id,data:Buffer.from(proofCommand+'\r').toString('base64')});
    const proof=await poll(()=>readFile(join(dir,'switch-proof'),'utf8').catch(()=>''),'the switched shell must execute commands');
    assert.match(proof,/^0 [a-zA-Z]*u[a-zA-Z]*\n$/,'the real foreground Bash runs as UID zero and retains set -u');
    const ownerInput=line=>service.human('terminal.input',{id,data:Buffer.from(line+'\r').toString('base64')});
    if(readOnlyHook){
      const siteStatuses=async()=> (await readFile(join(dir,'site-audit'),'utf8')).trim().split('\n')
        .filter(line=>line.startsWith(switchedPid+' ')).map(line=>Number(line.split(' ')[1]));
      const before=(await siteStatuses()).length;
      // A real nonzero result must survive a site hook whose final ':' succeeds.
      const failure="printf '%s\\n' approved-output; (exit 37)";
      await ownerInput(failure);
      await poll(async()=>(await siteStatuses()).slice(before).includes(37),
        'the unchanged site audit hook must still receive the exact status of the command');
      await ownerInput('declare -p PROMPT_COMMAND > "$HOME/active-hook"');
      const original=await readFile(join(dir,'original-hook-'+switchedPid),'utf8');
      assert.match(original,/^declare -\w*r\w* PROMPT_COMMAND=/);
      await poll(()=>readFile(join(dir,'active-hook'),'utf8').then(value=>value===original,()=>false),
        'the switched shell must retain the complete immutable site hook');
    }
    await ownerInput('exit');
    await poll(async()=>{
      const row=await service.human('terminal.read',{id});
      return row.state==='open' && !row.elevation && row.terminalState==='ready' && row.shellPid===loginPid;
    },'exit must restore the original shell on the same terminal');
    assert.deepEqual(endpoint.events,{logins:1,shells:1});
  });
}
