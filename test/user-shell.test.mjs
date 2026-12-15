import assert from 'node:assert/strict';
import test from 'node:test';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir,userInfo} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';
import {persistentBashSpec} from '../lib/run-as-launcher.mjs';
import {answerFrom} from '../lib/text-run.mjs';
import {localEndpoint} from './fixtures/loopback-shell.mjs';

test('only full, explicit non-login Bash switches are instrumented',()=>{
  const line='export TMOUT=0; cd /opt/cloud/service/example-tools/src/ && su -s /bin/bash appuser';
  assert.equal(persistentBashSpec(line).user,'appuser');
  assert.equal(persistentBashSpec('cd "/tmp/a b" && /usr/bin/su --shell=/bin/bash test-1').user,'test-1');
  for(const cmd of ['su -s /bin/bash root','su -s /bin/bash 0','su -s /bin/bash appuser -c id',
    'su -s /bin/bash appuser | cat','echo "su -s /bin/bash appuser"','cd $(pwd) && su -s /bin/bash appuser',
    "python - <<'PY'\nsu -s /bin/bash appuser\nPY",line+'; id',line+' &',line+'\nexit','sudo su','su -s /bin/bash --help'])
    assert.equal(persistentBashSpec(cmd),null,cmd);
  assert.throws(()=>answerFrom({text:'a\nb'}),/env_run/);
});

for(const backend of ['node','native']){
  test(backend+' SSH: persistent Bash handoff, multiline script and return to parent',{timeout:25000},async t=>{
    if(process.platform!=='linux' || userInfo().uid===0)return t.skip('requires an unprivileged Linux user');
    if(backend==='native' && spawnSync('python3',['-B','-c','import ssh_native; assert ssh_native.init(0)==0'],{cwd:new URL('../lib/',import.meta.url)}).status!==0)return t.skip('libssh2 unavailable');
    const dir=await mkdtemp(join(tmpdir(),'dsh-guest-'));
    const user=userInfo().username;
    // No PAM changes. Substitute only the login utility, using a real second
    // foreground Bash under the test UID and the production SSH identity guard.
    await writeFile(join(dir,'su'),`#!/bin/sh
test "$1" = -s && test "$2" = /bin/bash && test "$3" = -- || exit 99
test "$4" != denied || exit 17
shift 4
exec /bin/bash "$@"
`,{mode:0o700});
    const endpoint=await localEndpoint(dir,user);
    const service=new EnvironmentService({directory:join(dir,'store'),transport:new SSHTransport({backend})});
    t.after(async()=>{await service.close();await endpoint.close();await rm(dir,{recursive:true,force:true});});
    const target={hostId:'local',identityId:'login'};
    await service.human('host.put',{host:{...endpoint.host,id:'local',name:'local'}});
    await service.human('access.mode',{hostId:'local',mode:'all'});
    const context={chatId:'demo',consumeUserCommand:()=>true,approve:()=>true};
    const run=command=>service.ai(context,'run',{...target,command,timeout:5}).then(x=>x.result);
    const parent=await run('echo $$');
    const denied=await run('su -s /bin/bash denied');
    assert.equal(denied.exitCode,17,JSON.stringify(denied).slice(-500));
    const failed=await run('cd /missing_dsh_dir && su -s /bin/bash '+user);
    assert.notEqual(failed.exitCode,0);
    const handoff=await run('export TMOUT=0; cd /tmp/ && su -s /bin/bash '+user);
    assert.equal(handoff.shellReady,true,JSON.stringify(handoff).slice(-600));
    assert.equal(handoff.commandExited,false);
    assert.equal(handoff.exitCode,null);
    assert.equal(handoff.dispatch,'managed-user');
    assert.equal(handoff.status,'completed');
    assert.equal(handoff.canInput,false);
    assert.equal(handoff.cwd,'/tmp');
    assert.equal(handoff.connectionId,parent.connectionId);
    assert.notEqual((await run('echo $$')).stdout.trim(),parent.stdout.trim());
    const py=await run("python3 - <<'PY'\nimport os\nfor h in ['node1','node2']:\n    print(os.getcwd(), h)\nPY");
    assert.equal(py.stdout.trim(),'/tmp node1\n/tmp node2',JSON.stringify(py));
    const back=await run('exit');
    assert.equal(back.status,'completed',JSON.stringify(back));
    assert.equal((await run('echo $$')).stdout.trim(),parent.stdout.trim());
    assert.deepEqual(endpoint.events,{logins:1,shells:1});
  });
}
