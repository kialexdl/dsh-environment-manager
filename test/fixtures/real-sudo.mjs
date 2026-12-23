import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {randomBytes,randomUUID} from 'node:crypto';
import {mkdtemp,rm,readFile,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {setTimeout as delay} from 'node:timers/promises';
import {EnvironmentService} from '../../lib/service.mjs';
import {SSHTransport} from '../../lib/transport.mjs';
import {takeControl} from './shared-owner.mjs';
import {threeAccounts} from './switched-programs.mjs';

// Explicit invocation only. All accounts, sudoers rules and host keys live in this disposable guest.
const dockerfile=String.raw`FROM debian:bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server sudo util-linux python3 bash && rm -rf /var/lib/apt/lists/* && rm -f /etc/ssh/ssh_host_*
RUN useradd -m -u 16001 -s /bin/bash dshfixture && mkdir -p /run/sshd && printf '%s\n' 'Defaults:dshfixture timestamp_timeout=0' 'dshfixture ALL=(root) PASSWD: /usr/bin/su ""' >/etc/sudoers.d/dshfixture && chmod 0440 /etc/sudoers.d/dshfixture && visudo -cf /etc/sudoers
RUN printf '%s\n' 'site_audit() { printf "%s:%s:%s\n" "$EUID" "$$" "$(declare -p PROMPT_COMMAND)" >> "$HOME/.dsh-prompt-audit"; true; }' 'readonly PROMPT_COMMAND=site_audit' 'unset PS0' 'set -u' >/etc/dsh-test-prompt && printf '%s\n' 'PS1="[fsp@ENS-NGINX-02 ~]$ "' 'source /etc/dsh-test-prompt' >/home/dshfixture/.bashrc && printf '%s\n' 'source "$HOME/.bashrc"' >/home/dshfixture/.bash_profile && printf '%s\n' 'PS1="[root@ENS-NGINX-02 ~]# "' 'source /etc/dsh-test-prompt' >/root/.bashrc
COPY root-prompt.bash /etc/dsh-root-prompt.bash
RUN chown root:root /etc/dsh-root-prompt.bash && chmod 0644 /etc/dsh-root-prompt.bash && printf '%s\n' 'if [[ -e /root/test-login-question ]]; then read -r -p "Choose deployment: " answer; printf "%s\n" "$answer" > /root/test-answer; fi' 'if [[ -e /root/test-enable-integration ]]; then source /etc/dsh-root-prompt.bash; fi' >> /root/.bashrc
CMD ["sh","-c","ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key && exec /usr/sbin/sshd -D -e -h /etc/ssh/ssh_host_ed25519_key -o PermitRootLogin=no -o PasswordAuthentication=yes -o UsePAM=yes"]
`;
const destination={hostId:'disposable',identityId:'login'};
const loginUid=16001;

let localContext;
function docker(args,input,timeout=30000) {
  const command=localContext?['--context',localContext,...args]:args;
  return execFileSync('docker',command,{input,encoding:'utf8',timeout,stdio:['pipe','pipe','pipe'],maxBuffer:8*1024*1024}).trim();
}

async function poll(check,description) {
  const until=Date.now()+15000;
  do {
    const result=await check();
    if(result)return result;
    await delay(40);
  } while(Date.now()<until);
  assert.fail(description);
}

// Only this ephemeral container is provisioned. Its ordinary login is explicitly
// allowed to run the original (unmodified) "sudo su", with no arguments to su.
async function sharedAdmin(service,tag,secret,chatId) {
  const approvals=[];
  const variableProbe=String.raw`printf '%s|%s\n' "$PWD" "$DSH_SHARED_FIXTURE"`;
  const context={chatId,approve:request=>{
    approvals.push({kind:request.kind,command:request.command});
    assert.ok(!JSON.stringify(request).includes(secret));
    if(request.kind==='connect'){
      assert.equal(request.scopeOffer?.kind,'configured-commands');
      assert.equal(request.scopeOffer.rootCommand,'sudo su');
      return {allow:true,scope:'configured-commands',includeRoot:true};
    }
    return request.kind==='run' && request.command===variableProbe;
  }};
  const call=(op,extra={})=>service.ai(context,op,{...destination,...extra});
  const run=command=>call('run',{command});
  const first=await run('id -u');
  assert.equal(first.result.exitCode,0);
  assert.equal(first.result.stdout.trim(),String(loginUid));
  const id=first.session.connectionId;
  // No human attach, read, input or verify between switch and both root commands.
  const changed=await call('switch_root');
  assert.equal(changed.session.effectiveUser,'root');
  assert.equal(changed.session.connectionId,id);
  assert.equal(changed.result.effectiveUid,0);
  assert.equal(changed.result.tmoutDisabled,true);
  for(const cmd of ['id -u','whoami']){
    const {result,session}=await run(cmd);
    assert.equal(result.exitCode,0);
    assert.equal(result.stdout.trim(),cmd==='whoami'?'root':'0');
    assert.equal(session.connectionId,id);
  }
  const again=await call('switch_root');
  assert.equal(again.session.effectiveUser,'root');
  assert.deepEqual(approvals.map(r=>r.kind),['connect']);
  const attached=await service.human('terminal.attachManaged',{connectionId:id});
  assert.equal(attached.id,id);
  let control=await takeControl(service,id);
  const owner=async command=>service.human('terminal.input',{...control,data:Buffer.from(command+'\r').toString('base64')});
  await owner('cd /tmp && export DSH_SHARED_FIXTURE=ready');
  await poll(async()=>{const s=await service.human('terminal.read',{id});return s.terminalState==='ready' && s.cwd==='/tmp';},'owner change did not complete on root terminal');
  await service.human('terminal.releaseControl',control);
  const variable=await run(variableProbe);
  assert.equal(variable.result.stdout.trim(),'/tmp|ready');
  assert.deepEqual(approvals.map(r=>r.kind),['connect','run']);
  const audit=docker(['exec',tag,'cat','/root/.dsh-prompt-audit']);
  assert.match(audit,/(^|\n)0:[0-9]+:declare -[a-zA-Z]*r[a-zA-Z]* PROMPT_COMMAND="site_audit"/);
  control=await takeControl(service,id);
  await owner('exit');
  await poll(async()=>{const state=await service.human('terminal.read',{id});return state.terminalState==='ready' && state.effectiveUid===loginUid;},'original non-root shell not restored');
  await service.human('terminal.releaseControl',control);
  assert.equal((await call('connect')).session.effectiveUser,'dshfixture');
  assert.equal((await run('id -u')).result.stdout.trim(),String(loginUid));
  assert.deepEqual(approvals.map(r=>r.kind),['connect','run']);
}

async function missingHook(service,tag,secret,waitingForInput) {
  docker(['exec',tag,'rm','-f','/root/test-enable-integration','/root/test-answer']);
  if(waitingForInput)docker(['exec',tag,'touch','/root/test-login-question']);
  const context={chatId:waitingForInput?'qa-reading':'qa-unintegrated',approve:request=>{
    assert.ok(!JSON.stringify(request).includes(secret));
    assert.equal(request.kind,'connect');
    return {allow:true,scope:'configured-commands',includeRoot:true};
  }};
  const first=await service.ai(context,'run',{...destination,command:'id -u'});
  assert.equal(first.result.stdout.trim(),String(loginUid));
  const id=first.session.connectionId;
  const started=Date.now();
  const outcome=await service.ai(context,'switch_root',destination).then(value=>({value}),error=>({error:error.message}));
  assert.ok(Date.now()-started<45000,'unsupported shell should return recoverably before the old 120 s approval timeout');
  assert.ok(outcome.error || (outcome.value?.session?.terminalState!=='ready' && outcome.value?.result?.effectiveUid!==0),
    'unintegrated shell cannot report a ready verified root terminal');
  if(waitingForInput){
    assert.equal(docker(['exec',tag,'sh','-c','if test -e /root/test-answer; then echo answered; else echo waiting; fi']),'waiting','a shell integration command or business command was consumed as an answer');
    await service.human('terminal.attachManaged',{connectionId:id});
    const control=await takeControl(service,id);
    await service.human('terminal.input',{...control,data:Buffer.from('fixture-owner-answer\r').toString('base64')});
    await poll(()=>{try{return docker(['exec',tag,'cat','/root/test-answer'])==='fixture-owner-answer';}catch{return false;}},'operator did not regain the same terminal');
  }
  await service.human('connection.release',{chatId:context.chatId,...destination});
}

test('genuine password-authenticated sudo su on a disposable OpenSSH node', {timeout:450000}, async t=>{
  let endpoint;
  try{
    localContext=docker(['context','show']);
    endpoint=docker(['context','inspect',localContext,'--format','{{.Endpoints.docker.Host}}']);
  }catch{assert.fail('This opt-in acceptance test requires a running local Docker engine for Linux containers.');}
  assert.match(endpoint,/^(unix|npipe):\/\//,'select a local Docker engine for this test');
  assert.equal(docker(['info','--format','{{.OSType}}']),'linux','the selected engine must run Linux containers');
  const tag='dsh-real-sudo-'+randomUUID();
  let built=false,started=false,dir,service;
  t.after(async()=>{
    try{await service?.close();}
    finally{
      try{if(started)docker(['rm','-f',tag]);}
      finally{
        try{if(built)docker(['image','rm',tag]);}
        finally{if(dir)await rm(dir,{recursive:true,force:true});}
      }
    }
  });
  dir=await mkdtemp(join(tmpdir(),'dsh-real-sudo-'));
  await writeFile(join(dir,'Dockerfile'),dockerfile);
  await writeFile(join(dir,'root-prompt.bash'),await readFile(new URL('../../docs/root-prompt.bash',import.meta.url)));
  docker(['build','--tag',tag,dir],undefined,330000);
  built=true;
  docker(['run','--detach','--name',tag,'--publish','127.0.0.1::22',tag]);
  started=true;
  const port=Number(docker(['port',tag,'22/tcp']).match(/^127\.0\.0\.1:(\d+)$/)?.[1]);
  assert.ok(port>0 && port<=65535,'expected one randomly allocated loopback-only port');
  const fingerprint=await poll(()=>{
    try{return docker(['exec',tag,'ssh-keygen','-E','sha256','-lf','/etc/ssh/ssh_host_ed25519_key.pub']).match(/SHA256:[A-Za-z0-9+/]{43}/)?.[0];}
    catch{return false;}
  },'disposable server did not generate its host key');
  const secret=randomBytes(24).toString('hex');
  docker(['exec','-i',tag,'chpasswd'],'dshfixture:'+secret+'\n');
  service=new EnvironmentService({directory:dir,transport:new SSHTransport({backend:process.env.DSH_SSH_BACKEND || 'node'})});
  const host={id:destination.hostId,name:'Disposable guest',envId:'default',
    address:'127.0.0.1',port,hostKey:fingerprint,identities:[{id:'login',user:'dshfixture',authMode:'hostPassword',password:secret}],
    elevation:{user:'root',command:'sudo su',startupMode:'literal',waitFor:'assword',passwordSource:'login'}};
  await service.human('host.put',{host});
  docker(['exec',tag,'touch','/root/test-enable-integration']);
  await t.test('joined access, unattended verified switch, persistent commands, owner and exit',()=>sharedAdmin(service,tag,secret,'qa-site-hook'));
  await t.test('original command on an unintegrated root shell returns a recoverable status',()=>missingHook(service,tag,secret,false));
  await t.test('startup reads never receive integration code or a business command',()=>missingHook(service,tag,secret,true));
  // A separate case allows su arguments for this account exclusively in this
  // disposable guest. Keep the exact-argv sudoers case above as coverage.
  docker(['exec',tag,'rm','-f','/root/test-enable-integration','/root/test-login-question','/root/test-answer']);
  docker(['exec','-i',tag,'sh','-c','cat > /etc/sudoers.d/dshfixture && chmod 0440 /etc/sudoers.d/dshfixture && visudo -cf /etc/sudoers'], 'Defaults:dshfixture timestamp_timeout=0\ndshfixture ALL=(root) PASSWD: /usr/bin/su\n');
  await service.human('host.put',{host:{id:destination.hostId,elevation:{startupMode:'auto'}}});
  await t.test('unmodified root startup files: authenticated non-root to root on the same terminal without UI',()=>sharedAdmin(service,tag,secret,'qa-automatic'));
  await t.test('interactive programs after login, sudo su, su -s /bin/bash daemon and both returns',async()=>{
    // The guest's daemon account has no login shell. Verify that its root
    // can explicitly select Bash without altering an account or PAM policy.
    assert.equal(docker(['exec',tag,'su','-s','/bin/bash','--','daemon','-c','id -un']),'daemon');
    await threeAccounts(service,destination);
  });
  assert.ok(!JSON.stringify(service.snapshot()).includes(secret),'snapshot disclosed a password');
});
