import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import test from 'node:test';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';
import {localEndpoint} from './fixtures/loopback-shell.mjs';
import {clientFor} from './fixtures/switched-programs.mjs';

const target={hostId:'00000000-0000-4000-8000-000000000001',identityId:'default'};
const request={command:'ls -la /home/ens_auto/',purpose:'只读列出 /home/ens_auto 目录内容',timeout:30};
const pipeline="ls -la /home/ens_auto/ && echo '---' && du -sh /home/ens_auto/* 2>/dev/null | sort -rh | head -30";
const mount='mount -t tmpfs -o mode=0755 tmpfs /home';
const isolated=process.platform==='linux' && spawnSync('/usr/bin/unshare',
  ['--user','--mount','--map-root-user','/bin/sh','-c',mount]).status===0;
const profiles=[
  ['normal prompt',''],
  ['site switches keymap at the prompt',"PROMPT_COMMAND='set -o vi'"],
  ['read-only keymap hook',"PROMPT_COMMAND='set -o vi'; readonly PROMPT_COMMAND"],
  ['disabled echo','stty -echo'],
  ['disabled echo and no start marker',"readonly PS0=''; stty -echo"],
  ['horizontal scrolling','bind "set horizontal-scroll-mode on"; stty cols 40'],
];

for(const backend of ['node','native'])for(const [name,profile] of profiles){
  test(backend+' direct root env_run submits the listing and pipeline once each with '+name,{timeout:40000},async t=>{
    if(!isolated)return t.skip('requires Linux user and mount namespaces with a private tmpfs');
    if(backend==='native' && spawnSync('python3',['-B','-c','import ssh_native; assert ssh_native.init(0)==0'],
      {cwd:new URL('../lib/',import.meta.url)}).status!==0)return t.skip('libssh2 unavailable');
    // The endpoint unshares both user and mount namespaces before this script.
    // Keep the fixture outside /home and never touch the real /home/ens_auto.
    const home=await mkdtemp('/tmp/dsh-direct-root-');
    let service,endpoint;
    t.after(async()=>{
      await service?.close();
      await endpoint?.close();
      await rm(home,{recursive:true,force:true});
    });
    await writeFile(join(home,'start-target-test'),[
      'set -e',mount,'mkdir /home/ens_auto','touch /home/ens_auto/.listing-proof',
      'echo example >/home/ens_auto/data.txt','exec "$@"',''
    ].join('\n'));
    await writeFile(join(home,'.bashrc'),[
      'ls() { echo "$*" >> "$HOME/invocations"; command ls "$@"; }',profile,''
    ].join('\n'));
    endpoint=await localEndpoint(home,'root',true);
    service=new EnvironmentService({directory:join(home,'store'),transport:new SSHTransport({backend})});
    const identity={...endpoint.host.identities[0],id:target.identityId};
    await service.human('host.put',{host:{...endpoint.host,id:target.hostId,name:'local',identities:[identity]}});
    await service.human('access.mode',{hostId:target.hostId,mode:'all'});
    const call=clientFor(service,target,'direct-root');
    const {session,result}=await call('run',request);
    assert.equal(session.loginUser,'root');
    assert.equal(session.effectiveUser,'root');
    assert.equal(result.status,'completed',result.message);
    assert.equal(result.exitCode,0);
    assert.match(result.stdout,/\.listing-proof/);
    assert.equal(await readFile(join(home,'invocations'),'utf8'),'-la /home/ens_auto/\n');
    const second=await call('run',{...request,command:pipeline});
    assert.equal(second.session.connectionId,session.connectionId);
    assert.equal(second.result.status,'completed',second.result.message);
    assert.equal(second.result.exitCode,0);
    assert.match(second.result.stdout,/\.listing-proof/);
    assert.match(second.result.stdout,/^---\n[0-9.]+[A-Z]*\s+\/home\/ens_auto\/data\.txt$/m);
    assert.equal(await readFile(join(home,'invocations'),'utf8'),'-la /home/ens_auto/\n'.repeat(2));
    // Attach after two fast commands. Even without echo or a pre-execution
    // marker, the observer gets the approved source on the original session.
    const {id}=await service.human('terminal.attachManaged',{connectionId:session.connectionId});
    const replay=await service.human('terminal.read',{id});
    assert.deepEqual(replay.recentCommands.map(c=>[c.user,c.command]),[['root',request.command],['root',pipeline]]);
    const raw=Buffer.from(replay.data,'base64').toString();
    if(!profile.includes('readonly PS0')){
      assert.equal(raw.split(pipeline).length,2,raw);
      assert.ok(raw.indexOf(pipeline)<raw.lastIndexOf('.listing-proof'));
    }
    assert.doesNotMatch(second.result.output,/\[对话命令\]|du -sh/);
    const next={id,offset:replay.offset,lastCommandId:replay.recentCommands.at(-1).id};
    assert.equal((await service.human('terminal.read',next)).recentCommands,undefined);
    const command=profile.includes('set -o vi')?'[[ -o vi ]] && id -u':'id -u';
    const follow=await call('run',{command});
    assert.equal(follow.session.connectionId,session.connectionId);
    assert.equal(follow.result.stdout.trim(),'0');
    const live=await service.human('terminal.read',next);
    assert.deepEqual(live.recentCommands.map(c=>c.command),[request.command,pipeline,command]);
    assert.equal(live.controlMode,'observe');
    assert.deepEqual(endpoint.events,{logins:1,shells:1});
  });
}
