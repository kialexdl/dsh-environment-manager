import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn, spawnSync} from 'node:child_process';
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {setTimeout as sleep} from 'node:timers/promises';
import {SharedShell} from '../lib/shared-shell.mjs';
import {guardProgram} from '../lib/guarded-terminal.mjs';

const hook=fileURLToPath(new URL('../docs/root-prompt.bash',import.meta.url));
const quote=value=>"'"+value.replaceAll("'","'\\''")+"'";
const unsupported=process.platform!=='linux' || spawnSync('unshare',['-Ur','true']).status!==0 ||
  spawnSync('/usr/bin/python3',['--version']).status!==0;

async function until(predicate){
  const deadline=Date.now()+4500;
  while(!predicate() && Date.now()<deadline)await sleep(15);
  assert.ok(predicate(),'did not observe expected terminal state');
}
async function fixture(t,waitForInput){
  const home=await mkdtemp(join(tmpdir(),'dsh-root-handshake-'));
  await writeFile(join(home,'.bashrc'),"PS1='Parent > '; unset PROMPT_COMMAND\n");
  const nested=join(home,'nested.bash');
  await writeFile(nested,[
    'unset PS0 PROMPT_COMMAND; readonly PROMPT_COMMAND=:',"PS1='Target # '",
    '. '+quote(hook),
    ...(waitForInput?['IFS= read -erp "SITE QUESTION # " answer','printf %s "$answer" > "$HOME/answer"']:[])
  ].join('\n')+'\n');
  const writes=[],chunks=[];
  let child;
  const frame=(op,value)=>child.stdin.write(JSON.stringify([op,value])+'\n');
  const shell=new SharedShell({output:b=>chunks.push(b),write:async(op,v)=>{
    if(op==='switch.end'){frame('end',null);return {};}
    const bytes=Buffer.from(v.data,'base64');
    writes.push({op,bytes:bytes.toString()});
    if(op==='switch.begin')frame('begin',[v.data,'','','root']);
    else frame('input',v.data);
    return {};
  }});
  // The disposable namespace is root throughout. The two real Bash
  // processes use the shipped remote SSH guard and its per-terminal data-only ticket.
  const guard=guardProgram(shell.startup,80,24);
  child=spawn('unshare',['-Ur','/bin/sh','-c',guard.command],{
    detached:true,env:{...process.env,HOME:home,TERM:'xterm-256color',HISTFILE:'/dev/null'}
  });
  let data='';
  child.stdout.setEncoding('utf8');
  child.stdout.on('data',b=>{
    data+=b;
    let index;
    while((index=data.indexOf('\n'))>=0){
      const line=data.slice(0,index);data=data.slice(index+1);
      if(!line.trim())continue;
      const [op,value]=JSON.parse(line);
      if(op==='available' && value===guard.hello)child.stdin.write('start\n');
      if(op==='out')shell.consume(Buffer.from(value,'base64'));
    }
  });
  child.stdin.write(guard.payload);
  child.stderr.resume();child.once('close',()=>shell.close());
  t.after(async()=>{
    try{process.kill(-child.pid,'SIGKILL');}catch{}
    await rm(home,{recursive:true,force:true});
  });
  await shell.waitReady(4500);
  const parent=shell.snapshot(),run=command=>shell.run(command,{verify:()=>{},timeoutMs:2500});
  assert.equal(parent.effectiveUid,0);
  assert.equal((await run('printf %s "${DSH_MANAGED_PROMPT_V1-unset}"')).stdout.trim(),'unset');
  const command='/bin/bash --rcfile '+quote(nested)+' -i';
  await shell.beginSwitch(command,'root');
  assert.equal(writes.at(-1).bytes,command+'\r');
  return {shell,parent,run,writes,home,screen:()=>Buffer.concat(chunks).toString()};
}

test('new root Bash reports its own primary prompt; two tool runs share variables and exit restores original Bash',{skip:unsupported,timeout:12000},async t=>{
  const {shell,parent,run,writes}=await fixture(t,false);
  const before=writes.length;
  await until(()=>shell.state==='ready' && shell.shellPid!==parent.shellPid);
  assert.equal(writes.length,before,'no owner or hidden bootstrap input after switch');
  assert.equal((await run('cd /tmp && export DSH_QA_SHARED=from-root')).exitCode,0);
  const second=await run('printf "%s %s\\n" "$PWD" "$DSH_QA_SHARED"');
  assert.equal(second.stdout.trim(),'/tmp from-root');
  assert.equal((await run('false')).exitCode,1);
  const result=await shell.run('exit',{verify:()=>{},returnTo:parent});
  assert.equal(shell.shellPid,parent.shellPid);
  assert.equal(result.effectiveUser,parent.effectiveUser);
  assert.equal(writes.filter(w=>w.bytes==='exit\r').length,1);
});

test('site read -e with a prompt-like suffix receives no automatic input; trusted prompt arrives only after explicit answer',{skip:unsupported,timeout:12000},async t=>{
  const {shell,parent,writes,home,screen}=await fixture(t,true);
  await until(()=>screen().includes('SITE QUESTION # '));
  const count=writes.length;
  await sleep(350);
  assert.equal(shell.state,'private');assert.equal(shell.shellPid,parent.shellPid);
  assert.equal(writes.length,count);
  await assert.rejects(readFile(join(home,'answer')),{code:'ENOENT'});
  await shell.owner(Buffer.from('operator-answer\r').toString('base64'));
  await until(()=>shell.state==='ready' && shell.shellPid!==parent.shellPid);
  assert.equal(await readFile(join(home,'answer'),'utf8'),'operator-answer');
});
