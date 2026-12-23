import assert from 'node:assert/strict';
import test from 'node:test';
import {mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {SharedShell} from '../lib/shared-shell.mjs';
import {supportsManagedRoot,managedRootInvocation} from '../lib/run-as-launcher.mjs';

test('only standard root su spellings get a fixed command in the same tty session',()=>{
  const standard=['su','su root','su -','su - root','su -l root','sudo su','sudo su - root','/usr/bin/sudo /bin/su --login root'];
  for(const command of standard)assert.equal(supportsManagedRoot(command,'root'),true,command);
  for(const command of ['sudo -i','su - operator','sudo su; pwd','/opt/site/su root','su -c true','sudo /usr/bin/env su'])
    assert.equal(supportsManagedRoot(command,'root'),false,command);
  assert.equal(supportsManagedRoot('su','another'),false);
  assert.equal(managedRootInvocation('sudo su - root','root',login=>login?'FIXED':'incorrect'),
    "sudo su --login -- root --noprofile --norc -pc 'FIXED'");
});

const rootNamespace=process.platform==='linux' && spawnSync('unshare',['-Ur','true']).status===0;
for(const login of [false,true])for(const readonly of [false,true]){
  test((login?'login':'ordinary')+' root Bash sources its real '+(readonly?'read-only':'writable')+' profile once and reports a prompt',{skip:!rootNamespace},async t=>{
    const home=await mkdtemp(join(tmpdir(),'dsh-root-startup-'));
    t.after(()=>rm(home,{recursive:true,force:true}));
    const profile="builtin printf '%s\\n' \"${USER-}\" >> \"$HOME/visited\"\n"+
      "builtin shopt -q login_shell && echo login > \"$HOME/mode\" || echo ordinary > \"$HOME/mode\"\n"+
      "prompt_site() { echo shown >> \"$HOME/first\"; }\nPROMPT_COMMAND=prompt_site\n"+
      (readonly?"readonly PROMPT_COMMAND\n":"")+"PS1='TARGET> '\n";
    await writeFile(join(home,login?'.bash_profile':'.bashrc'),profile);
    await writeFile(join(home,login?'.bash_login':'.bash_profile'),'echo duplicate >> "$HOME/visited"\n');
    const sh=new SharedShell({});
    const run=spawnSync('unshare',['-Ur','/bin/bash','--noprofile','--norc','-pc',sh.rootStartup(login)],{
      input:"exit 0\n",timeout:5000,encoding:'utf8',env:{...process.env,HOME:home,TERM:'xterm',USER:'root',HISTFILE:'/dev/null'}
    });
    assert.equal(run.status,0,run.stderr);
    assert.equal(await readFile(join(home,'visited'),'utf8'),'root\n');
    assert.equal((await readFile(join(home,'mode'),'utf8')).trim(),login?'login':'ordinary');
    assert.equal((await readFile(join(home,'first'),'utf8')).trim(),'shown');
    const output=run.stderr+run.stdout;
    assert.ok(output.includes(sh.prefix.toString()+'readline;short\x07'));
    assert.match(output,/;0;cm9vdA==;/);
  });
}

test('console displays a managed switch and preserves real authentication prompts and refusal messages',async()=>{
  for(const ps0 of [true,false]){
    const screen=[],publicView=[],packets=[];
    const shell=new SharedShell({output(bytes,privateOutput){
      screen.push(bytes);if(!privateOutput)publicView.push(bytes);
    },async write(op,body){packets.push({op,data:Buffer.from(body.data,'base64').toString()});}});
    const frame=text=>shell.consume(Buffer.concat([shell.prefix,Buffer.from(text+'\x07')]));
    frame('0;1000;YWxpY2U=;Lw==;1234');frame('readline');
    const line=managedRootInvocation('sudo su','root',login=>shell.rootStartup(login));
    const switchRequest=shell.beginSwitch(line,'root',{displayCommand:'sudo su'});
    frame('check;1');await switchRequest;
    assert.ok(packets.at(-1).data.startsWith(line));
    const echo=Buffer.from('preexisting notice\r\n'+line+'\r\n\x1b[?2004l\r');
    shell.consume(echo.subarray(0,317));shell.consume(echo.subarray(317));
    if(ps0)frame('start');
    frame('switch-line');
    const actual='[sudo] password for alice: \r\nDenied by system policy.\r\n';
    shell.consume(Buffer.from(actual));
    assert.equal(Buffer.concat(screen).toString(),'preexisting notice\r\nsudo su\r\n\x1b[?2004l\r'+actual);
    assert.equal(Buffer.concat(publicView).toString(),'sudo su\r\n');
    shell.close();
  }
});
