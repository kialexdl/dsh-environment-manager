import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtemp,rm,writeFile,readFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {setTimeout as pause} from 'node:timers/promises';
import test from 'node:test';
import {SharedShell} from '../lib/shared-shell.mjs';
import {parseExemptions} from '../lib/task-scope.mjs';
import {Terminal} from '../web/vendor/xterm.mjs';

const noPty=process.platform!=='linux' || spawnSync('script',['--version']).status!==0;
const login='[fsp@ENS-NGINX-02 ~]$ ';
const nested='[reader@test-node ~]$ ';

test('hidden setup preserves the original row and only one active prompt during login and identity confirmation',
  {skip:noPty,timeout:12000},async t=>{
    const home=await mkdtemp(join(tmpdir(),'dsh-display-'));
    // Both prompts are actually printed by Bash. The nested shell uses the
    // same OS account; this test exercises display/privacy, not privilege.
    await writeFile(join(home,'.bashrc'),`printf 'site notice> '; PS1='${login}'; readonly PROMPT_COMMAND=':'\n`);
    await writeFile(join(home,'nested.rc'),`PS1='${nested}'; readonly PROMPT_COMMAND=':'\n`);
    const screen=new Terminal({cols:100,rows:24});
    const publicBytes=[];
    const child=spawn('script',['-eqfc','exec /bin/bash --rcfile ~/.bashrc -i','/dev/null'],{
      cwd:home,env:{...process.env,HOME:home,HISTFILE:'/dev/null',TERM:'xterm-256color'}
    });
    const shell=new SharedShell({ordinary:true,write:async(op,{data})=>{
      if(op==='switch.end')return;
      assert.ok(op==='switch.begin' || op==='input');
      child.stdin.write(Buffer.from(data,'base64'));
    },output:(bytes,privateOutput)=>{
      if(!privateOutput)publicBytes.push(bytes);
      screen.write(bytes);
    }});
    child.stdout.on('data',bytes=>shell.consume(bytes));
    child.stderr.resume();
    const exited=new Promise(r=>child.once('close',r));
    t.after(async()=>{
      child.stdin.end('exit\rexit\r');
      await Promise.race([exited,pause(250)]);
      if(child.exitCode===null && child.signalCode===null)child.kill();
      await exited;
      screen.dispose();
      await rm(home,{recursive:true,force:true});
    });
    function rows() {
      const {active}=screen.buffer;
      return Array.from({length:active.baseY+active.cursorY+1},(_,i)=>active.getLine(i).translateToString(true));
    }
    async function until(check,description) {
      const limit=Date.now()+3000;
      do{
        await new Promise(r=>screen.write('',r));
        if(check(rows()))return;
        await pause(12);
      }while(Date.now()<limit);
      assert.fail(description+'; visible rows: '+JSON.stringify(rows()));
    }
    const owner=line=>shell.owner(Buffer.from(line+'\r').toString('base64'));
    await until(lines=>lines.at(-1)==='site notice> '+login,'real login prompt');
    await shell.prepareOrdinarySwitch(2000);
    await until(lines=>lines.at(-1)===login && lines[0]==='site notice> '+login,'login redraw keeps preceding text');
    const rules=await readFile(new URL('../lib/approval-exemptions.sudoers',import.meta.url),'utf8');
    const diagnostic=parseExemptions(rules).readCommand('pwd');
    const actual=await shell.run(diagnostic.shellCommand,{displayCommand:'pwd',verify(){}});
    assert.equal(actual.exitCode,0);
    assert.equal(actual.cwd,home);
    await until(lines=>lines.some(line=>line.endsWith(login+'pwd') || line==='[对话命令] pwd') &&
      lines.includes(actual.cwd),'shared console displays the diagnostic source and actual directory');
    // An application is allowed to output two copies of a prompt as data.
    // Redraw handling must never deduplicate its output by a text match.
    const printed=login+login;
    await owner(`printf '%s\\n' '${printed}'`);
    await until(lines=>lines.includes(printed) && lines.at(-1)===login,'foreground output is literal');
    const switchLine=`read -rs -p 'Case private challenge> ' reply && printf '\\n' && /bin/bash --rcfile "$HOME/nested.rc" -i`;
    await shell.beginSwitch(switchLine,'reader');
    await until(lines=>lines.at(-1)==='Case private challenge> ','private challenge');
    await owner('temporary-display-test-response');
    await until(lines=>lines.at(-1)===nested,'private nested shell started');
    const rowCount=rows().length;
    await shell.installAtConfirmedPrompt();
    await until(lines=>shell.state==='ready' && lines.length>rowCount && lines.at(-1)===nested,'identity-confirmation redraw');
    const output=Buffer.concat(publicBytes).toString();
    assert.ok(!output.includes('Case private challenge> '));
    assert.ok(!output.includes('temporary-display-test-response'));
    assert.ok(!rows().join('\n').includes('temporary-display-test-response'));
    assert.ok(!rows().join('\n').includes('__dsh_'));
    assert.ok(!rows().some(row=>row.includes(nested+nested)));
  });

test('scoped command labels replace only a confirmed terminal echo; identical program output stays byte-exact',async()=>{
  const multiline='pwd &&\nprintf '+ '文件'.repeat(270);
  const printable=multiline.replaceAll('\n','\r\n');
  for(const [mode,label,displayed] of [
    ['complete',multiline,printable], ['clipped',multiline,printable], ['no-start',multiline,null],
    ['complete','pwd\x1b[2K',null], ['complete','pwd\rhidden',null], ['complete','pwd\u202Ehidden',null],
    ['complete','pwd\u2066hidden',null], ['complete','a'.repeat(4097),null]
  ]){
    const screen=[],sent=[];
    const line="(exec -c '/usr/bin/cat' '/etc/resolv.conf')";
    const shell=new SharedShell({output:bytes=>screen.push(bytes),
      write:async(_op,{data})=>sent.push(Buffer.from(data,'base64').toString())});
    const mark=value=>shell.consume(Buffer.concat([shell.prefix,Buffer.from(value+'\x07')]));
    const prompt=()=>{
      mark('0;1000;YWxpY2U=;Lw==;123');mark('readline');
    };
    prompt();
    const call=shell.run(line,{displayCommand:label,verify(){}});
    mark('check;1');
    assert.equal(sent.at(-1),line+'\r');
    const note=Buffer.from('site notice\r\n');
    const echo=mode==='clipped'?Buffer.from('<clipped input\r\n'):Buffer.from(line+'\r\n\x1b[?2004l\r');
    shell.consume(note);
    shell.consume(echo.subarray(0,4));
    shell.consume(echo.subarray(4));
    if(mode!=='no-start')mark('start');
    const output=Buffer.from(line+'\r\n'+label+'\r\n\x1b[33mstatus\x1b[0m\r\n');
    shell.consume(output);prompt();
    await call;
    let display=echo;
    if(displayed)display=mode==='complete'?Buffer.from(displayed+'\r\n\x1b[?2004l\r'):
      Buffer.concat([echo,Buffer.from('\r\n[对话命令] '+displayed+'\r\n')]);
    assert.deepEqual(Buffer.concat(screen),Buffer.concat([note,display,output]),mode);
    shell.close();
  }
});
