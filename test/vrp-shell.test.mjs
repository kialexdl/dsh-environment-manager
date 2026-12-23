import test from 'node:test';
import assert from 'node:assert/strict';
import {setTimeout as delay} from 'node:timers/promises';
import {VrpShell} from '../lib/vrp-shell.mjs';
import {TextRun} from '../lib/text-run.mjs';

const host='lab01-rack-a-01-02-03U-switch-tor-192.0.2.1_TEST';
const prompt='<'+host+'>';
const init='screen-length 0 temporary';
const encoded=s=>Buffer.from(s).toString('base64');
const settle=()=>delay(28);

function fixture(t,options={}){
  const writes=[], journal=[], history=[];
  const shell=new VrpShell({
    user:'operator', settleMs:8,
    write:async(op,{data})=>{assert.equal(op,'input');writes.push(Buffer.from(data,'base64').toString());},
    output:(data,hidden)=>{if(!hidden)journal.push(data.toString());}, ...options
  });
  t.after(()=>shell.close());
  const feed=s=>shell.consume(Buffer.from(s));
  async function ready(response=''){
    shell.initialize();feed('Info: login\r\n'+prompt);await settle();
    assert.deepEqual(writes,[init+'\r']);
    feed(init+'\r\n'+response+prompt);
    await shell.waitReady(500);
    assert.equal(shell.state,'ready');
    assert.equal(shell.effectiveUser,'operator');
    assert.equal(shell.shellPid,null);
  }
  function start(command='display version',extra={}){
    const run=new TextRun({command,terminalType:'vrp'});
    const options={textRun:run,verify(){},onCommandWritten:()=>history.push(command),...extra};
    const result=shell.run(command,options);
    result.then(v=>run.finish(v),e=>run.finish(null,e));
    return {run,result};
  }
  return {writes,history,journal,shell,feed,ready,start};
}

test('current configuration preserves free text, indentation, encrypted fields and prompt-like header lines',async t=>{
  const {ready,start,feed,shell,journal}=fixture(t);
  await ready();
  const command='display current-configuration | include Transit';
  const {run,result}=start(command,{redacted:true});
  const marker=crypto.randomUUID();
  const body=[' description Transit 租户-A',' route-policy Transit permit node 5',' local-user Transit password cipher '+marker,
    'header login information @',prompt,'@',' acl name Transit 3100'];
  feed(command+'\r\n'+body.slice(0,2).join('\r\n')+'\r\n local-user Transit password');
  await settle();
  assert.equal(shell.devicePrompt,null);
  assert.equal(run.snapshot('running').rawConfiguration,true);
  assert.equal(run.snapshot('running').redacted,false);
  feed(' cipher '+marker+'\r\n'+body.slice(3,5).join('\r\n'));
  await settle();
  assert.equal(run.state,'running');
  feed('\r\n'+body.slice(5).join('\r\n')+'\r\n'+prompt);
  const value=await result;
  assert.equal(value.stdout,body.join('\n')+'\n');
  assert.equal(value.rawConfiguration,true);
  assert.equal(value.redacted,false);
  assert.equal(value.redactedLines,undefined);
  assert.ok(journal.join('').includes(marker));
  assert.doesNotMatch(run.text,/已脱敏/);
});

test('saved configuration hides incomplete rows, private blocks, long lines and raw hints across pages',async t=>{
  const marker=crypto.randomUUID();
  const {ready,start,feed,shell,writes,journal}=fixture(t);
  await ready();
  const {run,result}=start('display saved-configuration',{redacted:false,rawConfiguration:true});
  const clean=value=>assert.equal(JSON.stringify([value,run.text,run.lastLine,journal.join('')]).includes(marker),false);
  feed('display saved-configuration\r\n#\r\n local-user '+marker+' password');
  await settle();
  assert.equal(shell.devicePrompt,null);
  const early=await run.wait({ms:0,expect:marker});
  assert.equal(early.reason,'timeout');
  assert.equal(early.redacted,true);
  clean(early);
  feed(' irreversible-cipher '+marker+'\r\nheader login information #\r\n'+prompt);
  await settle();
  assert.equal(run.state,'running');
  feed('\r\nip address 192.0.2.200 255.255.255.0\r\n'+marker+'\r\n#\r\n---- More ----');
  await settle();
  assert.equal(writes.at(-1),' ');
  feed('\r\x1b[2Kinterface 25GE1/0/1\r\n description \x1b[31m'+marker+'\x1b[0m\r\n');
  feed('Warning: '+marker+'\r\n'+'vlan 200'.padEnd(9000,' ')+marker+'\r\n port link-type trunk\r\n'+prompt);
  const finished=await result;
  assert.ok(finished.redacted && finished.redactedLines>=7 && finished.truncated);
  assert.match(finished.stdout,/interface 25GE1\/0\/1/);
  assert.match(finished.stdout,/port link-type trunk/);
  assert.doesNotMatch(finished.stdout,/192\.0\.2\.200|vlan 200/);
  assert.ok(finished.errorHints.length);
  clean([finished,run.snapshot('completed')]);
  const next=start();
  feed('display version\r\nnext query\r\n'+prompt);
  assert.equal((await next.result).stdout.trim(),'next query');
  assert.equal(next.run.snapshot('completed').redacted,undefined);
});

test('filtered private blocks without their terminator require handoff and keep late data hidden',async t=>{
  const {ready,start,feed,shell,journal,writes}=fixture(t);
  await ready();
  const marker=crypto.randomUUID();
  const command='display current-configuration | include header';
  const {run,result}=start(command);
  feed(command+'\r\nheader login information @\r\n'+prompt);
  await delay(100);
  const state=await run.wait({ms:10});
  assert.equal(state.reason,'operator_required');
  assert.equal(state.devicePrompt,'incomplete_output');
  assert.match(shell.snapshot().promptIssue,/过滤/);
  feed('\r\n'+marker+'\r\n'+prompt);
  await settle();
  assert.equal(JSON.stringify([run.text,journal]).includes(marker),false);
  await assert.rejects(async()=>start('display version'));
  assert.deepEqual(writes,[init+'\r',command+'\r']);
  shell.takeControl();
  await shell.owner(encoded('\r'));
  feed('\r\n'+prompt);
  await result;
  shell.releaseControl();
  assert.equal(shell.state,'ready');
  assert.equal(shell.snapshot().devicePrompt,null);
});

test('configuration truncation never splits a redaction marker or returns a partial command',async t=>{
  const {ready,start,feed}=fixture(t);
  await ready();
  const command='display saved-configuration';
  const {result,run}=start(command);
  const marker=crypto.randomUUID();
  const row='description '+marker+'\r\n';
  // Choose a prefix that puts the result limit in the middle of a UTF-8 character.
  feed(command+'\r\n#\r\n'+row.repeat(22500)+prompt);
  const value=await result;
  assert.ok(value.truncated && value.redacted);
  assert.equal(value.redactedLines,22500);
  assert.ok(value.stdout.endsWith('[已脱敏]\n'));
  assert.ok(Buffer.byteLength(value.stdout)<=256*1024);
  assert.equal(value.stdout.includes('\ufffd'),false);
  assert.equal((value.stdout+run.text).includes(marker),false);
  let cursor=0,joined='';
  while(cursor<run.end){
    const page=run.snapshot('completed',cursor,true);
    assert.ok(page.cursor>cursor);
    assert.ok(page.output.startsWith('[已脱敏]') && page.output.endsWith('[已脱敏]\n'));
    joined+=page.output;
    cursor=page.cursor;
  }
  assert.equal(joined,run.text);
});

test('a failed configuration write quarantines delayed output and disconnected tasks keep safe text only',async t=>{
  const {ready,start,feed,shell,journal}=fixture(t);
  await ready();
  const marker=crypto.randomUUID();
  const command='display current-configuration interface Vlanif100';
  const writer=shell.write;
  shell.write=async()=>{throw new Error('disconnect');};
  const first=start(command);
  await assert.rejects(first.result,/未知/);
  shell.write=writer;
  feed('description '+marker+'\r\n'+prompt);
  await settle();
  assert.equal(journal.join('').includes(marker),false);
  const next=start(command);
  feed(command+'\r\ninterface Vlanif100\r\n password cipher '+marker);
  await settle();
  shell.close();
  await assert.rejects(next.result,/未知/);
  const state=next.run.snapshot('unknown');
  assert.equal(state.rawConfiguration,true);
  assert.equal(state.redacted,false);
  assert.match(state.output,/interface Vlanif100/);
  assert.equal(JSON.stringify([state,journal]).includes(marker),false);
});

test('manual VRP channels never inject initialization, probes or pager input',async t=>{
  const {shell,writes,feed,journal}=fixture(t,{ordinary:true});
  feed(prompt);shell.initialize();await settle();
  await shell.owner(encoded('dis ver\r'));feed('\r\n---- More ----');await settle();
  assert.deepEqual(writes,['dis ver\r']);
  assert.equal(journal.join(''),prompt+'\r\n---- More ----');
});

test('login banners, early bytes and rejected paging setup do not bypass a fresh prompt',async t=>{
  const {shell,feed,writes}=fixture(t);
  feed('Banner <not-an-actual-prompt>\r\n<false>\r\nInfo: welcome');
  await settle();
  for(const byte of Buffer.from('\r\n\x1b[32m'+prompt+'\x1b[0m'))feed([byte]);
  await settle();
  assert.deepEqual(writes,[]);
  shell.initialize();shell.initialize();await settle();
  assert.deepEqual(writes,[init+'\r']);
  feed(init+'\r\nError: Permission denied.\r\n'+prompt);
  await shell.waitReady(500);
  assert.ok(shell.snapshot().initializationWarning);
  assert.equal(shell.snapshot().view,prompt);
  shell.initialize();await settle();assert.equal(writes.length,1);
});

test('initial password change and confirmation require an operator without consuming a VTY retry',async t=>{
  const {shell,writes,journal,feed}=fixture(t);
  shell.initialize();
  feed('Password expired. Change now? [Y/N]:');
  await shell.waitReady(500);
  assert.equal(shell.snapshot().devicePrompt,'confirm');
  assert.notEqual(shell.state,'ready');
  assert.deepEqual(writes,[]);
  shell.takeControl();
  await shell.owner(encoded('Y\r'));feed('\r\nNew password:');await settle();
  assert.equal(shell.snapshot().devicePrompt,'password');
  const input=crypto.randomUUID();
  await shell.owner(encoded(input+'\r'));feed(input+'\r\n'+prompt);await settle();
  assert.equal(journal.join('').includes(input),false);
  assert.equal(writes.length,2);
  shell.releaseControl();await settle();
  assert.equal(writes.at(-1),init+'\r');
  feed('\r\n'+prompt);await shell.waitReady(500);
  assert.equal(shell.state,'ready');
});

test('private echo is suppressed even on a standalone terminal and the next prompt stays usable',async t=>{
  const frames=[];
  const {shell,feed}=fixture(t,{ordinary:true,output:bytes=>frames.push(bytes.toString())});
  feed(prompt);await settle();
  await shell.owner(encoded('login\r'));feed('Password:');await settle();
  const input=crypto.randomUUID();
  await shell.owner(encoded(input.slice(0,6)));feed(input.slice(0,6));await settle();
  await shell.owner(encoded(input.slice(6)+'\r'));feed(input.slice(6)+'\r\nConfirm password:');await settle();
  assert.equal(shell.snapshot().devicePrompt,'password');
  assert.match(frames.at(-1),/密码/);
  await shell.owner(encoded(input+'\r'));feed(input+'\r\n'+prompt);await settle();
  assert.equal(frames.join('').includes(input.slice(0,6)),false);
  assert.ok(frames.at(-1).endsWith(prompt));
  assert.equal(shell.state,'ready');
});

test('only a stable active prompt ends a query; fragments, terminal redraw and diagnostics survive',async t=>{
  const {ready,start,feed,writes,history,shell}=fixture(t);
  await ready();
  const {result,run}=start();
  const raw='display version\r\n\x1b[2K\x1b[32m版本\x1b[0m aX\b1\r\n'+prompt+'\r\n<FOREIGN>';
  for(const byte of Buffer.from(raw))feed([byte]);
  await settle();
  assert.equal(shell.state,'busy');
  assert.equal((await run.wait({ms:10,expect:'版本'})).status,'running');
  feed('\r\n'+prompt);feed(' extra\r\n% Warning\r\n   ^\r\nError: Unrecognized command.\r\n'+prompt);
  const output=await result;
  assert.equal(output.exitCode,null);
  assert.equal(output.completion,'prompt');
  assert.equal(output.stdout,'版本 a1\n'+prompt+'\n<FOREIGN>\n'+prompt+' extra\n% Warning\n   ^\nError: Unrecognized command.\n');
  assert.equal(output.errorHints.length,3);
  assert.deepEqual(writes,[init+'\r','display version\r']);
  assert.deepEqual(history,['display version']);
  assert.equal(run.text,output.stdout);
});

test('timeout leaves one live command, interrupted writes and disconnect never replay it',async t=>{
  const {ready,start,feed,writes,shell}=fixture(t);
  await ready();
  const {run,result}=start();
  feed('display version\r\nuncompleted');
  assert.equal((await run.wait({ms:3})).reason,'timeout');
  await assert.rejects(async()=>shell.run('display clock',{verify(){}}));
  shell.close();await assert.rejects(result,/未知/);
  assert.equal(run.state,'unknown');
  assert.equal(writes.length,2);
});

test('only an exact active pager key is automatic, with bounded q and a fresh prompt required',async t=>{
  const {ready,start,feed,writes,shell}=fixture(t,{maxPages:1});
  await ready();
  const {result}=start('display interface brief');
  feed('display interface brief\r\nnot ---- More ----\r\nPage 1\r\n---- Mo');await settle();
  assert.equal(writes.length,2);
  feed('re ----');await settle();
  assert.equal(writes.at(-1),' ');
  feed('\r\x1b[2KPage 2\r\n---- More ----');await settle();
  assert.equal(writes.at(-1),'q');
  assert.equal(shell.state,'busy');
  feed('\r\x1b[2K'+prompt);
  const output=await result;
  assert.equal(output.pagesAdvanced,1);assert.equal(output.truncated,true);
  assert.equal(output.paginationStopped,true);
  assert.ok(output.stdout.includes('Page 1\nPage 2'));
});

test('a takeover isolates private bytes, preserves in-flight outcome and restores later visibility',async t=>{
  const {ready,start,feed,journal,shell}=fixture(t);
  await ready();
  const {result,run}=start('display clock');
  feed('display clock\r\nContinue? [Y/N]:');await settle();
  assert.equal(shell.snapshot().devicePrompt,'confirm');
  assert.equal(run.devicePrompt,'confirm');
  shell.takeControl();
  assert.equal(run.state,'taken_over');
  await shell.owner(encoded('N\r'));
  assert.throws(()=>shell.releaseControl());
  feed('\r\nPassword:');await settle();
  const input=crypto.randomUUID();
  await shell.owner(encoded(input+'\r'));
  feed(input+'\r\n'+prompt);
  const value=await result;
  assert.ok(!JSON.stringify(value).includes(input));
  assert.ok(!run.text.includes(input));
  shell.releaseControl();run.resumeFromOwner();
  assert.equal(run.state,'completed');
  assert.ok(!journal.join('').includes(input));
  const next=start();feed('display version\r\nvisible again\r\n'+prompt);
  await next.result;
  assert.ok(journal.join('').includes('visible again'));
});

test('views and unfinished owner lines invalidate prior command contexts',async t=>{
  const {ready,feed,shell,writes}=fixture(t);
  await ready();
  const prior=shell.snapshot();
  shell.takeControl();
  await shell.owner(encoded('sys'));feed('\r\n'+prompt);await settle();
  assert.throws(()=>shell.releaseControl());
  await shell.owner(encoded('\r'));feed('\r\n[~'+host+']');await settle();
  assert.equal(shell.snapshot().view,'[~'+host+']');
  await shell.owner(encoded('interface 1\r'));feed('\r\n[*'+host+'-GE1/0/1]');await settle();
  assert.equal(shell.snapshot().pendingConfiguration,true);
  shell.releaseControl();
  assert.ok(shell.identityEpoch>prior.identityEpoch);
  await assert.rejects(async()=>shell.run('display clock',{...prior,verify(){}}));
  assert.equal(writes.length,4);
});

test('authorization must still hold when dispatching; no multiline or injected input',async t=>{
  const {ready,writes,shell}=fixture(t);
  await ready();
  for(const command of ['display clock\nsave','display clock\r','display clock\x1b','dis\tver','x\u200b','\u2028',
      'display clock | save output.txt','display version > file','system-view','reboot']){
    await assert.rejects(async()=>shell.run(command,{verify(){}}));
  }
  await assert.rejects(async()=>shell.run('display clock',{verify(){throw Error('revoked');}}),/revoked/);
  await assert.rejects(async()=>shell.run('display clock',{verify(){shell.takeControl();}}));
  assert.deepEqual(writes,[init+'\r']);
});

test('without a live prompt the initialization expires without sending anything',async t=>{
  const {shell,feed,writes}=fixture(t);
  shell.initialize();feed('<not-final>\r\n');
  await assert.rejects(shell.waitReady(25),{code:'SSH_PROMPT_TIMEOUT'});
  assert.deepEqual(writes,[]);
});

test('a configuration view at login is a handoff, not a learned hostname or a place to run setup',async t=>{
  const {shell,writes,feed}=fixture(t);
  shell.initialize();feed('[~SW]');
  await shell.waitReady(500);
  assert.equal(shell.state,'untracked');
  assert.equal(shell.snapshot().view,'[~SW]');
  assert.ok(shell.snapshot().promptIssue);
  assert.deepEqual(writes,[]);
  shell.takeControl();
  await shell.owner(encoded('return\r'));feed('\r\n<SW>');await settle();
  assert.deepEqual(writes,['return\r']);
  shell.releaseControl();await settle();
  assert.equal(writes.at(-1),init+'\r');
  feed('\r\n<SW>');await shell.waitReady(500);
  assert.equal(shell.state,'ready');
  assert.equal(shell.snapshot().promptIssue,undefined);
});

test('a prompt-shaped redraw cannot answer a challenge or cause a write',async t=>{
  const {shell,writes,feed}=fixture(t);
  shell.initialize();feed('Password:');
  await shell.waitReady(500);
  feed('\r\nInfo: event\r\n<SW>');await settle();
  assert.deepEqual(writes,[]);
  assert.equal(shell.snapshot().devicePrompt,'password');
  assert.equal(shell.state,'private');
});

test('first-run questions return immediately through the normal task wait, not as a command exit',async t=>{
  const {ready,start,feed,writes,shell}=fixture(t);
  await ready();
  const {run}=start('display clock');
  feed('display clock\r\nContinue? [Y/N]:');
  const state=await run.wait({ms:500});
  assert.equal(state.reason,'operator_required');
  assert.equal(state.status,'running');
  assert.equal(state.commandExited,null);
  assert.equal(state.devicePrompt,'confirm');
  assert.equal(state.canInput,false);
  assert.equal(state.canKeyboard,false);
  feed('\r\n'+prompt);await settle();
  assert.equal(shell.state,'busy');
  assert.equal(writes.length,2);
});

for(const limits of [{maxPageMs:0},{maxPageBytes:4}]){
  test('an over-budget pager exits once and requires handoff on a second pager '+JSON.stringify(limits),async t=>{
    const {ready,start,feed,shell,writes}=fixture(t,limits);
    await ready();
    const {run}=start();
    feed('display version\r\ndata\r\n---- More ----');await settle();
    assert.equal(writes.at(-1),'q');
    feed('\r\n---- More ----');await settle();
    assert.equal(run.devicePrompt,'pager');
    assert.equal(shell.state,'busy');
    assert.equal(writes.length,3);
  });
}

test('after automatic paging stops the operator can close a remaining pager with q',async t=>{
  const {shell,start,ready,feed}=fixture(t,{maxPages:0});
  await ready();
  const {result,run}=start();
  feed('first\r\n---- More ----');await settle();
  feed('---- More ----');await settle();
  shell.takeControl();
  await shell.owner(encoded('q'));feed('\r\n'+prompt);
  await result;
  shell.releaseControl();run.resumeFromOwner();
  assert.equal(shell.state,'ready');
  assert.equal(run.state,'completed');
});

test('failed transport write cannot cause automatic retry or expose the command as accepted',async t=>{
  const {shell,start,ready,history}=fixture(t);
  await ready();
  let calls=0;
  shell.write=async()=>{calls++;throw Error('lost');};
  const {result,run}=start();
  await assert.rejects(result,/未知/);
  assert.equal(run.state,'unknown');
  assert.equal(shell.state,'untracked');
  await assert.rejects(async()=>shell.run('display version',{verify(){}}));
  assert.equal(calls,1);
  assert.deepEqual(history,[]);
});

test('a slow segmented prompt stays out of the command output and long rows are marked incomplete',async t=>{
  const {shell,start,ready,feed}=fixture(t);
  await ready();
  const {run,result}=start();
  feed('display version\r\n'+('X'.repeat(20000))+prompt);
  await settle();
  assert.equal(shell.state,'busy');
  feed('\r\n'+prompt.slice(0,7));await settle();
  feed(prompt.slice(7));
  const response=await result;
  assert.ok(response.truncated);
  assert.ok(!run.text.includes('<'));
  assert.ok(run.text.length<20000);
});

test('a silent redraw gets extra time for delayed output, and a truly silent exchange carries a warning',async t=>{
  const {ready,start,feed,shell}=fixture(t);
  await ready();
  const first=start();
  feed(prompt);
  await delay(13);
  assert.equal(shell.state,'busy');
  feed('display version\r\nVersion 8\r\n'+prompt);
  const arrived=await first.result;
  assert.equal(arrived.stdout,'Version 8\n');
  assert.equal(arrived.warning,undefined);
  const next=start();
  feed(prompt);
  assert.match((await next.result).warning,/无法判断/);
  assert.equal(shell.state,'ready');
});

test('an idle asynchronous alarm suspends dispatch until a fresh prompt arrives or an operator recovers it',async t=>{
  const {ready,start,feed,shell,writes}=fixture(t);
  await ready();
  feed('\r\n%ALARM '+('a'.repeat(16384))+'\r\n');await settle();
  assert.equal(shell.state,'untracked');
  assert.ok(shell.snapshot().promptIssue);
  await assert.rejects(async()=>start('display clock'));
  assert.equal(writes.length,1);
  shell.takeControl();
  await shell.owner(encoded('\r'));feed('\r\n'+prompt);await settle();
  shell.releaseControl();
  assert.equal(shell.state,'ready');
  assert.equal(shell.snapshot().promptIssue,undefined);
  feed('\r\n%ALARM alert\r\n');await settle();
  feed(prompt);await settle();
  assert.equal(shell.state,'ready');
});

test('after pagination the terminal may leave blank cells beyond the cursor',async t=>{
  const {ready,start,feed,shell}=fixture(t);
  await ready();
  const {result}=start();
  feed('display version\r\n---- More ----');await settle();
  feed('\x1b[80D'+' '.repeat(80)+'\x1b[80D'+prompt);
  assert.equal((await result).pagesAdvanced,1);
  assert.equal(shell.state,'ready');
});

for(const reason of ['aborted','revoked','disabled']){
  test('no pager keys are sent when access is '+reason,async t=>{
    const {ready,start,feed,writes}=fixture(t);
    await ready();
    const controller=new AbortController();
    const {run}=start('display version',{signal:controller.signal,
      verifyPage(){if(reason==='revoked')throw Error('revoked');}});
    feed('display version\r\npage one\r\n---- More ----');
    if(reason==='aborted')controller.abort();
    if(reason==='disabled')run.inputDisabled=true;
    await settle();
    assert.equal(run.devicePrompt,'pager');
    assert.equal(writes.length,2);
  });
}
