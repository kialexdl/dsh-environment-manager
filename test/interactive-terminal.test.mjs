import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,readFile,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir,userInfo} from 'node:os';
import {setTimeout as delay} from 'node:timers/promises';
import {spawnSync} from 'node:child_process';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';
import {localEndpoint} from './fixtures/loopback-shell.mjs';
import {takeControl} from './fixtures/shared-owner.mjs';
import {TextRun,waitSettings} from '../lib/text-run.mjs';

test('stream matcher handles fragmented UTF-8 and terminal controls, and keeps the tail after truncation',async()=>{
  const run=new TextRun({});
  run.submitted();run.started=true;
  const answer=run.wait(waitSettings({timeout:2,expect_end_str:'请输入：'}));
  const bytes=Buffer.from('\x1b[33m请输入：\x1b[0m');
  for(const b of bytes)run.output(Buffer.from([b]));
  assert.equal((await answer).reason,'expected_text');
  run.output(Buffer.from('x'.repeat(100000)+'TAIL'));
  const state=await run.wait(waitSettings({cursor:0,timeout:0}),{query:true});
  assert.ok(state.outputTruncated);assert.ok(state.hasMore);assert.ok(state.lastLine.endsWith('TAIL'));
  const paged=new TextRun({mode:'isolated'});
  paged.submitted();paged.started=true;
  paged.output(Buffer.from('x'.repeat(12*1024-1)+'🌏'+'\n下一项？\n'));
  const first=paged.snapshot('state',0);
  const second=paged.snapshot('state',first.cursor);
  assert.equal(first.output+second.output,paged.text);
  assert.ok(first.output.isWellFormed() && second.output.isWellFormed());
  assert.equal(second.lastLine,'下一项？');
  assert.equal(second.canInput,false);
  assert.match(second.inputUnavailableReason,/远端辅助/);
  paged.output(Buffer.from('[启用/停用]：'));
  assert.ok(paged.isFormAnswer('启用',{enter:true}));
  assert.equal(paged.isFormAnswer('任意文本',{enter:true}),false);
});

for(const backend of ['node','native']){
  test(backend+' text conversation uses one real SSH login for menu selection, timeout, observation and takeover',{timeout:45000},async t=>{
    if(process.platform!=='linux')return t.skip('Linux loopback PTY fixture');
    if(backend==='native' && spawnSync('python3',['-B','-c','import ssh_native; assert ssh_native.init(0)==0'],{cwd:new URL('../lib/',import.meta.url)}).status!==0)return t.skip('libssh2 unavailable');
    const directory=await mkdtemp(join(tmpdir(),'dsh-text-run-'));
    const endpoint=await localEndpoint(directory,userInfo().username);
    const service=new EnvironmentService({directory:join(directory,'store'),transport:new SSHTransport({backend})});
    t.after(async()=>{await service.close();await endpoint.close();await rm(directory,{recursive:true,force:true});});
    const target={hostId:'one',identityId:'login'};
    let decisions=0;
    const context={chatId:'chat',consumeUserCommand:()=>true,approve:()=>{decisions++;return true;}};
    const call=(op,args={},who=context)=>service.ai(who,op,{...target,...args}).then(reply=>reply.result);
    const run=(command,opts)=>call('run',{command,mode:'isolated',...opts});
    const state=(args={})=>call('terminal_state',args);
    const reply=(r,args)=>call('interact',{runId:r.runId,inputToken:r.inputToken,...args});
    await service.human('host.put',{host:{...endpoint.host,id:'one',name:'loopback'}});
    await service.human('access.mode',{hostId:'one',mode:'all'});
    assert.equal((await state()).status,'disconnected');assert.equal(endpoint.events.logins,0);
    const script=[
      'import os, sys, time',
      'from pathlib import Path',
      'with open("starts","a") as f: f.write("start\\n")',
      'print("1 compute  2 network",flush=True)',
      'data="请选择服务：".encode()',
      'for part in [data[:5],data[5:10],data[10:]]:',
      '    time.sleep(.11); os.write(1,part)',
      'v=input()',
      'print("采集最近几分钟？",end="",flush=True)',
      'n=input()',
      'print("working",flush=True); time.sleep(.45)',
      'print("answer="+v+","+n,flush=True); sys.exit(7)',
    ].join('\n');
    await writeFile(join(directory,'guide.py'),script);
    const r=await run(": '请选择服务：'; /usr/bin/python3 -u guide.py",{expect_end_str:'请选择服务：',timeout:5});
    assert.equal(r.reason,'expected_text',JSON.stringify(r));assert.match(r.output,/network[\s\S]*请选择服务：/);
    assert.equal(r.canInput,true);
    const q=await reply(r,{text:'2',enter:true,timeout:3});
    assert.equal(q.reason,'possible_prompt',JSON.stringify(q));assert.match(q.lastLine,/几分钟？$/);
    await assert.rejects(reply(r,{text:'2',enter:true,timeout:0}),/变化/);
    const busy=await reply(q,{text:'10',enter:true,timeout:.15});
    assert.equal(busy.reason,'timeout');assert.match(busy.output,/working/);assert.equal(busy.exitCode,null);
    const done=await state({runId:q.runId,cursor:busy.cursor,expect_end_str:'never printed',timeout:3});
    assert.equal(done.exitCode,7);assert.equal(done.reason,'completed');assert.match(done.output,/answer=2,10/);assert.equal(decisions,0);
    assert.equal(await readFile(join(directory,'starts'),'utf8'),'start\n');
    await assert.rejects(reply(q,{text:'2',enter:true}),/变化/);
    const other=await call('terminal_state',{}, {...context,chatId:'other'});
    assert.equal(other.status,'disconnected');
    const immediate=await run("read -r -p 'Enter a label: ' item; printf 'saved=%s\\n' \"$item\"",{timeout:0});
    assert.equal(immediate.reason,'timeout');
    let prompt=await state({runId:immediate.runId,cursor:0,expect_end_str:'Enter a label: ',timeout:5});
    assert.ok(prompt.canInput,JSON.stringify(prompt));
    const reset=await reply(prompt,{text:'blue team',enter:true,timeout:3});
    assert.equal(reset.exitCode,0);assert.match(reset.stdout,/saved=blue team/);assert.equal(decisions,1);
    assert.equal((await run('printf "%s\\n" "$item"')).stdout.trim(),'blue team','shared shell variable survives');
    const typed=await run("read -r -p 'Number: ' number; printf 'recorded=%s\\n' \"$number\"",{expect_end_str:'Number: '});
    const edit=await reply(typed,{text:'45',timeout:0});
    assert.equal(edit.status,'running');
    await assert.rejects(reply(typed,{key:'Enter'}),/变化/);
    const submitted=await reply(edit,{key:'Enter',timeout:3});
    assert.equal(submitted.exitCode,0);assert.match(submitted.stdout,/recorded=45/);
    const hidden=await run("read -rs -p 'Field: ' secret; unset secret",{expect_end_str:'Field: '});
    const approvedBefore=decisions;
    await assert.rejects(reply(hidden,{text:'demo',enter:true}),/回显|私密/);
    assert.equal(decisions,approvedBefore,'no hidden answer is presented to the approval UI');
    const hiddenTty=await service.human('terminal.attachManaged',{connectionId:submitted.connectionId});
    const privateOwner=await takeControl(service,hiddenTty.id);
    await service.human('terminal.input',{...privateOwner,data:Buffer.from('local-only\r').toString('base64')});
    for(let i=0;i<100 && service.transport.textTerminal('chat','one','login').sharedShell.state!=='ready';i++)await delay(20);
    await service.human('terminal.releaseControl',privateOwner);
    const handoff=await run("read -r -p 'Team: ' hand; printf '%s' \"$hand\" > owner-answer",{expect_end_str:'Team: '});
    const terminal=await service.human('terminal.attachManaged',{connectionId:reset.connectionId});
    const owner=await takeControl(service,terminal.id);
    await service.human('terminal.input',{...owner,data:Buffer.from('human\r').toString('base64')});
    await assert.rejects(reply(handoff,{text:'2',enter:true}),/变化/);
    for(let i=0;i<50;i++){
      try {if(await readFile(join(directory,'owner-answer'),'utf8')==='human')break;}catch{}
      await delay(20);
    }
    assert.equal(await readFile(join(directory,'owner-answer'),'utf8'),'human');
    await service.human('terminal.releaseControl',owner);
    assert.equal((await run('pwd')).connectionId,terminal.id);
    assert.deepEqual(endpoint.events,{logins:1,shells:1});
  });
}
