import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {setTimeout as delay} from 'node:timers/promises';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';
import {vrpServer} from './fixtures/vrp-server.mjs';

const encode=text=>Buffer.from(text).toString('base64');
const decode=frame=>Buffer.from(frame.data,'base64').toString();
const init='screen-length 0 temporary';

async function until(check,description){
  const deadline=performance.now()+5000;
  do{
    const result=await check();
    if(result)return result;
    await delay(25);
  }while(performance.now()<deadline);
  assert.fail('Timed out waiting for '+description);
}

// Only the switch is simulated. Exercise the normal vault, access checks,
// approvals, wire protocol, terminal ownership and task history end to end.
async function fixture(t,backend,options={},aiIdleMs){
  const directory=await mkdtemp(join(tmpdir(),'dsh-vrp-'));
  const transport=new SSHTransport({backend,aiIdleMs});
  const service=new EnvironmentService({directory,transport,terminalReadyTimeoutMs:500});
  t.after(async()=>{await service.close();await rm(directory,{recursive:true,force:true});});
  const peer=await vrpServer(t,options);
  const {target}=peer;
  const {id,terminalType,address,port,hostKey,identity,credential}=target;
  const node={hostId:id,identityId:identity.id};
  await service.human('host.put',{host:{id,terminalType,address,port,hostKey,name:'Test switch',
    identities:[{id:identity.id,user:identity.user,authMode:'hostPassword',password:credential.password}]}});
  const approvals=[];
  const ctx={chatId:'chat',approve:request=>{approvals.push(request);return true;}};
  const call=(op,args={})=>service.ai(ctx,op,{...node,...args});
  const run=(command,opts)=>call('run',{command,timeout:5,...opts}).then(r=>r.result);
  const state=(task,opts)=>call('terminal_state',{runId:task.runId,...opts}).then(r=>r.result);
  const open=()=>service.human('terminal.open',node);
  const terminal=id=>(op,args={})=>service.human('terminal.'+op,{id,...args});
  const release=()=>service.human('connection.release',{...node,chatId:ctx.chatId});
  return {...peer,service,ctx,approvals,call,run,state,open,terminal,release};
}

function checkCompleted(result){
  assert.equal(result.status,'completed');
  assert.equal(result.completion,'prompt');
  assert.equal(result.exitCode,null);
  assert.equal(result.commandExited,null);
}

test('VRP initial password prompt requires an operator and hides echoed input on handback',
  {timeout:15000},async t=>{
    const secret=randomUUID();
    const {stats,call,terminal,service,approvals,run}=await fixture(t,'node',{
      greeting:'Info: Login challenge\r\nPassword:',
      onCommand(command,stream,events){
        if(command!==secret)return false;
        events.commands.pop(); // Don't retain the fake private reply as a command.
        stream.write(command+'\r\n<SW-1>');
        return true;
      }
    });
    const first=await call('connect');
    assert.equal(first.result.status,'needs_operator');
    assert.equal(first.result.devicePrompt,'password');
    const waiting=await call('terminal_state');
    assert.equal(waiting.result.status,'needs_operator');
    assert.equal(waiting.result.devicePrompt,'password');
    assert.equal(waiting.result.canInput,false);
    const connectionId=first.session.connectionId;
    const shared=terminal(connectionId);
    const view=await shared('attachManaged',{connectionId});
    await assert.rejects(call('interact',{text:'should never go to the switch',enter:true}));
    await assert.rejects(run('display version'),/操作者/);
    assert.deepEqual(stats.commands,[]);
    const {controlToken}=await shared('takeControl',{controlEpoch:view.controlEpoch});
    await shared('input',{controlToken,data:encode(secret+'\r')});
    let live='';
    await until(async()=>{
      const frame=await shared('read',{controlToken});
      live+=decode(frame);
      return frame.terminalState==='ready';
    },'operator login');
    assert.equal(live.includes(secret),false,'the live owner window must not receive private echoes either');
    assert.deepEqual(stats.commands,[],'no auto-initialization while the operator owns the terminal');
    await shared('releaseControl',{controlToken});
    await until(async()=>stats.commands.includes(init) && (await shared('read')).terminalState==='ready','deferred init');
    const connected=await call('connect');
    assert.equal(connected.result.status,'ready');
    assert.equal(connected.session.connectionId,connectionId);
    const result=await run('display version');
    checkCompleted(result);
    const frame=await shared('read');
    assert.equal(decode(frame).includes(secret),false);
    const observations=service.transport.observations.read(connectionId);
    assert.equal(JSON.stringify([first,connected,approvals,service.snapshot(),observations,result]).includes(secret),false);
    assert.match(decode(frame),/VRP V8.0/);
    assert.deepEqual(frame.recentCommands.map(item=>item.command),['display version']);
    assert.deepEqual(stats.commands,[init,'display version']);
    assert.equal(stats.exec,0);
  });

test('polling a read-only VRP viewer does not prevent idle VTY reclamation',
  {timeout:12000},async t=>{
    const {stats,send,service,call,terminal}=await fixture(t,'node',{},900);
    const {session:{connectionId}}=await call('connect');
    const shared=terminal(connectionId);
    await shared('attachManaged',{connectionId});
    let reads=0;
    await until(async()=>{
      if(!service.transport.listAI().length)return true;
      if(reads%10===0)send('\r\nInfo: periodic status\r\n<SW-1>');
      await shared('read');
      reads++;
      return false;
    },'idle session eviction even during observation');
    assert.ok(reads>1);
    await until(()=>stats.active===0,'idle VTY release');
    assert.equal(stats.exec,0);
    assert.deepEqual(stats.commands,[init]);
  });

test('VRP approval cannot deliver a query prepared before an operator changed the device view',
  {timeout:12000},async t=>{
    const {ctx,stats,call,run,terminal,service}=await fixture(t,'node',{
      onCommand(command,stream){
        if(command!=='system-view')return false;
        stream.write('system-view\r\n[*SW-1]');
        return true;
      }
    });
    await service.human('policy.set',{scope:'global',rule:{allowEnabled:false,requireApproval:['display version']}});
    const {session:{connectionId}}=await call('connect');
    const shared=terminal(connectionId);
    const {controlEpoch}=await shared('attachManaged',{connectionId});
    const approval=Promise.withResolvers();
    const requested=Promise.withResolvers();
    ctx.approve=details=>{requested.resolve(details);return approval.promise;};
    const pending=assert.rejects(run('display version'));
    const request=await requested.promise;
    assert.equal(request.view,'<SW-1>');
    const {controlToken}=await shared('takeControl',{controlEpoch});
    await shared('input',{controlToken,data:encode('system-view\r')});
    await until(async()=>(await shared('read',{controlToken})).view==='[*SW-1]','configuration view');
    const released=await shared('releaseControl',{controlToken});
    assert.equal(released.pendingConfiguration,true);
    approval.resolve(true);
    await pending;
    assert.equal((await call('connect')).result.status,'needs_operator');
    await assert.rejects(run('display version'),/用户视图/);
    assert.deepEqual(stats.commands,[init,'system-view']);
    assert.equal(stats.exec,0);
  });

for(const backend of ['node','native']){
  test(backend+' VRP service uses a passive human terminal and a reusable managed shell with no exec',
    {timeout:35000},async t=>{
      const {target,stats,send,disconnect,service,call,run,state,approvals,open,terminal,release}=await fixture(t,backend);
      const manual=await open().catch(error=>{
        if(backend==='native' && ['SSH_PYTHON','SSH_NATIVE_LIBRARY'].includes(error.code))return;
        throw error;
      });
      if(!manual)return t.skip('Native Python and libssh2 unavailable');
      const human=terminal(manual.id);
      assert.equal(manual.terminalType,'vrp');
      await until(async()=>decode(await human('read')).includes('<SW-1>'),'manual prompt');
      assert.equal(stats.inputBytes,0);
      assert.deepEqual(stats.commands,[]);
      await human('resize',{cols:120,rows:48});
      await human('input',{data:encode('display version\r')});
      await until(async()=>decode(await human('read')).includes('VRP V8.0'),'manual response');
      assert.deepEqual(stats.resizes.at(-1),{cols:120,rows:48});
      assert.deepEqual(stats.commands,['display version']);
      await human('close');
      await until(()=>stats.active===0,'manual VTY release');

      const first=await call('connect');
      assert.equal(first.session.terminalType,'vrp');
      assert.equal(first.session.view,'<SW-1>');
      assert.equal(first.session.effectiveUser,target.identity.user);
      assert.equal(first.session.cwd,null);
      assert.equal(first.result.status,'ready');
      assert.equal(first.result.shellPid,null);
      assert.equal(first.result.effectiveUid,null);
      const id=first.session.connectionId;
      const connectAgain=async()=>{
        const again=await call('connect');
        assert.equal(again.session.connectionId,id);
        assert.equal(again.result.alreadyConnected,true);
        assert.equal(stats.shell,2);
      };
      await connectAgain();
      const shared=terminal(id);
      const view=await shared('attachManaged',{connectionId:id});
      assert.equal(view.controlMode,'observe');
      assert.equal((await shared('read')).recentCommands,undefined);
      await assert.rejects(shared('input',{data:encode('\r')}),/只读|接管/);
      assert.deepEqual(stats.commands,['display version',init]);
      const version=await run('display version');
      checkCompleted(version);
      assert.equal(version.output.trim(),'VRP V8.0');
      const paged=await run('display interface brief');
      checkCompleted(paged);
      assert.match(paged.output,/PAGE ONE[\s\S]*PAGE TWO/);
      assert.doesNotMatch(paged.output,/---- More ----|<SW-1>/);
      assert.deepEqual(stats.keys,[' ']);
      const prompt=await run('display clock');
      assert.equal(prompt.status,'running');
      assert.equal(prompt.devicePrompt,'confirm');
      assert.equal(prompt.canKeyboard,false);
      assert.equal(prompt.canInput,false);
      await connectAgain();
      for(const answer of [{text:'Y',enter:true},{inputs:[{text:'Y'},{key:'Enter'}]}]){
        await assert.rejects(call('interact',{runId:prompt.runId,...answer}));
      }
      assert.deepEqual(stats.keys,[' ']);
      const owner=await shared('takeControl',{controlEpoch:view.controlEpoch});
      const {controlToken}=owner;
      assert.equal((await state(prompt)).status,'taken_over');
      await shared('input',{controlToken,data:encode('N\r')});
      await until(async()=>(await shared('read',{controlToken})).terminalState==='ready','prompt after manual reply');
      assert.deepEqual(stats.keys,[' ','N']);
      assert.equal((await shared('releaseControl',{controlToken})).controlMode,'observe');
      checkCompleted(await state(prompt));
      await connectAgain();
      const failed=await run('display device');
      checkCompleted(failed);
      assert.match(failed.output,/Error: Command incomplete/);
      assert.ok(failed.errorHints.length);
      // A VRP session never has a Bash PID. Handback must not leave all
      // subsequent bytes marked private on the observation channel.
      assert.match(decode(await shared('read')),/Error: Command incomplete/);

      const pending=await run('display users',{timeout:0.1});
      assert.equal(pending.reason,'timeout');
      assert.equal(pending.status,'running');
      await connectAgain();
      await assert.rejects(run('display version'),/未空闲|尚未空闲|尚未就绪/);
      await until(()=>stats.commands.at(-1)==='display users','pending query');
      send('user listing\r\n<SW-1>');
      const complete=await state(pending,{cursor:pending.cursor,expect_end_str:'never',timeout:5});
      checkCompleted(complete);
      assert.equal(complete.runId,pending.runId);
      assert.match(complete.output,/user listing/);
      const commands=['display version','display interface brief','display clock','display device','display users'];
      assert.deepEqual(stats.commands,['display version',init,...commands]);
      const frame=await shared('read');
      assert.deepEqual(frame.recentCommands.map(entry=>entry.command),commands);
      const observations=service.transport.observations.read(id);
      assert.deepEqual(observations.items.filter(e=>e.type==='command').map(e=>e.text),commands);
      assert.deepEqual(approvals.map(a=>a.kind),['connect']);
      const grant=service.snapshot().grants[0];
      assert.equal(grant.approvedCommands,0);
      assert.equal(grant.taskScope,null);
      assert.equal(JSON.stringify([first,approvals,frame,service.snapshot()]).includes(target.credential.password),false);
      await shared('close');
      assert.equal(stats.active,1,'closing a viewer must not end the managed shell');

      const interrupted=await run('display users',{timeout:0.1});
      await until(()=>stats.commands.length===commands.length+3,'last command before disconnect');
      disconnect();
      await until(async()=>(await state(interrupted)).status==='unknown','lost command outcome');
      const rebuilt=await call('connect');
      assert.notEqual(rebuilt.session.connectionId,id);
      assert.equal(rebuilt.result.status,'ready');
      assert.deepEqual(stats.commands,['display version',init,...commands,'display users',init]);
      await release();
      await until(()=>stats.active===0 && stats.connections===0,'managed VTY release');
      const expectedBytes=stats.commands.reduce((total,cmd)=>total+Buffer.byteLength(cmd+'\r'),0);
      assert.equal(stats.inputBytes,expectedBytes+Buffer.byteLength(' N\r'),'no hidden key probes');
      assert.equal(stats.shell,3);
      assert.equal(stats.exec,0);
      assert.equal(stats.files,0);
    });
}
