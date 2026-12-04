import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {SSHTransport} from '../lib/transport.mjs';

test('in-place switch uses exact configured input, one private password ticket, and verified identity',async()=>{
  const transport=new SSHTransport({backend:'node'});
  const result={id:'i',hostId:'a',state:'open',version:JSON.stringify(['a','x',22,'pin','u','alice','c',1]),
    worker:{call:async(op)=>op==='switch.state'?{guarded:true,canSend:true}:op==='switch.identity'?{effectiveUser:'root',effectiveUid:0}:{sent:true},stop(){}},
    sharedShell:{private:false,effectiveUser:'alice',prepareOrdinarySwitch:async()=>{},beginSwitch:async function(command){
      this.command=command;this.private=true;
    },installAtConfirmedPrompt:async function(){this.private=false;this.effectiveUser='root';this.uid=0;this.shellPid=4321;},snapshot:()=>({})}};
  transport.humans.set('i',result);
  const target={id:'a',address:'x',port:22,hostKey:'pin',identity:{id:'u',user:'alice'},credential:{id:'c',revision:1}};
  const profile={user:'root',command:'sudo su',startupMode:'literal',hasPassword:true,revision:'r'};
  try{
    const begin=await transport.openElevation('i',target,profile);
    assert.equal(begin.terminal.id,'i');
    assert.equal(result.sharedShell.command,'sudo su');
    assert.equal(transport.humans.size,1);
    let decrypted=0;
    const secret=()=>{decrypted++;return 'disposable-password';};
    for(const [token,rev] of [['other','r'],[begin.ticket,'other']])
      await assert.rejects(transport.sendElevation('i',token,rev,secret));
    assert.equal(decrypted,0);
    await transport.sendElevation('i',begin.ticket,'r',secret);
    await assert.rejects(transport.sendElevation('i',begin.ticket,'r',secret));
    assert.equal(decrypted,1);
    const waiting=transport.elevationResult('i');
    await transport.confirmElevation('i');
    await transport.updateElevation(result,{effectiveUser:'root',effectiveUid:0,shellPid:4321});
    assert.deepEqual(await waiting,{effectiveUser:'root',effectiveUid:0});
    transport.updateElevation(result,{effectiveUser:'alice',effectiveUid:1142});
    assert.equal(transport.elevationState(result),null);
  }finally{transport.shutdown();}
});

test('Linux guard checks foreground authenticator, echo mode, matching sudo caller prompt and control state',t=>{
  if(process.platform!=='linux')return t.skip('Linux kernel PTY properties required');
  const fixture=fileURLToPath(new URL('./fixtures/elevation_conditions.py',import.meta.url));
  const run=spawnSync('python3',['-IB',fixture],{encoding:'utf8'});
  if(run.error?.code==='ENOENT')return t.skip('Python 3 unavailable');
  assert.equal(run.status,0,run.stderr);
});
