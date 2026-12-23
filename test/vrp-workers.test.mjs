import assert from 'node:assert/strict';
import test from 'node:test';
import {setTimeout as delay} from 'node:timers/promises';
import {SSHTransport} from '../lib/transport.mjs';
import {vrpServer} from './fixtures/vrp-server.mjs';

async function until(predicate){
  for(let i=0;i<200;i++){
    if(predicate())return;
    await delay(15);
  }
  assert.ok(predicate(),'Timed out waiting for the SSH peer');
}

for(const backend of ['node','native']){
  test(backend+' VRP worker opens only one PTY shell and leaves no VTY behind', {timeout:25000},async t=>{
    const transport=new SSHTransport({backend});
    const {target,stats,disconnect}=await vrpServer(t);
    const workers=[];
    const open=()=>{
      const worker=transport.createWorker(bytes=>{worker.output+=bytes.toString();},()=>{});
      worker.output='';
      workers.push(worker);
      return worker;
    };
    t.after(()=>{for(const worker of workers)worker.stop();transport.shutdown();});
    const probe=await transport.probeHostKey(target).catch(error=>{
      if(backend==='native' && ['SSH_PYTHON','SSH_NATIVE_LIBRARY'].includes(error.code))return;
      throw error;
    });
    if(!probe)return t.skip('Native Python and libssh2 unavailable');
    assert.equal(probe.fingerprint,target.hostKey);
    const endpoint=({address,port,hostKey,identity,credential})=>({address,port,hostKey,user:identity.user,credential});
    const body={terminalType:'vrp',human:true,cols:90,rows:24,target:endpoint(target)};
    const badPin=open();
    await assert.rejects(badPin.call('connect',{...body,target:{...body.target,hostKey:'SHA256:wrong'}}),
      {code:'HOST_KEY_MISMATCH',fingerprint:target.hostKey});
    badPin.stop();
    assert.equal(stats.password,0);
    assert.equal(stats.session,0);

    for(const managed of [false,true]){
      const worker=open();
      // Even an accidentally retained legacy startup must not cause an exec.
      const request=managed?{...body,managed,startup:'legacy-startup'}:body;
      assert.deepEqual(await worker.call('connect',request),{connected:true,guarded:false});
      await until(()=>worker.output.endsWith('<SW-1>'));
      assert.equal(stats.active,1);
      assert.equal(stats.term,'xterm-256color');
      const data=Buffer.from('display version\r').toString('base64');
      for(const op of ['switch.begin','switch.password','terminal.pastePassword','files']){
        await assert.rejects(worker.call(op,{data,action:'list',payload:{path:'.'}}),/不支持/);
      }
      assert.equal(await worker.call('run.input',{action:'drainOwner'}),null);
      await assert.rejects(worker.call('run.input',{action:'reply',data}),/不支持/);
      await worker.call('resize',{cols:120,rows:48});
      await worker.call('input',{data});
      await until(()=>worker.output.includes('VRP V8.0'));
      assert.deepEqual(stats.resizes.at(-1),{cols:120,rows:48});
      if(managed)disconnect();
      else worker.stop();
      await until(()=>worker.closed && stats.active===0 && stats.connections===0);
    }
    assert.deepEqual(stats.commands,['display version','display version']);
    assert.equal(stats.inputBytes,2*Buffer.byteLength('display version\r'));
    assert.equal(stats.shell,2);
    assert.equal(stats.pty,2);
    assert.equal(stats.session,2);
    assert.equal(stats.password,2);
    assert.equal(stats.exec,0);
    assert.equal(stats.files,0);

    for(const options of [{rejectShell:true},{rejectPty:true}]){
      const refused=await vrpServer(t,options);
      const worker=open();
      await assert.rejects(worker.call('connect',{...body,target:endpoint(refused.target)}),error=>{
        assert.match(error.message,/网络设备|VRP/);
        assert.doesNotMatch(error.message,/交互终端权限/);
        return true;
      });
      await until(()=>worker.closed && refused.stats.connections===0);
      assert.equal(refused.stats.exec,0);
      assert.equal(refused.stats.active,0);
    }
  });
}
