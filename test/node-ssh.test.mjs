import test from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {spawn} from 'node:child_process';
import {guardProgram} from '../lib/guarded-terminal.mjs';
import {randomUUID} from 'node:crypto';
import ssh2 from '../vendor/ssh2.cjs';
import {testEd25519Key} from './fixtures/ssh-key.mjs';
import {SSHTransport} from '../lib/transport.mjs';

test('encrypted-key login, changed pins and independently reused managed connections', {timeout:30000}, async t=>{
  const passphrase=randomUUID();
  const key=testEd25519Key({cipher:'aes256-ctr',passphrase});
  const allowed=ssh2.utils.parseKey(key.public);
  const transport=new SSHTransport({backend:'node',python:'no-such-test-runtime'});
  const servers=[];
  t.after(async()=>{
    transport.shutdown();
    for (const server of servers) await new Promise(ok=>server.close(ok));
  });

  async function host(id) {
    const hostKey=testEd25519Key();
    const counts={attempts:0,logins:0};
    const server=new ssh2.Server({hostKeys:[hostKey.private]},client=>{
      client.on('error',()=>{});
      client.on('authentication',auth=>{
        counts.attempts++;
        if (auth.method!=='publickey' || auth.username!=='test' ||
            !auth.key.data.equals(allowed.getPublicSSH()) ||
            (auth.signature && allowed.verify(auth.blob,auth.signature,auth.hashAlgo)!==true)) {
          auth.reject(['publickey']);
          return;
        }
        if (auth.signature) counts.logins++;
        auth.accept();
      });
      client.on('ready',()=>client.on('session',accept=>accept().on('exec',(accept,reject,request)=>{
        // Only the package's pinned Python PTY bootstrap is a valid exec request.
        const prefix=guardProgram('',80,24).command.replace(/ \d+ [a-f0-9]{64}$/,' ');
        if(!request.command.startsWith(prefix)||!/^\d+ [a-f0-9]{64}$/.test(request.command.slice(prefix.length))){reject();return;}
        const stream=accept();
        const fixture=spawn('/bin/sh',['-c',request.command],{env:{...process.env,DSH_TEST_NODE:id}});
        stream.pipe(fixture.stdin);fixture.stdin.on('error',()=>{});
        fixture.stdout.pipe(stream,{end:false});fixture.stderr.resume();
        stream.on('close',()=>fixture.kill());
        fixture.on('close',code=>{if(stream.writable){stream.exit(code??1);stream.end();}});
      })));
    });
    server.listen(0,'127.0.0.1');
    await once(server,'listening');
    servers.push(server);
    const endpoint={address:'127.0.0.1',port:server.address().port};
    const observed=await transport.probeHostKey(endpoint);
    return {counts,target:{id,...endpoint,hostKey:observed.fingerprint,
      identity:{id:'ops',user:'test',credentialId:'key'},
      credential:{id:'key',type:'key',privateKey:key.private,passphrase,revision:1}}};
  }
  const a=await host('first'), b=await host('second');
  const run=async target=>{
    const row=await transport.sharedTerminal(target,'same-chat',()=>{});
    return transport.runShared(row.id,'echo "$DSH_TEST_NODE"',{verify:()=>{}});
  };
  await assert.rejects(run({...b.target,hostKey:a.target.hostKey}),{code:'HOST_KEY_MISMATCH',fingerprint:b.target.hostKey});
  assert.equal(b.counts.attempts,0);
  const first=await run(a.target), second=await run(b.target), again=await run(a.target);
  assert.deepEqual([first.stdout,second.stdout,again.stdout],['first\n','second\n','first\n']);
  assert.notEqual(first.connectionId,second.connectionId);
  assert.equal(first.connectionId,again.connectionId);
  assert.equal(again.reused,true);
  assert.deepEqual([a.counts.logins,b.counts.logins],[1,1]);

});
