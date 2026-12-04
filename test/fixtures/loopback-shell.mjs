import {spawn} from 'node:child_process';
import {createHash,randomUUID} from 'node:crypto';
import {once} from 'node:events';
import {readFile} from 'node:fs/promises';
import {join} from 'node:path';
import ssh2 from '../../vendor/ssh2.cjs';
import {testEd25519Key} from './ssh-key.mjs';

// A disposable local server drives an actual Bash process, a kernel PTY and the
// production SSH clients. No model, saved key, machine inventory or network host
// outside the loopback interface is involved.
export async function localEndpoint(directory, user, namespaceRoot=false, execBanner='') {
  const pair=testEd25519Key();
  const password=randomUUID();
  const bootstrap=await readFile(new URL('../../lib/pty_bootstrap.py',import.meta.url),'utf8');
  const quote=value=>`'${value.replaceAll("'",`'"'"'`)}'`;
  const guardPrefix='exec /usr/bin/python3 -I -S -u -c '+quote(bootstrap)+' ';
  const clients=new Set(), children=new Set();
  const events={logins:0,shells:0};
  const server=new ssh2.Server({hostKeys:[pair.private]},client=>{
    clients.add(client);
    client.on('close',()=>clients.delete(client));
    client.on('error',()=>{});
    client.on('authentication',auth=>{
      if(auth.method!=='password' || auth.username!==user || auth.password!==password) return auth.reject(['password']);
      events.logins++;
      auth.accept();
    });
    client.on('ready',()=>client.on('session',accept=>{
      const session=accept();
      let pty=false;
      session.on('pty',ok=>{pty=true;ok?.();});
      session.on('exec',(ok,reject,{command})=>{
        const guarded=command.startsWith(guardPrefix) && /^\d+ [a-f0-9]{64}$/.test(command.slice(guardPrefix.length));
        if(!guarded && !(pty && command.startsWith('exec bash --rcfile ')))return reject();
        const channel=ok();
        if(guarded && execBanner)channel.write(execBanner);
        events.shells++;
        const helper=guarded?'/bin/sh':'/usr/bin/script';
        const args=guarded?['-c',command]:['-qe','-c',command,'/dev/null'];
        if(namespaceRoot)args.unshift('--user','--mount','--map-root-user','/bin/sh',join(directory,'start-target-test'),helper);
        const child=spawn(namespaceRoot?'/usr/bin/unshare':helper,args,{
          cwd:directory,
          // A stopped shell can flush history after the SSH client closes.
          // The fixture has no history consumer and removes its login directory on close.
          env:{HOME:directory,HISTFILE:'/dev/null',PATH:directory+':'+process.env.PATH,TERM:'xterm-256color',LANG:'C',USER:user,LOGNAME:user,SHELL:'/bin/bash'},
          stdio:['pipe','pipe','pipe']
        });
        children.add(child);
        child.stdout.pipe(channel,{end:false});
        child.stderr.pipe(channel.stderr,{end:false});
        child.stdin.on('error',()=>{});
        channel.on('data',chunk=>{if(!child.stdin.destroyed)child.stdin.write(chunk);});
        channel.on('error',()=>{});
        channel.once('close',()=>child.kill());
        child.once('close',code=>{children.delete(child);if(!channel.destroyed){channel.exit(code??1);channel.end();}});
      });
    }));
  });
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  const fingerprint=createHash('sha256').update(ssh2.utils.parseKey(pair.private).getPublicSSH()).digest('base64').replace(/=+$/,'');
  return {events,host:{address:'127.0.0.1',port:server.address().port,hostKey:'SHA256:'+fingerprint,
    identities:[{id:'login',user,authMode:'hostPassword',password}]},async close(){
      for(const client of clients)client.end();
      for(const child of children)child.kill();
      await new Promise(resolve=>server.close(resolve));
    }};
}

