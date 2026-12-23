// A loopback SSH peer. The password and server key exist for one test only.
// No incoming command ever reaches the local shell.
import {createHash,randomUUID} from 'node:crypto';
import {once} from 'node:events';
import ssh2 from '../../vendor/ssh2.cjs';
import {testEd25519Key} from './ssh-key.mjs';

export async function vrpServer(t,options={}) {
  const pair=testEd25519Key();
  const password=randomUUID(), user='operator';
  const prompt=options.prompt??'<SW-1>';
  const greeting=options.greeting??'Info: The max number of VTY users is 5.\r\n'+prompt;
  const stats={connections:0,active:0,exec:0,shell:0,session:0,pty:0,password:0,files:0,
    inputBytes:0,commands:[],keys:[],resizes:[]};
  const clients=new Set();
  let latest;
  const server=new ssh2.Server({hostKeys:[pair.private]},client=>{
    clients.add(client);stats.connections++;
    client.on('error',()=>{});
    client.on('close',()=>{clients.delete(client);stats.connections--;});
    client.on('authentication',auth=>{
      if(auth.method==='password')stats.password++;
      if(auth.method==='password' && auth.username===user && auth.password===password)auth.accept();
      else auth.reject(['password']);
    });
    client.on('ready',()=>client.on('session',accept=>{
      const session=accept();
      stats.session++;
      let pty=false;
      session.on('exec',(_accept,reject)=>{
        stats.exec++;
        reject?.();
        client.end(); // These switches drop the entire connection on exec.
      });
      session.on('subsystem',(_accept,reject)=>{stats.files++;reject?.();});
      session.on('sftp',(_accept,reject)=>{stats.files++;reject?.();});
      session.on('pty',(ok,reject,info)=>{
        if(options.rejectPty)return reject?.();
        stats.pty++;
        stats.term=info.term;
        pty=true;
        ok?.();
      });
      session.on('window-change',(ok,_reject,{cols,rows})=>{
        stats.resizes.push({cols,rows});
        ok?.();
      });
      session.on('shell',(ok,reject)=>{
        if(!pty || options.rejectShell || stats.active>=5)return reject?.();
        const stream=ok();
        latest={client,stream};
        stats.shell++;stats.active++;
        let open=true;
        const release=()=>{if(open){open=false;stats.active--;}};
        stream.on('error',()=>{});
        stream.once('close',release);
        client.once('close',release);
        stream.write(greeting);
        let line='',more=false,confirm=false;
        stream.setEncoding('utf8');
        stream.on('data',data=>{
          stats.inputBytes+=Buffer.byteLength(data);
          for(const ch of data){
            if(more){
              stats.keys.push(ch);
              if(ch===' ' || ch==='q'){
                more=false;
                stream.write('\r\x1b[2K'+(ch===' '?'PAGE TWO\r\n':'')+prompt);
              }
              continue;
            }
            if(ch!=='\r'){
              if(ch!=='\n')line+=ch;
              continue;
            }
            const command=line;line='';
            if(confirm){
              stats.keys.push(command);
              confirm=false;
              stream.write('\r\n'+prompt);
              continue;
            }
            stats.commands.push(command);
            if(options.onCommand?.(command,stream,stats))continue;
            stream.write(command+'\r\n');
            switch(command){
              case 'display version': stream.write('VRP V8.0\r\n'+prompt);break;
              case 'display interface brief': more=true;stream.write('PAGE ONE\r\n---- More ----');break;
              case 'display clock': confirm=true;stream.write('Continue? [Y/N]:');break;
              case 'display device': stream.write('Error: Command incomplete.\r\n'+prompt);break;
              case 'display users': break;
              default: stream.write(prompt);
            }
          }
        });
      });
    }));
  });
  const address='127.0.0.1';
  server.listen(0,address);
  await once(server,'listening');
  t.after(async()=>{
    for(const client of clients)client.end();
    await new Promise(resolve=>server.close(resolve));
  });
  const pub=ssh2.utils.parseKey(pair.private).getPublicSSH();
  const hostKey='SHA256:'+createHash('sha256').update(pub).digest('base64').replace(/=+$/,'');
  const target={id:'vrp',terminalType:'vrp',address,port:server.address().port,hostKey,
    identity:{id:'login',user,credentialId:'credential'},
    credential:{id:'credential',type:'password',password,revision:1}};
  return {target,stats,send:text=>latest.stream.write(text),disconnect:()=>latest.client.end()};
}
