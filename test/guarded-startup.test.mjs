import assert from 'node:assert/strict';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir,userInfo} from 'node:os';
import {join} from 'node:path';
import {setTimeout as pause} from 'node:timers/promises';
import test from 'node:test';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';
import {localEndpoint} from './fixtures/loopback-shell.mjs';

for(const backend of ['node','native']){
  test(backend+' preserves the verified terminal through SSH rc banners and exposes the real SSH_TTY',
    {skip:process.platform!=='linux',timeout:25000},async t=>{
      const dir=await mkdtemp(join(tmpdir(),'dsh-login-profile-'));
      const user=userInfo().username;
      // Some bastion/site profiles distinguish a true interactive login by SSH_TTY.
      await writeFile(join(dir,'.bashrc'),'if [[ ! -t 0 || "${SSH_TTY-}" != "$(tty)" ]]; then exit 93; fi\n');
      // Deliberately include a protocol-looking line and omit the final newline.
      const remote=await localEndpoint(dir,user,false,'["available",true]\nSite login notice: shell follows');
      const service=new EnvironmentService({directory:join(dir,'state'),transport:new SSHTransport({backend})});
      t.after(async()=>{await service.close();await remote.close();await rm(dir,{recursive:true,force:true});});
      const hostId='test',identityId='login',chatId='chat';
      await service.human('host.put',{host:{...remote.host,id:hostId,name:hostId}});
      await service.human('access.mode',{hostId,mode:'all'});

      const shell=await service.human('terminal.open',{hostId,identityId,cols:86,rows:27});
      const command='test "$SSH_TTY" = "$(tty)" && printf "matched-%s:%s\\n" terminal "$(stty size)"';
      await service.human('terminal.input',{id:shell.id,data:Buffer.from(command+'\r').toString('base64')});
      let screen='',offset=0;
      for(let i=0;i<150 && !screen.includes('matched-terminal:27 86');i++){
        const page=await service.human('terminal.read',{id:shell.id,offset});
        screen+=Buffer.from(page.data,'base64').toString();
        offset=page.cursor;
        await pause(15);
      }
      assert.match(screen,/matched-terminal:27 86/);
      const worker=service.transport.human(shell.id).worker;
      const foreground=await worker.call('switch.foreground',{});
      assert.equal(foreground?.effectiveUser,user);
      assert.ok(foreground.shellPid>0);
      await assert.rejects(worker.call('terminal.pastePassword',{password:'fixture-never-pasted'}),/密码/);
      const clean=await service.human('terminal.read',{id:shell.id});
      assert.ok(!Buffer.from(clean.data,'base64').includes('fixture-never-pasted'));


      const response=await service.ai({chatId,approve:async req=>{
        assert.equal(req.command,command);return true;
      }},'run',{hostId,identityId,command});
      assert.equal(response.result.exitCode,0);
      assert.match(response.result.stdout,/matched-terminal:\d+ \d+/);
      assert.deepEqual(remote.events,{logins:2,shells:2},'each login retained its guard without starting a fallback shell');
    });
}
