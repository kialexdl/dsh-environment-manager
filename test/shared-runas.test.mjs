import {spawnSync} from 'node:child_process';
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {EnvironmentService} from '../lib/service.mjs';


const target={hostId:'a',identityId:'login'};
const pin='SHA256:'+'A'.repeat(43);

async function fixture(t){
  const directory=await mkdtemp(join(tmpdir(),'shared-runas-'));
  const transport={
    row:{id:'one',...target,shared:true,user:'operator',effectiveUser:'operator',effectiveUid:1001,identityEpoch:1,inputEpoch:0,state:'open'},
    steps:[],listAI(){return [this.row];},listHuman(){return [this.row];},shutdown(){},invalidate(){},release(){},
    sharedTerminal(_t,_chat,verify){verify();return {...this.row};},getShared(){return {...this.row};},
    openElevation(id,_endpoint,profile,_size,{verify}={}){
      verify?.();this.steps.push({id,command:profile.command});this.row.inputEpoch++;
      this.row.effectiveUser='root';this.row.effectiveUid=0;this.row.identityEpoch++;
      return {terminal:{...this.row},ticket:'private'};
    },
    verifyRootReady(){return this.row.effectiveUser==='root' && this.row.effectiveUid===0;},
    elevationResult(){return {effectiveUid:this.row.effectiveUid,effectiveUser:this.row.effectiveUser};},
    withControl(id,token,action){
      assert.equal(id,this.row.id);
      if(token!=='owner-ticket')throw new Error('只读窗口');
      return action(this.row);
    },
    sendElevation(id,ticket,_rev,getPassword){assert.equal(ticket,'private');assert.equal(getPassword(),'login-only');return {id,sent:true};},
    runShared(id,command,{expectedUser,identityEpoch,inputEpoch,verify}){
      verify();assert.equal(expectedUser,this.row.effectiveUser);assert.equal(identityEpoch,this.row.identityEpoch);assert.equal(inputEpoch,this.row.inputEpoch);
      this.steps.push({id,command});this.row.inputEpoch++;
      if(command==='exit'){this.row.effectiveUser='operator';this.row.effectiveUid=1001;this.row.identityEpoch++;}
      const marker=command.match(/DSH_USER_[0-9a-f]{40}/)?.[0];
      return {effectiveUser:this.row.effectiveUser,stdout:marker&&!this.hideProof?marker+':65534\nanswer\n':'plain',exitCode:0};
    }
  };
  const service=new EnvironmentService({directory,transport,approvalTimeoutMs:2000});
  t.after(async()=>{await service.close();await rm(directory,{recursive:true,force:true});});
  await service.human('host.put',{host:{id:'a',name:'a',address:'192.0.2.2',envId:'default',hostKey:pin,
    identities:[{id:'login',user:'operator',authMode:'hostPassword',password:'login-only'}],
    elevation:{user:'root',command:'sudo su',password:'root-only'}}});
  await service.human('access.mode',{hostId:'a',mode:'all'});
  return {service,transport};
}
test('a configured switch is literal in the same terminal; turn-level approval never discloses the stored password',async t=>{
  const {service:s,transport:tx}=await fixture(t);
  const approvals=[];
  const ctx={chatId:'chat',approve:details=>{approvals.push(details);return true;}};
  await assert.rejects(s.ai(ctx,'run',{...target,command:'sudo su'}),/env_switch_root/);
  const elevated=await s.ai(ctx,'switch_root',target);
  const again=await s.ai(ctx,'switch_root',target);
  assert.equal(again.result.alreadyRoot,true);
  assert.equal(tx.steps.length,2);
  assert.deepEqual(tx.steps[0],{id:'one',command:'sudo su'});
  assert.equal(tx.steps[1].id,'one');
  assert.match(tx.steps[1].command,/TMOUT=0/);
  assert.equal(elevated.result.tmoutDisabled,true);
  assert.equal(elevated.user,'root');
  const next=await s.ai(ctx,'run',{...target,command:'pwd'});
  assert.equal(next.user,'root');assert.equal(approvals[1].expectedUser,'root');
  assert.deepEqual(approvals.map(p=>p.kind),['elevate','run']);
  tx.row.effectiveUser='operator';
  await assert.rejects(s.human('terminal.elevate.send',{id:'one',ticket:'private'}),/只读窗口/);
  await s.human('terminal.elevate.send',{id:'one',ticket:'private',controlToken:'owner-ticket'});
  assert.doesNotMatch(JSON.stringify([next,elevated,approvals,s.snapshot()]),/login-only|root-only/);
});
test('obsolete runAs and elevate arguments cannot execute a command under the wrong account',async t=>{
  const {service,transport}=await fixture(t),ctx={chatId:'chat',approve:()=>true};
  for(const runAs of ['',null,'nobody','root','operator']){
    await assert.rejects(service.ai(ctx,'run',{...target,command:'id -u',runAs}),/runAs 已移除/);
  }
  await assert.rejects(service.ai(ctx,'elevate',target),/env_switch_root/);
  assert.deepEqual(transport.steps,[]);
});

test('new root shell resets idle timeout only in that shell and reports readonly policy',
  {skip:spawnSync('bash',['--version']).status!==0},async t=>{
    for(const locked of [false,true]){
      const {service,transport}=await fixture(t);
      const run=transport.runShared.bind(transport);
      transport.runShared=(id,command,options)=>{
        const result=run(id,command,options);
        const child=spawnSync('bash',['--noprofile','--norc','-c',
          'TMOUT=45; ( '+(locked?'readonly TMOUT; ':'')+command+
          '; printf "%s %s " "$?" "$TMOUT" ); printf "%s" "$TMOUT"'],{encoding:'utf8'});
        result.stdout=child.stdout;
        result.exitCode=Number(child.stdout.split(' ')[0]);
        transport.proof=child.stdout;
        return result;
      };
      const answer=await service.ai({chatId:'test',approve:()=>true},'switch_root',target);
      assert.equal(transport.proof,locked?'1 45 45':'0 0 45');
      assert.equal(answer.result.tmoutDisabled,!locked);
      if(locked)assert.match(answer.result.warning,/只读/);
      assert.equal(answer.user,'root');
    }
  });

test('no timeout command when the verified foreground identity is not root',async t=>{
  const {service,transport}=await fixture(t);
  transport.elevationResult=()=>({effectiveUid:1001,effectiveUser:'operator'});
  await assert.rejects(service.ai({chatId:'test',approve:()=>true},'switch_root',target),/无法确认/);
  assert.deepEqual(transport.steps,[{id:'one',command:'sudo su'}]);
});
