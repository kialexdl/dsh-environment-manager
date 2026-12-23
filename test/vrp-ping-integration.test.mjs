import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';
import {vrpServer} from './fixtures/vrp-server.mjs';

const init='screen-length 0 temporary';
const ping='ping -a 192.0.2.1 -vpn-instance Prod_A -c 3 -s 1400 -t 1500 192.0.2.2';
const trace='tracert -a 192.0.2.1 -vpn-instance Prod_A -m 12 -q 2 -w 1500 192.0.2.2';
const probes=[
  {request:'  PING  -a  192.0.2.1 -vpn-instance  Prod_A -c 3  -s 1400 -t 1500 192.0.2.2 ',command:ping,
    output:'3 packet(s) transmitted, 3 packet(s) received'},
  {request:' TRACERT  -a 192.0.2.1 -vpn-instance  Prod_A -m 12 -q 2  -w 1500 192.0.2.2 ',command:trace,
    output:'1  192.0.2.2  1 ms  1 ms'}
];

for(const backend of ['node','native'])test(backend+' VRP diagnostic defaults, independent review and enforced rules agree with wire and audit',
  {timeout:25000},async t=>{
    const directory=await mkdtemp(join(tmpdir(),'vrp-diagnostics-'));
    await writeFile(join(directory,'approval-exemptions.sudoers'),'ALL\n');
    const transport=new SSHTransport({backend});
    const service=new EnvironmentService({directory,transport,approvalTimeoutMs:5000});
    t.after(async()=>{await service.close();await rm(directory,{recursive:true,force:true});});
    const {target,stats}=await vrpServer(t,{onCommand(line,stream){
      const probe=probes.find(p=>p.command===line);
      if(!probe)return false;
      stream.write(line+'\r\n'+probe.output+'\r\n<SW-1>');
      return true;
    }});
    const {id,terminalType,address,port,hostKey,identity,credential}=target;
    const key={hostId:id,identityId:identity.id};
    await service.human('host.put',{host:{id,terminalType,address,port,hostKey,name:'switch',
      identities:[{id:identity.id,user:identity.user,authMode:'hostPassword',password:credential.password}]}});
    const approvals=[],reviews=[];
    let allowConnection=false,permit=false,risk='low';
    const ctx={chatId:'chat',
      approve:details=>{approvals.push(details);return details.kind==='connect'?allowConnection:permit;},
      reviewRisk:details=>{
        reviews.push(details.command);
        if(risk==='failed')throw new Error('review unavailable');
        return {level:risk,reason:'test'};
      }};
    const call=(op,args={})=>service.ai(ctx,op,{...key,...args});
    const run=command=>call('run',{command,timeout:5}).then(r=>r.result);
    const policy=(scope,rule)=>service.human('policy.set',{scope,rule:{allowEnabled:false,...rule}});

    for(const {request,command} of probes){
      const preview=await call('policy',{command:request});
      const owner=await service.human('policy.check',{...key,command:request});
      for(const decision of [preview,owner]){
        assert.equal(decision.allowed,true,decision.reason);
        assert.equal(decision.command,command);
        assert.equal(decision.category,'diagnostic');
        assert.equal(decision.approval.required,false);
        assert.equal(decision.approval.autoApproveDiagnostic,true);
        assert.ok(!decision.approval.autoApproveDisplay);
      }
      assert.equal(owner.exemption.canRemember,false);
    }
    for(const line of ['ping -c 6 192.0.2.2','ping -a invalid 192.0.2.2','tracert -a invalid 192.0.2.2',
        'tracert -q 0 192.0.2.2','tracert 192.0.2.2 192.0.2.3','tracert 192.0.2.2\nreboot']){
      assert.equal((await call('policy',{command:line})).allowed,false,line);
      await assert.rejects(run(line));
    }
    assert.deepEqual(approvals,[]);
    await assert.rejects(run(trace));
    assert.deepEqual(approvals.map(a=>a.kind),['connect']);
    assert.equal(stats.session,0);
    assert.equal(stats.inputBytes,0);
    allowConnection=true;
    const connection=await call('connect').catch(error=>{
      if(backend==='native' && ['SSH_PYTHON','SSH_NATIVE_LIBRARY'].includes(error.code))return;
      throw error;
    });
    if(!connection)return t.skip('Native Python and libssh2 unavailable');
    const {connectionId}=connection.session;
    await service.human('terminal.attachManaged',{connectionId});
    assert.equal((await run('display version')).status,'completed');
    const checkProbes=async()=>{
      for(const {request,output} of probes){
        const result=await run(request);
        assert.equal(result.status,'completed');
        assert.equal(result.output.trim(),output);
      }
    };
    await checkProbes();
    assert.deepEqual(reviews,[]);
    await policy('global',{aiReviewEnabled:true});
    await checkProbes();
    assert.deepEqual(reviews,[ping,trace]);
    assert.deepEqual(approvals.map(a=>a.kind),['connect','connect']);
    assert.deepEqual(stats.commands,[init,'display version',ping,trace,ping,trace]);

    // An explicit user instruction cannot override risk or mandatory review.
    ctx.consumeUserCommand=()=>true;
    risk='high';
    permit=true;
    assert.equal((await run(ping)).status,'completed');
    permit=false;
    await assert.rejects(run(ping));
    assert.equal(approvals.at(-1).riskReview.level,'high');
    for(risk of ['unknown','failed']){
      await assert.rejects(run(trace));
      assert.equal(approvals.at(-1).riskReview.level,'unknown');
    }
    risk='low';
    const rules=['ping 192.0.2.2','tracert 192.0.2.2'];
    await policy('host:'+id,{requireApproval:rules});
    for(const {request} of probes){
      const decision=await call('policy',{command:request});
      assert.equal(decision.approval.required,true);
      assert.ok(!decision.approval.autoApproveDiagnostic);
      await assert.rejects(run(request));
      assert.match(approvals.at(-1).approvalReason,/强制审批/);
    }
    await policy('host:'+id,{deny:rules,requireApproval:[]});
    for(const {request} of probes){
      const decision=await call('policy',{command:request});
      assert.equal(decision.allowed,false);
      assert.ok(!decision.approval?.autoApproveDiagnostic);
      const owner=await service.human('policy.check',{...key,command:request});
      assert.equal(owner.allowed,false);
      assert.ok(!owner.approval.autoApproveDiagnostic);
      await assert.rejects(run(request),/黑名单/);
    }
    assert.deepEqual(reviews,[ping,trace,ping,ping,trace,trace]);
    assert.deepEqual(approvals.slice(2).map(a=>a.command),[ping,ping,trace,trace,ping,trace]);
    assert.ok(approvals.slice(2).every(a=>a.kind==='run' && !a.allowSessionRemember && !a.scopeOffer));

    const sent=['display version',ping,trace,ping,trace,ping];
    const frame=await service.human('terminal.read',{id:connectionId});
    assert.deepEqual(frame.recentCommands.map(c=>c.command),sent);
    const {audit,grants,pending}=service.snapshot();
    assert.equal(grants[0].approvedCommands,0);
    assert.equal(grants[0].taskScope,null);
    assert.deepEqual(pending,[]);
    const completed=audit.filter(a=>a.event==='对话调用完成' && a.details.terminalType==='vrp').reverse().map(a=>a.details);
    assert.deepEqual(completed.map(a=>a.command),sent);
    assert.deepEqual(completed.map(a=>!!a.autoApprovedDiagnostic),[false,true,true,true,true,false]);
    assert.deepEqual(completed.map(a=>!!a.autoApprovedDisplay),[true,false,false,false,false,false]);
    assert.ok(completed.every(a=>!a.reusedApproval && !a.scoped));
    assert.deepEqual(stats.commands,[init,...sent]);
    assert.equal(stats.inputBytes,stats.commands.reduce((n,s)=>n+Buffer.byteLength(s+'\r'),0));
    assert.equal(stats.exec,0);
  });
