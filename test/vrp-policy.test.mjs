import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';
import {classifyVrp,vrpCommandPolicy} from '../lib/vrp-policy.mjs';
import {vrpServer} from './fixtures/vrp-server.mjs';

test('VRP parses the entire line, limits diagnostics and never interprets read prefixes as unrestricted',()=>{
  for(const command of ['display version','display interface brief','display interface 100GE1/0/2',
      'display ip routing-table 10.0.0.1','display arp all','display vlan 4094','display lldp neighbor brief',
      'display mac-address','display bgp peer','dir','display eth-trunk 3'])
    assert.equal(classifyVrp(command).category,'query',command);
  for(const command of ['ping -c 3 192.0.2.1','tracert 192.0.2.1','ping 192.0.2.1'])
    assert.equal(classifyVrp(command).category,'diagnostic');
  for(const command of ['display version\n','display version\r','display version\nreset','display clock\x03',
      'display clock\u2028','display vers\u200bion','display clock | save tmp','display version > tmp',
      'dis ver','dir /all','displayx version','display | count','display *',
      'display interface brief;reset','display version?',
      'system-view','shutdown','undo shutdown','reboot','commit','save','reset','ping -c 20 192.0.2.1',
      'ping -s 65535 192.0.2.1','tracert bad','display clock && display users'])
    assert.equal(classifyVrp(command).allowed,false,JSON.stringify(command));
});

test('only current configuration requests unredacted output with display approval by default',()=>{
  const full='display current-configuration';
  for(const [source,expected] of [[' DISPLAY  CURRENT-CONFIGURATION ',full],
      [full+' INTERFACE  25GE 1/0/1',full+' interface 25GE 1/0/1'],
      [full+' interface Vlanif100',full+' interface Vlanif100']]){
    const policy=classifyVrp(source);
    assert.equal(policy.category,'configuration');
    assert.equal(policy.command,expected);
    assert.equal(policy.rawConfiguration,true);
    assert.equal(policy.redacted,false);
    assert.match(policy.reason,/原文/);
    assert.match(policy.reason,/默认免逐条审批/);
  }
  for(const command of [full+' | include vlan',full+'|count',full+' | exclude aaa',full+' interface all',
      full+' configuration bgp',full+' interface 25GE1/0/1 | begin test',
      'display cur | include vlan','display current-config | in Name_X']){
    const result=classifyVrp(command);
    assert.equal(result.category,'configuration',command);
    assert.equal(result.rawConfiguration,true,command);
    assert.equal(result.redacted,false,command);
    assert.deepEqual(classifyVrp(result.command),result);
  }
  for(const command of [full+'-other','display cu','display saved-configuration','display configuration commit list','display this']){
    const result=classifyVrp(command);
    assert.equal(result.category,'configuration',command);
    assert.equal(result.redacted,true,command);
    assert.ok(!result.rawConfiguration);
    assert.deepEqual(classifyVrp(result.command),result);
  }
  for(const suffix of ['\n',' > result',' | redirect result',' | include vlan | save data']){
    assert.equal(classifyVrp(full+suffix).allowed,false,suffix);
  }
});

test('in and include are the same device filter for preview, exact allowance and restrictive rules',()=>{
  const short='DISPLAY CURRENT-CONFIGURATION|IN  Tenant_42';
  const long='display current-configuration | include Tenant_42';
  assert.deepEqual(classifyVrp(short),classifyVrp(long));
  assert.equal(classifyVrp(short).command,long);
  for(const [a,b] of [[short,long],[long,short]]){
    const policy=(deny,allow)=>vrpCommandPolicy([{scope:'host',label:'设备',rule:{deny,allow,allowEnabled:true}}]);
    assert.equal(policy([a],[])(b).allowed,false);
    assert.equal(policy([],[a])(b).allowed,true);
    assert.equal(policy([],[a])(b.replace('Tenant_42','tenant_42')).allowed,false);
  }
  for(const filter of ['in','injected x','in x | save tmp','in x\nreboot','in x > output'])
    assert.equal(classifyVrp('display current-configuration | '+filter).allowed,false,filter);
});

test('sensitive and file-producing display commands require a human and redaction',()=>{
  for(const command of ['display  DIAG diag.txt','display history-command','display snmp-agent community',
      'display snmp-agent community read','display logbuffer | include password',
      'display logbuffer | include password:','display logbuffer | include token',
      'display key-pair','display radius-server configuration','display hwtacacs-server template',
      'display ntp-service authentication-keyid','display logbuffer | include private-key',
      'display local-user','display file flash:/vrpcfg.zip','display diagnostic-information',
      'display aaa','display rsa local-key-pair public','display diagnostic-information file.log | count']){
    const result=classifyVrp(command);
    assert.equal(result.allowed,true,command);
    assert.equal(result.category,'sensitive',command);
    assert.equal(result.redacted,true);
    assert.match(result.reason,/每次/);
    if(/diag/i.test(command))assert.match(result.reason,/文件/);
  }
});

test('VRP recognizes common switch queries and normalizes only command syntax',()=>{
  for(const command of ['DISPLAY VERSION','display  version','display patch-information verbose','display startup',
      'display interface 25GE1/0/1 transceiver verbose','display transceiver interface 100GE 1/0/1 verbose',
      'display port vlan 25GE1/0/1','display interface eth-trunk 10','display lldp neighbor',
      'display lldp neighbor interface 25GE1/0/1','display dfs-group 1 m-lag','display vlan 100 verbose',
      'display ip routing-table protocol bgp','display arp network 192.0.2.10','display mac-address 0200-0000-0010',
      'display interface brief | include UP','display users|count','display version | exclude Build',
      'display ip routing-table | begin 192.0.2.0']){
    const result=classifyVrp(command);
    assert.equal(result.category,'query',command);
    assert.deepEqual(classifyVrp(result.command),result,'stable after normalization');
  }
  assert.equal(classifyVrp('   DISPLAY  InteRface BRIEF|INCLUDE  UP  ').command,'display interface brief | include UP');
  assert.equal(classifyVrp(' Display  ip routing-table vpn-instance Prod-A | include ^Vlanif2$ ').command,
    'display ip routing-table vpn-instance Prod-A | include ^Vlanif2$');
  for(const command of ['display logbuffer | include GigabitEthernet','display vxlan tunnel verbose',
      'display 802.1x statistics','display interface shutdown','display vlan 4095',
      'display snmp-agent statistics','display ip routing-table vpn-instance 租户甲 192.0.2.1 32 longer-match',
      'display bgp routing-table community 65000:10','display ip community-filter 1','display ipv6 routing-table ::/0',
      'display ipv6 routing-table 2001:db8::/64 longer-match',
      'display feature "Prod  A" value+1','display interface brief | include ^25GE[0-9/]+.*UP$ | exclude DOWN | count',
      'display ip interface brief | no-more','display arbitrary-subcommand '+ 'a'.repeat(500)]){
    const result=classifyVrp(command);
    assert.equal(result.category,'query',command);
    assert.equal(result.command,command);
    assert.deepEqual(classifyVrp(result.command),result);
  }
});

test('display cannot admit control characters, unsafe output modifiers or secret arguments',()=>{
  for(const command of ['display','display?','display version\t','\rdisplay version','display  version\n ',
      'display version | include UP\n','display ip interface brief | INCLUDE UP | reboot','display ip interface brief || reset',
      'display version | include','display version | redirect tmp','display version | count save',
      'display version | include $(id)','display version | include UP;save','display version | include <text>',
      'display version >> file','display version # reset','display version & reboot','display version | save tmp',
      'display "current-configuration"','display version | include password topsecret',
      'display ftp-server password topsecret','display logbuffer | include password=topsecret',
      'display version | include \u202eUP','display vers\u00a0ion','display '+'a'.repeat(2041),
      'display feature '+'租'.repeat(680)]){
    const result=classifyVrp(command);
    assert.equal(result.allowed,false,JSON.stringify(command));
    assert.match(result.reason,/VRP/);
    assert.doesNotMatch(JSON.stringify(result),/topsecret/);
  }
});

test('scope rules handle the display family, opaque case, abbreviated words and all filters',()=>{
  const compile=(deny,allow=[])=>vrpCommandPolicy([{scope:'host',label:'设备',rule:{deny,allow,allowEnabled:true}}]);
  const family=compile(['display interface brief','display current-configuration'],['display *']);
  for(const cmd of ['display unusual-subcommand','display logbuffer | count','display bgp peer'])
    assert.equal(family(cmd).allowed,true,cmd);
  for(const cmd of ['ping 192.0.2.1','dir','display cur | count','display int br','display interface brief | count'])
    assert.equal(family(cmd).allowed,false,cmd);
  const full='display ip routing-table vpn-instance Prod_A | include UP | exclude DOWN';
  const exact=compile([],[full]);
  assert.equal(exact(full).allowed,true);
  for(const cmd of [full.replace('Prod_A','prod_a'),full.replace('DOWN','down'),full+' | count',full.split(' | exclude')[0]])
    assert.equal(exact(cmd).allowed,false,cmd);
  const deny=compile([full]);
  assert.equal(deny(full+' | count').allowed,false);
  assert.equal(deny(full.replace('DOWN','unknown')).allowed,true);
  const quoted='display bgp vpnv4 vpn-instance "Prod_A" peer';
  assert.equal(compile([quoted])(quoted).allowed,false);
  assert.equal(compile([quoted])(quoted.replaceAll('"','')).allowed,false);
  assert.equal(compile(['display bgp vpnv4 vpn-instance Prod_A'])(quoted).allowed,false);
  assert.equal(compile(['display ipv6 routing-table'])('display ip routing-table').allowed,true);
});

async function fixture(t,options={}){
  const directory=await mkdtemp(join(tmpdir(),'vrp-policy-'));
  await writeFile(join(directory,'approval-exemptions.sudoers'),'ALL\n');
  const peer=await vrpServer(t,options);
  const {target:h}=peer,transport=new SSHTransport({backend:'node'});
  const service=new EnvironmentService({directory,transport,approvalTimeoutMs:4000});
  t.after(async()=>{await service.close();await rm(directory,{recursive:true,force:true});});
  const key={hostId:h.id,identityId:h.identity.id};
  const host={id:h.id,name:'switch',terminalType:'vrp',hostKey:h.hostKey,address:h.address,port:h.port,
    identities:[{id:key.identityId,user:h.identity.user,authMode:'hostPassword',password:h.credential.password}]};
  await service.human('host.put',{host});
  const approvals=[],ctx={chatId:randomUUID(),approve:details=>{approvals.push(details);return true;}};
  const call=(op,extra={})=>service.ai(ctx,op,{...key,...extra});
  const run=(command,extra={})=>call('run',{command,...extra});
  return {service,key,ctx,call,run,approvals,transport,...peer};
}

test('VRP port families are still prefixes and filters remain part of an exact allowance',()=>{
  const compile=(deny,allow=[])=>vrpCommandPolicy([{scope:'global',label:'全局',rule:{deny,allow,allowEnabled:true}}]);
  for(const [rule,commands] of [
    ['display eth-trunk',['display eth-trunk 3','display eth-trunk3']],
    ['display interface 25GE',['display interface 25GE 1/0/1','display interface 25ge1/0/1']],
    ['display interface Vlanif',['display interface Vlanif 10','display interface vlanif10 | count']],
    ["display 'interface' 25GE1/0/1",['display interface 25GE 1/0/1 transceiver verbose']]
  ])for(const command of commands)assert.equal(compile([rule])(command).allowed,false,rule+' / '+command);
  const check=compile([],['DISPLAY  INTERFACE 25GE 1/0/1 | include UP']);
  assert.equal(check('display interface 25ge1/0/1 | include UP').allowed,true);
  for(const command of ['display interface 25GE1/0/1','display interface 25GE1/0/1 | include up',
      'display interface 25GE1/0/2 | include UP','display interface 25GE1/0/1 | exclude UP'])
    assert.equal(check(command).allowed,false,command);
});

test('VRP preflight, filtering and dispatch enforce the same scoped rules',async t=>{
  const {service,key,call,run,stats,ctx,approvals}=await fixture(t);
  const set=(scope,rule)=>service.human('policy.set',{scope,rule:{allowEnabled:false,...rule}});
  const check=command=>call('policy',{command});
  const candidate=' DISPLAY   INTERFACE BRIEF|INCLUDE UP ';
  const normalized='display interface brief | include UP';
  const review=await check('display extra-feature details');
  assert.ok(review.allowed && !review.approval.required);
  assert.equal(review.approval.autoApproveDisplay,true);
  assert.equal(review.category,'query');
  assert.equal((await check('display version')).approval.required,false);
  assert.equal((await check('ping 192.0.2.2')).approval.autoApproveDiagnostic,true);
  await set('global',{deny:['Display Interface  Brief','display interface 25GE1/0/1','display users']});
  for(const command of [candidate,'display interface 25ge 1/0/1','display int br','DISPLAY USERS | count']){
    assert.equal((await check(command)).allowed,false,command);
    await assert.rejects(run(command),/黑名单/);
  }
  await set('global',{deny:[]});
  await set('host:'+key.hostId,{allowEnabled:true,allow:['display interface brief','include UP']});
  assert.equal((await check(candidate)).allowed,false);
  assert.equal(stats.session,0);
  await set('host:'+key.hostId,{allowEnabled:true,allow:['display interface brief | include UP']});
  assert.equal((await check('display interface brief | include up')).allowed,false);
  await set('env:default',{requireApproval:['Display Interface Brief']});
  const preflight=await check(candidate);
  const human=await service.human('policy.check',{...key,command:candidate});
  assert.equal(preflight.command,normalized);
  assert.equal(preflight.approval.required,true);
  assert.ok(!preflight.approval.autoApproveDisplay);
  assert.deepEqual(preflight.approval,human.approval);
  assert.equal(human.exemption.canRemember,false);
  ctx.consumeUserCommand=()=>true;
  await run(candidate);
  assert.equal(approvals.at(-1).command,normalized);
  assert.equal(approvals.at(-1).allowSessionRemember,undefined);
  assert.equal(stats.commands.at(-1),normalized);
});

test('a display family allowance does not override a scoped deny, a narrower allowance or forced review',async t=>{
  const {service,call,key,stats}=await fixture(t);
  const set=(scope,rule)=>service.human('policy.set',{scope,rule:{allowEnabled:true,...rule}});
  const check=command=>call('policy',{command});
  const cmd='display feature-x instance Prod | count';
  await set('global',{allow:['display *']});
  await set('host:'+key.hostId,{allow:['display *'],deny:['display users']});
  assert.equal((await check(cmd)).approval.required,false);
  assert.equal((await check('display users | count')).allowed,false);
  assert.equal((await check('display current-configuration | include vlan')).approval.autoApproveDisplay,true);
  assert.equal((await check('dir')).allowed,false);
  await set('env:default',{allow:[cmd],requireApproval:['DISPLAY *']});
  assert.equal((await check(cmd)).approval.required,true);
  assert.equal((await check(cmd.replace('Prod','prod'))).allowed,false);
  assert.equal(stats.session,0);
});

test('current configuration restrictions accept a trailing wildcard without relaxing an exact allow list',async t=>{
  const {service,key,call,stats}=await fixture(t);
  const family='display current-configuration';
  const scoped=family+' interface 100GE1/1/21';
  const set=rule=>service.human('policy.set',{scope:'host:'+key.hostId,rule:{allowEnabled:false,...rule}});
  const check=command=>call('policy',{command});
  await set({requireApproval:[family+' *']});
  for(const command of [family,scoped,'display cur | in vlan']){
    const {approval}=await check(command);
    assert.equal(approval.required,true,command);
    assert.ok(!approval.autoApproveDisplay,command);
  }
  assert.equal((await check('display version')).approval.autoApproveDisplay,true);
  await set({requireApproval:[],deny:[family+' *']});
  assert.equal((await check(scoped)).allowed,false);
  await set({allowEnabled:true,allow:[scoped]});
  assert.equal((await check(scoped)).approval.autoApproveDisplay,true);
  assert.equal((await check(family)).allowed,false);
  assert.equal((await check(scoped+' | count')).allowed,false);
  assert.equal(stats.session,0);
});

test('VRP unsupported operations and secret-looking lines are rejected before connection, approval or logging',async t=>{
  const {call,service,stats,approvals,key,run}=await fixture(t);
  const secret=randomUUID();
  for(const op of ['switch_root','files.read','files.write','files.list','approve_plan','interact'])
    await assert.rejects(call(op,{text:secret}),/VRP/);
  await assert.rejects(run('system-view'),/VRP/);
  await assert.rejects(run('display version',{mode:'isolated'}),/VRP/);
  await assert.rejects(run('display version',{planId:'fake'}),/VRP/);
  await assert.rejects(run('display version\n'+secret),/VRP/);
  await assert.rejects(run('display logbuffer | include password '+secret),/凭据/);
  await assert.rejects(run('display snmp-agent community '+secret),/凭据/);
  assert.equal((await call('policy',{command:'reset'})).allowed,false);
  assert.equal((await service.human('policy.check',{...key,command:'display version'})).exemption.matched,false);
  assert.equal(approvals.length,0);
  assert.equal(stats.session,0);
  assert.equal(JSON.stringify(service.snapshot()).includes(secret),false);
  const row=await service.human('terminal.open',key);
  for(const op of ['terminal.passwordOptions','terminal.pastePassword','terminal.elevate.begin','files.open','files.list'])
    await assert.rejects(service.human(op,{id:row.id}),/VRP/);
  assert.deepEqual(stats.commands,[]);
  assert.equal(stats.files+stats.exec,0);
});

test('VRP ignores Bash ALL, keeps dir under exact approval and does not remember diagnostic approvals',async t=>{
  const {ctx,run,call,approvals,key,service,stats}=await fixture(t);
  ctx.approve=d=>{approvals.push(d);return d.allowSessionRemember?{allow:true,rememberCommand:true}:true;};
  await run('dir');
  await run('dir');
  assert.deepEqual(approvals.map(d=>d.kind),['connect','run']);
  assert.equal(approvals[0].scopeOffer,undefined);
  assert.equal(approvals[1].view,'<SW-1>');
  assert.equal(approvals[1].terminalType,'vrp');
  assert.equal(service.snapshot().grants[0].approvedCommands,1);
  await service.human('connection.release',{...key,chatId:ctx.chatId});
  assert.equal(service.snapshot().grants[0].approvedCommands,0);
  await call('connect');
  await run('dir');
  assert.equal(approvals.length,3);
  const remembered=service.snapshot().grants[0].approvedCommands;
  assert.equal(remembered,1); // The fresh connection remembers only "dir".
  ctx.consumeUserCommand=()=>false;
  for(let n=0;n<2;n++)await run('ping -c 2 192.0.2.1');
  assert.equal(approvals.length,3);
  assert.equal(service.snapshot().grants[0].approvedCommands,remembered);
  assert.deepEqual(stats.commands.filter(c=>!c.startsWith('screen-length')),
    ['dir','dir','dir','ping -c 2 192.0.2.1','ping -c 2 192.0.2.1']);
  assert.equal(stats.exec,0);
});

test('VRP pending dispatch is bound to type, terminal and view; changing type retains pin but drops connection',async t=>{
  const {ctx,run,call,key,service,stats,target}=await fixture(t);
  await service.human('policy.set',{scope:'global',rule:{allowEnabled:false,forceAllApproval:true}});
  await call('connect');
  ctx.approve=async()=>{
    await service.human('host.put',{host:{id:key.hostId,terminalType:'bash'}});
    return true;
  };
  await assert.rejects(run('display version'));
  assert.equal(service.store.getHost(key.hostId).hostKey,target.hostKey);
  assert.equal(service.transport.listAI().length,0);
  assert.deepEqual(stats.commands,['screen-length 0 temporary']);
  assert.equal(service.snapshot().pending.length,0);
  assert.equal(stats.exec,0);
});

test('VRP applies all policy layers, presents the live view to risk review and does not reuse forced approvals',async t=>{
  const {ctx,run,call,key,service,stats,approvals}=await fixture(t);
  const save=(scope,rule)=>service.human('policy.set',{scope,rule:{allowEnabled:false,...rule}});
  const reviews=[];
  ctx.reviewRisk=async details=>{reviews.push(details);return {level:'low',reason:'query'};};
  await save('global',{aiReviewEnabled:true,deny:['display users']});
  await save('env:default',{requireApproval:['display version']});
  await save('host:'+key.hostId,{allowEnabled:true,allow:['display version','display interface brief','display users']});
  await call('connect');
  await assert.rejects(run('display users'),/黑名单/);
  await assert.rejects(run('display clock'),/白名单/);
  ctx.consumeUserCommand=()=>true;
  await run('display version');
  await run('display version');
  assert.ok(approvals.slice(1).every(a=>a.approvalReason && !a.allowSessionRemember));
  assert.equal(approvals.length,3);
  delete ctx.consumeUserCommand;
  const result=await run('display interface brief');
  assert.equal(approvals.length,3);
  assert.equal(result.result.pagesAdvanced,1);
  assert.equal(reviews.length,1);
  assert.equal(reviews[0].view,'<SW-1>');
  assert.equal(reviews[0].terminalType,'vrp');
  assert.deepEqual(stats.commands,['screen-length 0 temporary','display version','display version','display interface brief']);
  assert.equal(stats.exec,0);
});

test('ordinary display and diagnostics have distinct automatic approvals, never a blocked or protected query',async t=>{
  const {service,key,call,stats,approvals}=await fixture(t);
  const preview=command=>service.human('policy.check',{...key,command});
  const candidate=' DISPLAY   interface brief | include UP';
  const ordinary=await preview(candidate);
  assert.equal(ordinary.approval.autoApproveDisplay,true);
  assert.equal(ordinary.exemption.canRemember,false);
  assert.deepEqual(ordinary.approval,(await call('policy',{command:candidate})).approval);
  assert.ok(!ordinary.approval.autoApproveDiagnostic);
  for(const command of ['ping 192.0.2.1','tracert -m 64 192.0.2.1']){
    const result=await preview(command);
    assert.equal(result.approval.autoApproveDiagnostic,true);
    assert.ok(!result.approval.autoApproveDisplay);
    assert.equal(result.approval.required,false);
    assert.equal(result.exemption.canRemember,false);
  }
  for(const command of ['display current-configuration | count','display current-configuration interface 100GE1/1/21']){
    const result=await preview(command);
    assert.equal(result.approval.autoApproveDisplay,true,command);
    assert.equal(result.approval.required,false,command);
    assert.equal(result.rawConfiguration,true,command);
  }
  for(const command of ['display hist','display aaa',
      'display diagnostic-information','display file flash:/data','display saved-configuration','tracert -m 65 192.0.2.1','dir']){
    const result=await preview(command);
    assert.equal(result.allowed,true,command);
    assert.ok(!result.approval.autoApproveDisplay,command);
    assert.ok(!result.approval.autoApproveDiagnostic,command);
    assert.equal(result.approval.required,command!=='dir',command);
  }
  await service.human('policy.set',{scope:'global',rule:{allowEnabled:false,deny:['display interface']}});
  const denied=await preview(candidate);
  assert.equal(denied.allowed,false);
  assert.ok(!denied.approval.autoApproveDisplay);
  assert.equal(stats.session,0);
  assert.equal(approvals.length,0);
});

test('diagnostics respect long route review, force-all, allow lists and changes immediately before dispatch',async t=>{
  const {service,key,call,ctx,run,approvals,transport,stats}=await fixture(t);
  const ping='ping -a 192.0.2.1 192.0.2.2',trace='tracert -q 1 -m 12 192.0.2.2';
  const global=rule=>service.human('policy.set',{scope:'global',rule:{allowEnabled:false,...rule}});
  ctx.approve=a=>{approvals.push(a);return a.kind==='connect';};
  ctx.consumeUserCommand=()=>true;
  await call('connect');
  await assert.rejects(run('tracert -m 255 192.0.2.2'));
  assert.match(approvals.at(-1).approvalReason,/64/);
  await global({forceAllApproval:true});
  for(const command of [ping,trace]){
    await assert.rejects(run(command));
    assert.match(approvals.at(-1).approvalReason,/全量/);
  }
  await global({forceAllApproval:false,allowEnabled:true,allow:['display *']});
  await assert.rejects(run(trace),/白名单/);
  await global({});
  transport.startTextRun=(id,command,opts)=>{
    service.store.setPolicy('env:default',{allowEnabled:false,requireApproval:[command.split(' ')[0]+' 192.0.2.2']});
    opts.verify();
    assert.fail('stale approval was accepted');
  };
  for(const command of [ping,trace]){
    service.store.setPolicy('env:default',{allowEnabled:false,requireApproval:[]});
    await assert.rejects(run(command),/免审/);
  }
  assert.equal(approvals.length,4);
  assert.deepEqual(stats.commands,['screen-length 0 temporary']);
  assert.equal(stats.exec,0);
});

test('connection grants, forced approval and AI risk decisions take priority over default display approval',async t=>{
  const {service,ctx,run,approvals,stats}=await fixture(t);
  const save=rule=>service.human('policy.set',{scope:'global',rule:{allowEnabled:false,...rule}});
  const command='display version';
  ctx.approve=d=>{approvals.push(d);return false;};
  await assert.rejects(run(command));
  assert.deepEqual(approvals.map(d=>d.kind),['connect']);
  assert.equal(stats.session,0);
  ctx.approve=d=>{approvals.push(d);return d.kind==='connect';};
  await run(command);
  assert.deepEqual(approvals.map(d=>d.kind),['connect','connect']);
  await save({forceAllApproval:true});
  ctx.consumeUserCommand=()=>true;
  await assert.rejects(run(command));
  assert.match(approvals.at(-1).approvalReason,/全量/);
  await save({forceAllApproval:false,aiReviewEnabled:true});
  for(const level of ['high','unknown','failed']){
    ctx.reviewRisk=()=>{if(level==='failed')throw new Error('unavailable');return {level,reason:'test'};};
    await assert.rejects(run(command));
    assert.equal(approvals.at(-1).riskReview.level,level==='failed'?'unknown':level);
    assert.ok(!approvals.at(-1).allowSessionRemember);
  }
  assert.equal(approvals.length,6);
  assert.deepEqual(stats.commands,['screen-length 0 temporary',command]);
});

test('a change to mandatory approval before dispatch or during paging stops an automatic display',async t=>{
  const command='display interface brief';
  const {service,ctx,call,run,transport,stats,key,send}=await fixture(t,{
    onCommand(line,stream){
      if(line!==command)return false;
      stream.write(line+'\r\nPAGE ONE\r\n');
      return true;
    }
  });
  await call('connect');
  const force=()=>service.store.setPolicy('host:'+key.hostId,{allowEnabled:false,requireApproval:['display *']});
  const start=transport.startTextRun.bind(transport);
  transport.startTextRun=(id,cmd,opts,owner)=>{
    force();
    opts.verify();
    return start(id,cmd,opts,owner);
  };
  await assert.rejects(run('display version'),/审批|免审/);
  assert.deepEqual(stats.commands,['screen-length 0 temporary']);
  transport.startTextRun=start;
  service.store.setPolicy('host:'+key.hostId,{allowEnabled:false,requireApproval:[]});
  const {result}=await run(command,{timeout:0.15});
  assert.equal(result.status,'running');
  force();
  send('---- More ----');
  const state=await call('terminal_state',{runId:result.runId,timeout:3});
  assert.equal(state.result.devicePrompt,'pager');
  assert.deepEqual(stats.commands,['screen-length 0 temporary',command]);
  assert.equal(stats.inputBytes,stats.commands.reduce((n,c)=>n+Buffer.byteLength(c+'\r'),0));
  await service.human('connection.release',{...key,chatId:ctx.chatId});
});

test('VRP does not silently change from query to confirmation after a reconnect or a forged tool argument',async t=>{
  const {ctx,key,service,stats,call,run}=await fixture(t);
  const first=await call('connect',{terminalType:'bash'});
  assert.equal(first.session.terminalType,'vrp');
  await service.human('connection.release',{...key,chatId:ctx.chatId});
  const rebuilt=await run('display version',{terminalType:'bash'});
  assert.equal(rebuilt.result.status,'context_changed');
  assert.equal(rebuilt.result.commandSent,false);
  assert.equal(stats.exec,0);
  assert.deepEqual(stats.commands,['screen-length 0 temporary','screen-length 0 temporary']);
});
