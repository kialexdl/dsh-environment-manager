import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Store } from '../lib/store.mjs';
import { parseExemptions } from '../lib/task-scope.mjs';

function fixture(t){
  const dir=mkdtempSync(join(tmpdir(),'dsh-store-test-'));
  const s=new Store(dir);
  t.after(()=>{s.close();rmSync(dir,{recursive:true,force:true});});
  return {s,dir};
}
const pin='SHA256:'+'A'.repeat(43);
const rawHost={id:'vm-1',envId:'default',name:'compute-01',kind:'physical',address:'192.0.2.1',port:22,
  identities:[{id:'ops',user:'ops',credentialId:'login'}],defaultIdentityId:'ops',hostKey:pin};
const addCred=s=>s.putCredential({id:'login',name:'运维账号',type:'password',password:'demo-password-fn-468192'});
const bootstrap=s=>{addCred(s);return s.putHost(rawHost);};
const providerRow={externalId:'123/region/i-1',envId:'default',name:'node-A',kind:'vm',address:'192.0.2.15',identities:[{id:'guest',user:'observer',credentialRef:'fleet'}]};
const envelope=(revision,hosts=[providerRow],mode='partial')=>({schemaVersion:1,revision,mode,hosts});
function register(s){addCred(s);s.configureProvider({id:'aws-test',environmentIds:['default'],credentialMap:{fleet:'login'}});}

test('persistent encrypted secrets, safe metadata and update',t=>{
  const {s,dir}=fixture(t);
  bootstrap(s);
  assert.equal(s.getCredential('login').password,'demo-password-fn-468192');
  assert.equal(s.snapshot().credentials[0].password,undefined);
  assert.equal(readFileSync(join(dir,'environment.sqlite')).includes('demo-password-fn-468192'),false);
  assert.equal(s.exportInventory('json').includes('demo-password-fn-468192'),false);
  assert.throws(()=>s.removeCredential('login'),/引用/);
  s.putCredential({id:'login',name:'重命名'});
  assert.equal(s.getCredential('login').password,'demo-password-fn-468192');
  assert.equal(s.getCredential('login').revision,2);
  const second=new Store(dir);try{assert.equal(second.getCredential('login').revision,2);assert.deepEqual(second.getHost('vm-1'),s.getHost('vm-1'));}finally{second.close();}
});
test('separate stores isolate workspace hosts, vaults and source rights',t=>{
  const a=fixture(t),b=fixture(t);bootstrap(a.s);
  assert.equal(b.s.getCredential('login'),null);
  assert.equal(b.s.getHost('vm-1'),null);
  assert.equal(readFileSync(join(a.dir,'vault.key')).equals(readFileSync(join(b.dir,'vault.key'))),false);
});
test('whitelists intersect and a deny prefix prevails at all scopes',t=>{
  const {s}=fixture(t);bootstrap(s);
  assert.equal(s.evaluate('vm-1','hostname').allowed,true);
  assert.equal(s.evaluate('vm-1','hostname; id').allowed,true);
  s.setPolicy('global',{allowEnabled:true,allow:['hostname','ip -br link','uptime','files.read'],deny:[]});
  s.setPolicy('env:default',{allowEnabled:false,allow:[],deny:['ip -br']});
  s.setPolicy('host:vm-1',{allowEnabled:true,allow:['ip -br link','uptime','files.read'],deny:[]});
  assert.deepEqual(s.listShortcuts('vm-1').map(x=>x.command),['uptime']);
  assert.equal(s.evaluate('vm-1','ip -br link').allowed,false);
  assert.equal(s.evaluate('vm-1','hostname').allowed,false);
  assert.equal(s.evaluateTransfer('vm-1','files.read').allowed,true);
  assert.equal(s.evaluateTransfer('vm-1','files.write').allowed,false);
  assert.equal(s.evaluateTransfer('vm-1','hostname').allowed,false);
  assert.equal(s.evaluate('vm-1','files.read').allowed,true);
  s.setPolicy('host:vm-1',{allowEnabled:true,allow:[],deny:[]});
  assert.deepEqual(s.listShortcuts('vm-1').map(x=>x.command),['hostname','uptime']);
});
test('legacy empty whitelists skip filtering after restart; arbitrary lines and custom shortcuts preserve exact input',t=>{
  const {s,dir}=fixture(t);bootstrap(s);
  s.setPolicy('global',{allowEnabled:true,allow:[],deny:[]});
  s.setPolicy('env:default',{allowEnabled:false,allow:['unused'],deny:[]});
  s.setPolicy('host:vm-1',{allowEnabled:true,allow:[],deny:[]});
  const command="report='two  spaces'; printf '%s' \"$report\" | /opt/site/my-report";
  s.putShortcut({name:'自定义',scope:'host:vm-1',command});
  const reopened=new Store(dir);
  try{
    assert.equal(reopened.evaluate('vm-1',command).command,command);
    assert.equal(reopened.evaluate('vm-1','ls "$(pwd)"').allowed,true);
    assert.equal(reopened.evaluate('vm-1','pwd\nwhoami').allowed,true);
    assert(reopened.listShortcuts('vm-1').some(x=>x.command===command));
    assert.equal(reopened.evaluate('vm-1','   ').allowed,false);
    assert.equal(reopened.evaluate('vm-1','pwd\x1b[A').allowed,false);
    assert.equal(reopened.evaluate('missing','pwd').allowed,false);
  }finally{reopened.close();}
});

test('each scoped deny checks the submitted pipeline before any part can run',t=>{
  const {s}=fixture(t);bootstrap(s);
  s.setPolicy('env:default',{allowEnabled:true,allow:[],deny:['irrelevant','cat /etc/resolv.conf']});
  const check=cmd=>s.evaluate('vm-1',cmd);
  for(const command of ["pwd | cat  '/etc/resolv.conf'",'pwd&&/usr/bin/cat /etc/resolv.conf','echo ok\ncat /etc/resolv.conf','sudo -u root cat /etc/resolv.conf','>out X=1 command -- cat /etc/resolv.conf']){
    const result=check(command);
    assert.equal(result.allowed,false,command);
    assert.equal(result.scope,'env:default');
    assert.equal(result.ruleIndex,2);
    assert.match(result.reason,/默认环境.*黑名单第 2 条/);
  }
  for(const command of ["echo 'cat /etc/resolv.conf | whoami'",'cat /etc/resolv.conf.bak','ls "$HOME"/*.log','cd ~','custom-report | tee /tmp/report'])
    assert.equal(check(command).allowed,true,command);
  assert.equal(check('cat "$name"').allowed,false);
  assert.match(check('echo "$(site-status)"').reason,/无法静态核对/);
  s.setPolicy('host:vm-1',{allowEnabled:true,allow:[],deny:['pwd | whoami']});
  assert.equal(check('echo ok; pwd | whoami').ruleIndex,1);
});

test('nonempty whitelist matches whole invocations without changing quoted argument semantics',t=>{
  const {s}=fixture(t);bootstrap(s);
  s.setPolicy('global',{allowEnabled:true,allow:['pwd','printf "%s" "two  words"','ls "$HOME"','echo ok | wc -c'],deny:[]});
  const allowed=cmd=>s.evaluate('vm-1',cmd).allowed;
  assert(allowed(`pwd && printf  "%s"  'two  words'`));
  assert(allowed('echo ok   | wc -c'));
  assert(allowed('pwd && ls "$HOME"'));
  assert(!allowed('pwd; whoami'));
  assert(!allowed('printf "%s" "two words"'));
  assert(!allowed('ls $HOME'));
  assert(!allowed("ls '$HOME'"));
  assert(!allowed('pwd > report'));
  assert(!allowed('wc -c'));
});
test('restricted compound and literal arguments retain shell boundaries, incomplete input and unknown expansions need review',t=>{
  const {s}=fixture(t);bootstrap(s);
  const policy=(allow,deny)=>s.setPolicy('global',{allowEnabled:true,allow,deny});
  const check=cmd=>s.evaluate('vm-1',cmd);
  policy(['pwd','whoami','NAME=test pwd'],[]);
  assert(check('pwd ; whoami').allowed);
  for(const command of ['pwd |','pwd &&','pwd &',"pwd # host shell option", '\u00a0pwd', '\u202epwd', "'NAME=test' pwd"])
    assert.equal(check(command).allowed,false,command);
  policy([],['cat /secret','echo ok | wc -c']);
  assert.match(check('cat "$file"').reason,/无法静态核对/);
  assert.equal(check('cat /secret').ruleIndex,1);
  assert.equal(check('pwd ; echo ok | wc -c ; pwd').ruleIndex,2);
  assert.equal(check('pwd ; env /bin/echo ok | /usr/bin/wc -c ; pwd').ruleIndex,2);
  assert(check('echo ok && wc -c').allowed);
  assert.equal(check('pwd # nested input').allowed,false);
  assert.equal(check('cd /var && env sh -c "pwd"').allowed,false);
  assert.equal(check('su -c "pwd"').allowed,false);
  assert.equal(check('printf hi | xargs echo').allowed,false);
  assert(check('cat /secret-other').allowed);
  policy([],['pwd &']);
  assert(check('pwd').allowed);
  assert.equal(check('pwd & whoami').ruleIndex,1);
  policy([],[]);
  assert(check('pwd # host shell option').allowed);
  assert(check('printf hi | xargs echo').allowed);
});
test('a whole ALL entry lets every scope deny, allow or require review for any command',t=>{
  const {s}=fixture(t);bootstrap(s);
  s.setPolicy('global',{allowEnabled:true,allow:['ALL'],deny:[]});
  for(const command of ['pwd','ls -la /tmp','df -h | sort','systemctl restart app-a'])
    assert.equal(s.evaluate('vm-1',command).allowed,true,command);
  s.setPolicy('env:default',{allowEnabled:false,allow:[],deny:['ALL']});
  const blocked=s.evaluate('vm-1','pwd');
  assert.equal(blocked.allowed,false);
  assert.equal(blocked.scope,'env:default');
  assert.equal(blocked.ruleIndex,1);
  s.setPolicy('env:default',{allowEnabled:false,allow:[],deny:[]});
  s.setPolicy('global',{allowEnabled:false,allow:[],deny:[],requireApproval:['ALL']});
  const review=s.approvalPolicy('vm-1','pwd');
  assert.equal(review.required,true);
  assert.equal(review.ruleIndex,1);
  assert.match(review.reason,/强制审批规则第 1 条要求人工审批（ALL）/);
  s.setPolicy('global',{allowEnabled:false,allow:[],deny:[],requireApproval:[]});
  assert.equal(s.approvalPolicy('vm-1','pwd').required,false);
});
test('a whole-command exemption keeps path rules effective for unprefixed programs',t=>{
  const {s}=fixture(t);bootstrap(s);
  const stages=command=>parseExemptions('ALL\n').readCommand(command).stages;
  s.setPolicy('global',{allowEnabled:false,allow:[],deny:['/usr/bin/rm -rf']});
  assert.equal(s.evaluate('vm-1','rm -rf /tmp/x',stages('rm -rf /tmp/x')).allowed,false);
  assert.equal(s.evaluate('vm-1','ls -la',stages('ls -la')).allowed,true);
  // 调用里写出的其他绝对路径不受这条规则影响。
  assert.equal(s.evaluate('vm-1','/bin/rm -rf /tmp/x',stages('/bin/rm -rf /tmp/x')).allowed,true);
  // 没有免审阶段可核对时，带路径的规则仍只匹配该路径。
  assert.equal(s.evaluate('vm-1','rm -rf /tmp/x').allowed,true);
  // 开启 unresolvedPrograms 时，重定向或经 sudo 包装的裸命令同样命中绝对路径黑名单与强制审批。
  assert.equal(s.evaluate('vm-1','rm -rf /tmp/x 2>/dev/null',undefined,{unresolvedPrograms:true}).allowed,false);
  assert.equal(s.evaluate('vm-1','sudo rm -rf /tmp/x',stages('sudo rm -rf /tmp/x')).allowed,false);
  s.setPolicy('global',{allowEnabled:false,allow:[],deny:[],requireApproval:['/usr/bin/rm -rf']});
  assert.equal(s.approvalPolicy('vm-1','rm -rf /tmp/x 2>/dev/null',undefined,{unresolvedPrograms:true}).required,true);
  assert.equal(s.approvalPolicy('vm-1','sudo rm -rf /tmp/x',stages('sudo rm -rf /tmp/x')).required,true);
  // 带引号的 "ALL" 是字面程序名，不是通配符 ALL。
  s.setPolicy('global',{allowEnabled:false,allow:[],deny:['"ALL"'],requireApproval:['"ALL"']});
  assert.equal(s.evaluate('vm-1','pwd').allowed,true);
  assert.equal(s.approvalPolicy('vm-1','pwd').required,false);
  assert.equal(s.evaluate('vm-1','ALL').allowed,false);
  assert.equal(s.approvalPolicy('vm-1','ALL').required,true);
});
test('manual imports preserve multiple identities, do not overwrite host trust or secret fields',t=>{
  const {s}=fixture(t);bootstrap(s);
  s.putHost({...rawHost,name:'compute, "01"',identities:[...rawHost.identities,{id:'agent',user:'readonly',credentialId:''}]});
  for(const format of ['csv','json']){
    const result=s.importInventory(format,s.exportInventory(format));
    assert.equal(result.unchanged,1);
    assert.equal(s.getHost('vm-1').identities.length,2);
    assert.equal(s.getHost('vm-1').hostKey,pin);
  }
  const row=JSON.parse(s.exportInventory('json')).hosts[0];
  const data=(hosts,environments=[])=>JSON.stringify({schemaVersion:1,environments,hosts});
  assert.throws(()=>s.importInventory('json',data([{...row,hostKey:pin}])),/hostKey/);
  assert.throws(()=>s.importInventory('json',data([{...row,identities:[{id:'a',user:'x',password:'SECRET'}]}])),/password/);
  const p=s.importInventory('json',data([{...row,address:'192.0.2.2'}]),{preview:true});
  assert.equal(p.updated,1);assert.equal(s.getHost('vm-1').address,'192.0.2.1');
  s.importInventory('json',data([{...row,address:'192.0.2.2'}]));
  assert.equal(s.getHost('vm-1').hostKey,'');
  assert.throws(()=>s.importInventory('json',data([row,{...row,id:'x',kind:'invalid'}],[{id:'transient',name:'不能留下'}])));
  assert.equal(s.snapshot().environments.some(e=>e.id==='transient'),false);
});
test('CSV minimum columns receive deterministic ids and native exports only include inventory',t=>{
  const {s}=fixture(t);
  const input='name,address\r\n"带逗号,一",192.0.2.5\r\n';
  assert.equal(s.importInventory('csv',input).created,1);
  assert.equal(s.importInventory('csv',input).unchanged,1);
  assert.equal(s.snapshot().hosts.length,1);
  const json=JSON.parse(s.exportInventory('json'));assert.deepEqual(Object.keys(json).sort(),['environments','hosts','schemaVersion']);
});
test('provider revision replay, conflict, preview, partial/full, and identity namespace',t=>{
  const {s}=fixture(t);register(s);
  assert.equal(s.syncProvider('aws-test',envelope(1),{preview:true}).created,1);
  assert.equal(s.snapshot().hosts.length,0);
  const first=s.syncProvider('aws-test',envelope(1));const hostId=first.changes[0].id;
  assert.equal(s.getHost(hostId).identities[0].credentialId,'login');
  assert.equal(s.syncProvider('aws-test',envelope(1)).replayed,true);
  assert.throws(()=>s.syncProvider('aws-test',envelope(1,[{...providerRow,name:'Changed'}])),/冲突/);
  assert.equal(s.syncProvider('aws-test',envelope(2,[],'partial')).warnings.length,0);
  assert.equal(s.syncProvider('aws-test',envelope(3,[],'full')).warnings.length,1);
  assert.equal(s.snapshot().hosts.length,1);
  assert.throws(()=>s.syncProvider('aws-test',envelope(2)),/过期/);
  s.configureProvider({id:'aws-2',environmentIds:['default'],credentialMap:{fleet:'login'}});
  const other=s.syncProvider('aws-2',envelope(1)).changes[0].id;
  assert.notEqual(other,hostId);
  const manual=JSON.parse(s.exportInventory('json'));
  manual.hosts[0].address='192.0.2.9';
  assert.throws(()=>s.importInventory('json',JSON.stringify(manual)),/不能覆盖/);
  s.putHost({id:hostId,hostKey:pin});
  s.syncProvider('aws-test',envelope(4,[{...providerRow,identities:[{id:'guest',user:'different',credentialRef:'fleet'}]}]));
  assert.equal(s.getHost(hostId).hostKey,pin);
});
test('provider boundary rejects unregistered sources, reserved fields and unapproved scopes atomically',t=>{
  const {s}=fixture(t);register(s);
  assert.throws(()=>s.syncProvider('nope',envelope(1)),/未配置/);
  s.putEnvironment({id:'other',name:'未授权环境'});
  assert.throws(()=>s.syncProvider('aws-test',envelope(1,[providerRow,{...providerRow,externalId:'x',envId:'other'}])),/未获准写入/);
  assert.equal(s.snapshot().hosts.length,0);
  for(const field of ['hostKey','id','source','policies','grants','password']){
    assert.throws(()=>s.syncProvider('aws-test',envelope(1,[{...providerRow,[field]:'no'}])),/不支持字段/);
  }
  assert.throws(()=>s.syncProvider('aws-test',envelope(1,[{...providerRow,identities:[{id:'default',user:'x',credentialRef:'login'}]}])),/未获准使用/);
  s.syncProvider('aws-test',envelope(1));
  assert.throws(()=>s.syncProvider('aws-test',envelope(2,[providerRow,providerRow])),/重复/);
});
test('changing a provider mapping detaches old credential assignments immediately',t=>{
  const {s}=fixture(t);register(s);
  const host=s.syncProvider('aws-test',envelope(1)).changes[0].id;
  s.putHost({id:host,hostKey:pin});
  s.configureProvider({id:'aws-test',environmentIds:['default'],credentialMap:{}});
  assert.equal(s.getHost(host).identities[0].credentialId,'');
  assert.equal(s.getHost(host).hostKey,pin);
});
test('exported spreadsheet formula-like text is neutralized and round-trips',t=>{
  const {s}=fixture(t);
  s.putHost({id:'vm',envId:'default',name:'=FORMULA',address:'192.0.2.3'});
  const csv=s.exportInventory('csv');
  assert.ok(csv.includes('"\'=FORMULA"'));
  assert.equal(s.importInventory('csv',csv).unchanged,1);
});

test('private passwords belong to one host and identity, with encrypted atomic rotation and legacy shared access',t=>{
  const {s,dir}=fixture(t);bootstrap(s);
  const login=(id,password)=>({id,user:'ops',authMode:'hostPassword',...(password!==undefined?{password}:{})});
  const first=s.putHost({...rawHost,identities:[login('ops','A secret at 1'),login('second','A second')]});
  const second=s.putHost({...rawHost,id:'vm-2',address:'192.0.2.2',identities:[login('ops','B secret at 2')]});
  const [a,a2,b]=[...first.identities,...second.identities].map(i=>i.credentialId);
  assert.equal(new Set([a,a2,b]).size,3);
  assert.deepEqual([a,a2,b].map(id=>s.getCredential(id).password),['A secret at 1','A second','B secret at 2']);
  const snap=s.snapshot();
  assert.deepEqual(snap.credentials.map(c=>c.id),['login']);
  assert.equal(snap.hosts[0].identities[0].credentialRevision,1);
  for(const value of ['A secret at 1','A second','B secret at 2']){
    assert.ok(!JSON.stringify(snap).includes(value));assert.ok(!JSON.stringify(first).includes(value));
    assert.ok(!readFileSync(join(dir,'environment.sqlite')).includes(value));
  }
  for(const format of ['csv','json']){
    const data=s.exportInventory(format);
    for(const value of [a,a2,b,'A secret at 1','A second','B secret at 2','hostPassword'])assert.ok(!data.includes(value));
    assert.equal(s.importInventory(format,data).unchanged,2);
    assert.equal(s.getCredential(a).revision,1);
    const another=fixture(t).s;another.importInventory(format,data);
    assert.equal(another.getHost('vm-1').identities[0].credentialId,'');
  }
  assert.throws(()=>s.putCredential({id:a,password:'not allowed'}),/所属主机/);
  assert.throws(()=>s.putHost({...rawHost,id:'other',identities:[{id:'ops',user:'x',credentialId:a}]}),/共享凭据/);
  assert.throws(()=>s.configureProvider({id:'first',environmentIds:['default'],credentialMap:{a}}),/共享凭据/);
  assert.throws(()=>s.putHost({id:'vm-1',identities:[login('ops','edited then rolled back'),login('second')],defaultIdentityId:'bad'}),/默认账号无效/);
  assert.equal(s.getCredential(a).password,'A secret at 1');
  assert.throws(()=>s.putHost({id:'vm-1',identities:[{...login('ops'),user:'somebody_else'}]}),/输入密码/);
  s.putHost({id:'vm-1',identities:[login('ops',''),login('second')]});assert.equal(s.getCredential(a).revision,1);
  s.putHost({id:'vm-1',identities:[login('ops','new host password')]});
  assert.equal(s.getCredential(a2),null);assert.equal(s.getCredential(a).revision,2);
  assert.equal(s.snapshot().hosts[0].identities[0].credentialRevision,2);
  const again=new Store(dir);try{assert.equal(again.getCredential(a).password,'new host password');}finally{again.close();}
  s.putHost({id:'vm-1',identities:[{id:'ops',user:'ops',authMode:'shared',credentialId:'login'}]});
  assert.equal(s.getCredential(a),null);assert.equal(s.getHost('vm-1').identities[0].credentialId,'login');
  assert.equal(s.getCredential(b).password,'B secret at 2');s.removeHost('vm-2');assert.equal(s.getCredential(b),null);
});

test('inventory never moves a private password to a new endpoint or accepts private references',t=>{
  const {s}=fixture(t);
  const login=()=>({id:'ops',user:'ops',authMode:'hostPassword',password:'local-only'});
  const make=()=>s.putHost({...rawHost,identities:[login()]});
  const key=make().identities[0].credentialId;
  const data=JSON.parse(s.exportInventory('json'));
  data.hosts[0].identities[0].credentialId=key;
  assert.throws(()=>s.importInventory('json',JSON.stringify(data)),/主机独立密码/);
  data.hosts[0].identities[0].credentialId='';data.hosts[0].address='192.0.2.200';
  s.importInventory('json',JSON.stringify(data),{preview:true});assert.equal(s.getCredential(key).password,'local-only');
  s.importInventory('json',JSON.stringify(data));assert.equal(s.getCredential(key),null);assert.equal(s.getHost('vm-1').hostKey,'');
  make();s.putHost({id:'vm-1',hostKey:pin});
  assert.equal(s.putHost({id:'vm-1',port:23,hostKey:'SHA256:'+'B'.repeat(43)}).hostKey,'');
});

test('local private passwords on discovered logins survive resync only at the same endpoint and account',t=>{
  const {s}=fixture(t);register(s);
  const host=s.syncProvider('aws-test',envelope(1)).changes[0].id;
  const local={id:'guest',user:'observer',authMode:'hostPassword',password:'random per cloud node'};
  const putLocal=()=>s.putHost({id:host,identities:[local]}).identities[0].credentialId;
  const key=putLocal();
  assert.throws(()=>s.putHost({id:host,name:'override'}),/来源插件管理/);
  assert.throws(()=>s.putHost({id:host,identities:[{...local,user:'other'}]}),/来源插件管理/);
  s.putHost({id:host,hostKey:pin});
  assert.equal(s.syncProvider('aws-test',envelope(2)).unchanged,1);
  s.configureProvider({id:'aws-test',environmentIds:['default'],credentialMap:{fleet:'login'}});
  assert.equal(s.getHost(host).identities[0].credentialId,key);
  assert.equal(s.putHost({id:host,identities:[{id:'guest',user:'observer',authMode:'shared',credentialId:''}]}).identities[0].credentialId,'login');
  assert.equal(s.getCredential(key),null);assert.equal(s.getHost(host).hostKey,pin);
  const another=putLocal();
  s.syncProvider('aws-test',envelope(3,[{...providerRow,address:'192.0.2.72'}]));
  assert.equal(s.getHost(host).identities[0].credentialId,'login');
  assert.equal(s.getCredential(another),null);assert.equal(s.getHost(host).hostKey,'');
  const remaining=putLocal();
  s.putEnvironment({id:'different',name:'另一环境'});
  s.configureProvider({id:'aws-test',environmentIds:['different'],credentialMap:{fleet:'login'}});
  assert.equal(s.getCredential(remaining),null);
  s.putHost({id:host,hostKey:pin});
  assert.equal(s.getHost(host).identities[0].credentialId,'');
  assert.throws(()=>putLocal(),/授权范围/);
});

test('host elevation is encrypted, isolated from login credentials, and versioned by account, command and secret',t=>{
  const {s,dir}=fixture(t);
  bootstrap(s);
  const host=rawHost.id,password='root 随机 秘密 !/$1763';
  const edit=elevation=>s.putHost({id:host,elevation});
  assert.equal(s.getElevation(host),null);
  edit({password});
  const first=s.getElevation(host);
  assert.deepEqual({...first,revision:'test'},{user:'root',command:'su - root',hasPassword:true,revision:'test'});
  assert.deepEqual(s.snapshot().hosts[0].elevation,first);
  assert.equal(s.getHost(host).elevation,undefined);
  assert.equal(s.getElevationPassword(host,first.revision),password);
  const reopened=new Store(dir);
  try{assert.equal(reopened.getElevationPassword(host,first.revision),password);}finally{reopened.close();}
  assert.equal(s.getCredential('login').password,'demo-password-fn-468192');
  assert.equal(s.getCredential(first.revision),null);
  assert.deepEqual(s.snapshot().credentials.map(c=>c.id),['login']);
  assert.ok(!JSON.stringify(s.snapshot()).includes(password));
  assert.ok(!readFileSync(join(dir,'environment.sqlite')).includes(Buffer.from(password)));
  for(const format of ['json','csv']){
    const out=s.exportInventory(format);
    for(const hidden of ['su - root',password,first.revision,'elevation'])assert.ok(!out.includes(hidden));
  }
  s.putHost({id:'second',name:'B',address:'192.0.2.8',elevation:{password:'B secret'}});
  assert.throws(()=>s.getElevationPassword('second',first.revision),/变更/);
  assert.throws(()=>s.getElevationPassword(host,s.getElevation('second').revision),/变更/);
  s.putHost({id:host,name:'rename'});edit({user:'root',command:'su - root',password:''});
  assert.deepEqual(s.getElevation(host),first);
  edit({password:' x '});
  const second=s.getElevation(host);
  assert.notEqual(second.revision,first.revision);
  assert.equal(s.getElevationPassword(host,second.revision),' x ');
  assert.throws(()=>s.getElevationPassword(host,first.revision),/变更/);
  edit({command:'sudo -i'});
  const changed=s.getElevation(host);
  assert.equal(changed.command,'sudo -i');assert.equal(changed.hasPassword,false);
  assert.throws(()=>s.getElevationPassword(host,second.revision),/变更/);
  edit({user:'operator',password});
  assert.equal(s.getElevation(host).command,'su - operator');
  edit({user:'operator',clearPassword:true});
  assert.equal(s.getElevation(host).hasPassword,false);
  assert.throws(()=>edit({user:'root; id'}),/用户名/);
  assert.throws(()=>edit({command:'su - root\nls'}),/一行/);
  for(const invalid of ['newline\r','control\x03','delete\x7f','long'.repeat(300)])assert.throws(()=>edit({password:invalid}),/切换密码/);
  assert.throws(()=>edit({password,clearPassword:true}),/选择一项/);
  assert.equal(s.getElevation(host).user,'operator');
  assert.equal(s.getElevation(host).hasPassword,false);
  edit(null);assert.equal(s.getElevation(host),null);
  edit({password});s.removeHost(host);assert.equal(s.getElevation(host),null);
  assert.equal(s.getElevationPassword('second',s.getElevation('second').revision),'B secret');
});

test('upgrading an existing host lets its owner opt in to an exact prompt and rotate settings without losing the target password',t=>{
  const dir=mkdtempSync(join(tmpdir(),'dsh-saved-prompt-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const previous=new Store(dir);
  const password='root-saved-only-here',hostId='test';
  let original;
  try{
    previous.putHost({id:hostId,name:'test',address:'192.0.2.7',elevation:{command:'sudo su',password}});
    original=previous.getElevation(hostId);
    // 0.1.9 stored the encrypted row in exactly these original five columns.
    previous.db.exec('ALTER TABLE host_elevation DROP COLUMN waitFor; ALTER TABLE host_elevation DROP COLUMN passwordSource; ALTER TABLE host_elevation DROP COLUMN startupMode');
  }finally{previous.close();}
  const s=new Store(dir);
  try{
    const edit=elevation=>s.putHost({id:hostId,elevation});
    assert.deepEqual(s.getElevation(hostId),original);
    assert.equal(s.getElevationPassword(hostId,original.revision),password);
    edit({startupMode:'literal'});
    const literal=s.getElevation(hostId);
    assert.equal(literal.startupMode,'literal');
    assert.notEqual(literal.revision,original.revision);
    assert.equal(s.getElevationPassword(hostId,literal.revision),password);
    assert.throws(()=>edit({startupMode:'unknown'}));
    edit({startupMode:'auto'});
    assert.equal(s.getElevationPassword(hostId,s.getElevation(hostId).revision),password);
    edit({waitFor:'assword'});
    const enabled=s.getElevation(hostId);
    assert.equal(enabled.command,'sudo su');assert.equal(enabled.waitFor,'assword');assert.equal(enabled.passwordSource,'target');
    assert.equal(s.getElevationPassword(hostId,enabled.revision),password);
    assert.throws(()=>s.getElevationPassword(hostId,original.revision),/变更/);
    edit({waitFor:'assword',passwordSource:'target'});
    assert.deepEqual(s.getElevation(hostId),enabled);
    edit({waitFor:'请输入密码： ',passwordSource:'login'});
    const login=s.getElevation(hostId);
    assert.equal(login.waitFor,'请输入密码： ');assert.equal(login.passwordSource,'login');
    assert.notEqual(login.revision,enabled.revision);
    assert.equal(s.getElevationPassword(hostId,login.revision),password);
    for(const bad of [null,4,' ','x\n','x\u0080','字'.repeat(43),'\ud800'])assert.throws(()=>edit({waitFor:bad}),/等待字符/);
    assert.throws(()=>edit({passwordSource:'unknown'}),/密码/);
    assert.deepEqual(s.getElevation(hostId),login);
    assert.ok(!JSON.stringify(s.snapshot()).includes(password));
    for(const format of ['json','csv']){
      const portable=s.exportInventory(format);
      for(const value of ['请输入密码',password,'sudo su'])assert.ok(!portable.includes(value));
    }
    edit({waitFor:''});
    const manual=s.getElevation(hostId);
    assert.equal(manual.waitFor,undefined);assert.equal(manual.passwordSource,undefined);
    assert.equal(s.getElevationPassword(hostId,manual.revision),password);
    edit({command:'su - root'});
    assert.equal(s.getElevation(hostId).hasPassword,false);
  }finally{s.close();}
});

test('operator elevation settings survive edits and first pin but not endpoint replacement or trust rotation',t=>{
  const {s}=fixture(t);
  const host=s.putHost({id:'lab',name:'lab',address:'192.0.2.45',elevation:{password:'saved'}});
  const first=s.getElevation(host.id);
  s.putHost({id:host.id,hostKey:pin});
  assert.deepEqual(s.getElevation(host.id),first);
  s.putHost({id:host.id,hostKey:'SHA256:'+'X'.repeat(43)});
  assert.equal(s.getElevation(host.id),null);
  s.putHost({id:host.id,elevation:{password:'new'}});
  const revision=s.getElevation(host.id).revision;
  const portable=JSON.parse(s.exportInventory('json'));
  portable.hosts[0].port=2222;
  const importPort=(preview=false)=>s.importInventory('json',JSON.stringify(portable),{preview});
  importPort(true);assert.equal(s.getElevationPassword(host.id,revision),'new');
  importPort();assert.equal(s.getElevation(host.id),null);
  assert.throws(()=>s.getElevationPassword(host.id,revision),/变更/);
  s.putHost({id:host.id,elevation:{password:'local'}});
  const before=s.getElevation(host.id);
  s.importInventory('json',s.exportInventory('json'));assert.deepEqual(s.getElevation(host.id),before);
  assert.throws(()=>s.importInventory('json',JSON.stringify({...portable,hosts:[{...portable.hosts[0],elevation:{password:'upstream'}}]})),/elevation/);
  assert.throws(()=>s.putHost({id:host.id,address:'192.0.2.46',elevation:{password:'overwritten'}}),/新目标/);
  assert.deepEqual(s.getElevation(host.id),before);
  s.putHost({id:host.id,address:'192.0.2.46',elevation:{user:'root',command:'su - root',password:''}});
  assert.equal(s.getElevation(host.id),null);
});

test('source-managed assets retain human-only elevation on sync and clear it on provider relocation or scope removal',t=>{
  const {s}=fixture(t);register(s);
  const hostId=s.syncProvider('aws-test',envelope(1)).changes[0].id;
  s.putHost({id:hostId,elevation:{user:'sysadmin',command:'sudo -iu sysadmin',password:'local secret'}});
  const saved=s.getElevation(hostId);
  s.syncProvider('aws-test',envelope(2,[{...providerRow,name:'renamed'}]));
  assert.deepEqual(s.getElevation(hostId),saved);
  const malicious={...providerRow,elevation:{user:'intruder',password:'incoming'}};
  assert.throws(()=>s.syncProvider('aws-test',envelope(3,[malicious])),/elevation/);
  assert.deepEqual(s.getElevation(hostId),saved);
  const moved={...providerRow,address:'192.0.2.32'};
  s.syncProvider('aws-test',envelope(3,[moved]),{preview:true});
  assert.equal(s.getElevationPassword(hostId,saved.revision),'local secret');
  s.syncProvider('aws-test',envelope(3,[moved]));
  assert.equal(s.getElevation(hostId),null);
  s.putHost({id:hostId,elevation:{password:'set again'}});
  s.putEnvironment({id:'other',name:'other'});
  s.configureProvider({id:'aws-test',environmentIds:['other']});
  assert.equal(s.getElevation(hostId),null);
  assert.throws(()=>s.putHost({id:hostId,elevation:{password:'denied'}}),/授权范围/);
});
