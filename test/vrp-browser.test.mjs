import assert from 'node:assert/strict';
import test from 'node:test';
import {setTimeout as wait} from 'node:timers/promises';
import {readFile} from 'node:fs/promises';
import {runInNewContext} from 'node:vm';
import {createAdmin} from '../web/admin.js';
import {mountTerminal} from '../web/terminal.js';
import {Terminal} from '../web/vendor/xterm.mjs';
import {FitAddon} from '../web/vendor/fit.mjs';

test('source host settings can override and follow a terminal type without resubmitting credentials', async t => {
  const h = {id:'sw',kind:'physical',source:'provider',name:'Switch',terminalType:'bash',identities:[]};
  const data = {hosts:[h],environments:[{id:'lab',name:'Lab'}]};
  const writes = [];
  const fields = {};
  const elements = new Proxy({}, {get:(obj,key)=>obj[key]??={value:''}});
  const form = {
    elements,reportValidity:()=>true,
    querySelector:key=>fields[key]??={},querySelectorAll:()=>[]
  };
  const body = {querySelectorAll:()=>[],querySelector:key=>key==='form'?form:fields[key]??={querySelectorAll:()=>[]}};
  t.mock.method(globalThis,'FormData',function(){
    return new Map(Object.entries(elements).filter(([,field])=>!field.disabled).map(([key,field])=>[key,field.value]));
  });
  let markup;
  const admin=createAdmin({
    getData:()=>data,dialog:(title,html)=>{markup=html;return body;},closeDialog(){},
    api:async(op,{host})=>{assert.equal(op,'host.put');writes.push(host);},
    refresh:async()=>{},feedback(){},report:assert.fail
  });
  for (const [before,after,stored] of [['source','vrp','vrp'],['vrp','source',null]]) {
    admin.inspectHost(h.id);
    elements.terminalType.value=before;
    fields['[data-action="edit"]'].onclick();
    assert.match(markup,/name="terminalType"/);
    assert.match(markup,/普通 display 查询.*ping.*tracert.*默认免逐条审批.*黑白名单.*逐次人工审批/);
    assert.ok(markup.includes('value="'+before+'" selected'));
    elements.terminalType.value=after;
    elements.terminalType.onchange();
    assert.equal(elements.useElevation.disabled,true);
    await form.onsubmit({preventDefault(){}});
    assert.deepEqual(writes.at(-1),{id:h.id,terminalType:stored});
    Object.assign(h,{terminalType:'vrp',sourceTerminalType:'bash'});
  }
  // Manual assets keep their existing physical/virtual classification and saved
  // Linux switch profile when changed to VRP.
  Object.assign(h,{source:'manual',terminalType:'bash',elevation:{user:'admin'},address:'switch.example',port:22,envId:'lab'});
  for (const key of ['envId','address','port','name','kind','terminalType']) elements[key].value=h[key];
  elements.useElevation.checked=true;
  admin.inspectHost(h.id);
  fields['[data-action="edit"]'].onclick();
  assert.equal(elements.useElevation.disabled,false);
  elements.terminalType.value='vrp';
  elements.terminalType.onchange();
  assert.equal(fields['[data-terminal-change]'].hidden,false);
  assert.equal(fields['[data-elevation-toggle]'].hidden,true);
  await form.onsubmit({preventDefault(){}});
  assert.equal(writes.at(-1).kind,'physical');
  assert.equal(writes.at(-1).terminalType,'vrp');
  assert.ok(!Object.hasOwn(writes.at(-1),'elevation'));
});

test('owner console and DSH approval show the selected VRP view without Linux exemptions',async()=>{
  const row={id:'req',hostId:'sw',user:'root',kind:'run',command:'dir',view:'<SW-01>',
    terminalType:'vrp',allowSessionRemember:true,chatId:'chat',scopeOffer:{kind:'configured-commands',rootRevision:'x',rootCommand:'su - root'}};
  const body={querySelectorAll:()=>[],querySelector:()=>({})};
  const admin=createAdmin({getData:()=>({pending:[{id:row.id,action:row}]}),dialog:()=>body});
  admin.reviewApproval(row.id);
  assert.match(body.innerHTML,/华为 VRP/);
  assert.match(body.innerHTML,/&lt;SW-01&gt;/);
  assert.doesNotMatch(body.innerHTML,/su - root|按配置免审/);

  let entry,header;
  const window={location:new URL('http://localhost/'),__ModuleLoader__:{load:x=>entry=x}};
  const react={Fragment:Symbol(),createElement:(type,props,...children)=>({type,props,children}),
    useSyncExternalStore:(_,read)=>read(),useEffect(){},useRef:()=>({}),
    useState:value=>[value?.requests?{requests:[row]}:value,()=>{}]};
  runInNewContext(await readFile(new URL('../dsh/client.js',import.meta.url),'utf8'),
    {window,document:{baseURI:window.location.href},URL});
  entry.factory(()=>react).apply({slots:{
    inject:(name,mount)=>{if(name==='conversation.session.header.actions')mount();},
    register:(_,component)=>{header=component;}
  },layout:{}});
  const slot=header({sessionId:row.chatId});
  const prompt=slot.type(slot.props).children.find(child=>child?.type);
  const contents=JSON.stringify(prompt.type(prompt.props));
  assert.match(contents,/华为 VRP/);
  assert.match(contents,/<SW-01>/);
  assert.match(contents,/本会话允许此命令/);
  assert.doesNotMatch(contents,/su - root|按配置免审/);
  Object.assign(row,{kind:'connect',command:undefined,allowSessionRemember:false});
  admin.reviewApproval(row.id);
  for(const text of [body.innerHTML,JSON.stringify(prompt.type(prompt.props))]){
    assert.match(text,/普通 display 查询.*ping.*tracert.*默认免逐条审批/);
    assert.match(text,/主动发包/);
    assert.match(text,/tracert 最大跳数超过 64 时需逐次人工审批/);
    assert.match(text,/黑白名单.*强制审批/);
    assert.match(text,/风险评估.*仅低风险免审/);
    assert.match(text,/敏感查询.*逐次人工审批.*脱敏/);
    assert.match(text,/当前配置[^。]*默认免逐条审批/);
    assert.match(text,/未脱敏.*原文.*模型.*共享终端/);
    assert.doesNotMatch(text,/当前配置获批后/);
    assert.doesNotMatch(text,/本会话允许此命令/);
  }
  Object.assign(row,{kind:'run',command:'display example-feature',approvalReason:'请核实参数',allowSessionRemember:false});
  const forced=JSON.stringify(prompt.type(prompt.props));
  assert.match(forced,/display example-feature/);
  assert.match(forced,/请核实参数/);
  assert.match(forced,/仅批准本次/);
  assert.doesNotMatch(forced,/本会话允许此命令/);
  // Even a stale remember flag must never offer reuse for configuration reads.
  Object.assign(row,{command:'display current-configuration interface 25GE1/0/1',approvalReason:'全量人工审批',
    rawConfiguration:true,redacted:false,allowSessionRemember:true});
  admin.reviewApproval(row.id);
  for(const text of [body.innerHTML,JSON.stringify(prompt.type(prompt.props))]){
    assert.match(text,/display current-configuration interface 25GE1\/0\/1/);
    assert.match(text,/全量人工审批/);
    assert.match(text,/未脱敏.*模型.*共享终端/);
    assert.match(text,/凭据.*密文.*对话历史/);
    assert.match(text,/仅本次返回原文/);
    assert.doesNotMatch(text,/按配置免审|本会话允许此命令|脱敏后|已脱敏/);
  }
  Object.assign(row,{command:'display diagnostic-information diag.txt',approvalReason:'可能写文件',
    rawConfiguration:false,redacted:true});
  admin.reviewApproval(row.id);
  for(const text of [body.innerHTML,JSON.stringify(prompt.type(prompt.props))]){
    assert.match(text,/可能写文件/);
    assert.match(text,/脱敏后.*地址.*拓扑/);
    assert.doesNotMatch(text,/仅批准本次读取|本会话允许此命令/);
  }
});

test('audit distinguishes automatic queries, automatic diagnostics and protected reads',()=>{
  const rows={},main={querySelector:key=>rows[key]??={},querySelectorAll:()=>[]};
  const audit=[{command:'display version',autoApprovedDisplay:true},{command:'display saved-configuration',redacted:true},
    {command:'tracert -m 12 192.0.2.2',autoApprovedDiagnostic:true},{command:'ping 192.0.2.1'},
    {command:'display current-configuration',rawConfiguration:true,redacted:false},
    {command:'display current-configuration interface 100GE1/1/21',rawConfiguration:true,autoApprovedDisplay:true}]
    .map(details=>({event:'对话调用完成',at:Date.now(),details:{terminalType:'vrp',...details}}));
  const admin=createAdmin({main,getData:()=>({audit}),report:assert.fail});
  admin.render('audit');
  const table=rows['[data-audit-table]'];
  assert.match(table.innerHTML,/普通 display 免审/);
  assert.match(table.innerHTML,/普通诊断免审/);
  assert.match(table.innerHTML,/敏感查询已脱敏/);
  rows['[data-audit-search]'].oninput({target:{value:'原文'}});
  assert.match(table.innerHTML,/display current-configuration/);
  assert.doesNotMatch(table.innerHTML,/已脱敏|saved-configuration|display version/);
  rows['[data-audit-search]'].oninput({target:{value:'免审'}});
  assert.match(table.innerHTML,/display version/);
  assert.match(table.innerHTML,/tracert -m 12/);
  assert.match(table.innerHTML,/current-configuration interface 100GE1\/1\/21/);
  assert.match(table.innerHTML,/当前配置原文（未脱敏）/);
  assert.equal((table.innerHTML.match(/current-configuration/g)??[]).length,1);
  assert.doesNotMatch(table.innerHTML,/ping 192/);
  rows['[data-audit-search]'].oninput({target:{value:'诊断免审'}});
  assert.match(table.innerHTML,/tracert -m 12/);
  assert.doesNotMatch(table.innerHTML,/display version|ping 192/);
});

test('connection and policy pages keep Linux publishing and exemptions separate from VRP',async()=>{
  const target={id:'sw',terminalType:'vrp',name:'Switch'};
  const data={hosts:[target,{id:'vm',name:'Linux'}],connections:[
    {id:'1',hostId:target.id,view:'<SW>',state:'open',devicePrompt:'confirm'},
    {id:'2',hostId:'vm',state:'open'}
  ]};
  const check={elements:{host:{value:'sw'},command:{value:'ping 192.0.2.1'}},querySelector:()=>({})};
  const listing={querySelectorAll:()=>[]};
  const out={};
  const sections={'[data-check-form]':check,'[data-sandbox-out]':out,'[data-ai-conns]':listing,
    '[data-policy-form]':{elements:{scope:{}}}};
  const panel={querySelector:key=>sections[key] || {querySelectorAll:()=>[]}};
  const main={querySelector:()=>panel,querySelectorAll:()=>[]};
  let decision={terminalType:'vrp',allowed:true,approval:{required:true,reason:'主动发包'},exemption:{matched:true}};
  const admin=createAdmin({main,getData:()=>data,report:assert.fail,api:async op=>{
    assert.equal(op,'policy.check');
    return decision;
  }});
  admin.setTab('approvals','connections');
  admin.render('approvals');
  assert.match(listing.innerHTML,/等待人工处理/);
  assert.match(listing.innerHTML,/&lt;SW&gt;/);
  assert.doesNotMatch(listing.innerHTML,/data-row-action="publish" data-key="0"/);
  assert.match(listing.innerHTML,/data-row-action="publish" data-key="1"/);
  admin.setTab('manage','policy');
  admin.render('manage');
  assert.match(panel.innerHTML,/普通 display 查询.*ping.*tracert.*默认免逐条审批/);
  assert.match(panel.innerHTML,/tracert 最大跳数超过 64 时需逐次人工审批/);
  assert.match(panel.innerHTML,/当前配置[^。]*默认免逐条审批/);
  assert.match(panel.innerHTML,/未脱敏.*模型.*共享终端/);
  assert.match(check.elements.command.placeholder,/display version/);
  await check.onsubmit({preventDefault(){}});
  assert.match(out.innerHTML,/每次需人工审批/);
  assert.doesNotMatch(out.innerHTML,/免审直接放行/);
  for(const command of ['ping -a 192.0.2.1 192.0.2.2','tracert -a 192.0.2.1 -m 12 192.0.2.2']){
    check.elements.command.value=command;
    decision={terminalType:'vrp',allowed:true,category:'diagnostic',command,
      reason:'普通诊断默认免逐条审批',approval:{required:false,autoApproveDiagnostic:true}};
    await check.onsubmit({preventDefault(){}});
    assert.match(out.innerHTML,/普通诊断.*连接授权后默认免逐条审批/);
    assert.ok(out.innerHTML.includes(command));
    assert.doesNotMatch(out.innerHTML,/每次需人工审批|普通 display|可按查询策略申请/);
    decision.approval.aiReviewEnabled=true;
    await check.onsubmit({preventDefault(){}});
    assert.match(out.innerHTML,/风险评估.*仅低风险免审.*人工审批/);
    assert.doesNotMatch(out.innerHTML,/默认免逐条审批/);
    Object.assign(decision.approval,{required:true,reason:'主机强制审批'});
    await check.onsubmit({preventDefault(){}});
    assert.match(out.innerHTML,/每次需人工审批.*主机强制审批/);
    assert.doesNotMatch(out.innerHTML,/默认免逐条审批|低风险免审/);
  }
  check.elements.command.value='  DISPLAY  INTERFACE BRIEF | include UP ';
  decision={terminalType:'vrp',allowed:true,command:'display interface brief | include UP',
    reason:'设备查询',approval:{required:false,autoApproveDisplay:true},exemption:{matched:false}};
  await check.onsubmit({preventDefault(){}});
  assert.match(out.innerHTML,/拟发送命令/);
  assert.match(out.innerHTML,/display interface brief \| include UP/);
  assert.match(out.innerHTML,/设备是否支持/);
  assert.match(out.innerHTML,/连接授权后默认免逐条审批/);
  assert.doesNotMatch(out.innerHTML,/每次需人工审批/);
  check.elements.command.value='display example-feature | include UP | count';
  decision={terminalType:'vrp',allowed:true,command:check.elements.command.value,
    approval:{required:false,autoApproveDisplay:true,aiReviewEnabled:true}};
  await check.onsubmit({preventDefault(){}});
  assert.match(out.innerHTML,/风险评估.*仅低风险免审.*人工审批/);
  assert.match(out.innerHTML,/display example-feature \| include UP \| count/);
  assert.doesNotMatch(out.innerHTML,/每次需人工审批|脱敏|默认免逐条审批/);
  decision.approval={required:true,autoApproveDisplay:true,reason:'主机强制审批'};
  await check.onsubmit({preventDefault(){}});
  assert.match(out.innerHTML,/每次需人工审批.*主机强制审批/);
  assert.doesNotMatch(out.innerHTML,/默认免逐条审批|低风险免审/);
  check.elements.command.value='dir';
  decision={terminalType:'vrp',allowed:true,command:'dir',approval:{required:false},exemption:{matched:true}};
  await check.onsubmit({preventDefault(){}});
  assert.match(out.innerHTML,/可按查询策略申请/);
  assert.doesNotMatch(out.innerHTML,/免审|免逐条审批/);
  check.elements.command.value='display current-configuration interface 100GE1/1/21';
  decision={terminalType:'vrp',allowed:true,category:'configuration',command:check.elements.command.value,
    rawConfiguration:true,redacted:false,approval:{required:false,autoApproveDisplay:true}};
  await check.onsubmit({preventDefault(){}});
  assert.match(out.innerHTML,/连接授权后默认免逐条审批/);
  assert.match(out.innerHTML,/未脱敏.*模型.*共享终端/);
  assert.doesNotMatch(out.innerHTML,/每次需人工审批|批准后|本次批准|脱敏后|已脱敏/);
  decision.approval.aiReviewEnabled=true;
  await check.onsubmit({preventDefault(){}});
  assert.match(out.innerHTML,/风险评估.*仅低风险免审.*人工审批/);
  assert.match(out.innerHTML,/未脱敏.*模型.*共享终端/);
  assert.doesNotMatch(out.innerHTML,/每次需人工审批|默认免逐条审批|批准后/);
  check.elements.command.value='display current-configuration | in vpn';
  decision={terminalType:'vrp',allowed:true,category:'configuration',command:'display current-configuration | include vpn',
    rawConfiguration:true,redacted:false,approval:{required:true,reason:'全量人工审批'}};
  await check.onsubmit({preventDefault(){}});
  assert.match(out.innerHTML,/每次需人工审批.*全量人工审批/);
  assert.match(out.innerHTML,/未脱敏.*模型.*共享终端/);
  assert.doesNotMatch(out.innerHTML,/脱敏后|已脱敏|免逐条审批/);
  check.elements.command.value='display saved-configuration';
  decision={terminalType:'vrp',allowed:true,category:'configuration',command:check.elements.command.value,
    approval:{required:true,reason:'全量人工审批'}};
  await check.onsubmit({preventDefault(){}});
  assert.match(out.innerHTML,/每次需人工审批/);
  assert.match(out.innerHTML,/全量人工审批/);
  assert.match(out.innerHTML,/脱敏/);
  assert.match(out.innerHTML,/地址.*拓扑/);
  check.elements.command.value='display history-command';
  decision={terminalType:'vrp',allowed:true,redacted:true,command:check.elements.command.value,
    approval:{required:false,autoApproveDisplay:true}};
  await check.onsubmit({preventDefault(){}});
  assert.match(out.innerHTML,/每次需人工审批/);
  assert.match(out.innerHTML,/脱敏/);
  assert.doesNotMatch(out.innerHTML,/免逐条审批/);
  decision={terminalType:'vrp',allowed:false,reason:'禁止写入 <file>',command:'sensitive',
    approval:{required:true,reason:'不应显示'}};
  await check.onsubmit({preventDefault(){}});
  assert.match(out.innerHTML,/禁止写入 &lt;file&gt;/);
  assert.doesNotMatch(out.innerHTML,/每次需人工审批|拟发送命令|sensitive|不应显示/);
});

test('shared VRP view retains command history, announces human prompts, and hides Linux actions',async t=>{
  class Element extends EventTarget {
    children=[];dataset={};style={setProperty(){}};classList={toggle(){}};clientWidth=1200;clientHeight=720;
    get firstElementChild(){return this.children[0];}
    get lastElementChild(){return this.children.at(-1);}
    get isConnected(){return Boolean(this.parent);}
    append(...nodes){for(const node of nodes){node.parent=this;this.children.push(node);}}
    replaceChildren(...nodes){this.children=[];this.append(...nodes);}
    setAttribute(key,value){this[key]=value;}
    before(...nodes){this.parent.children.splice(this.parent.children.indexOf(this),0,...nodes);}
    querySelectorAll(){return [];}
    remove(){this.parent=null;}
    click(){if(!this.disabled)this.dispatchEvent(new Event('click'));}
  }
  const nodes=[];
  const find=label=>nodes.find(n=>n.textContent===label || n.className===label);
  const document=Object.assign(new EventTarget(),{
    documentElement:new Element(),createElement(){const n=new Element();nodes.push(n);return n;}
  });
  const replacements={document,ResizeObserver:class{observe(){}disconnect(){}},getComputedStyle:()=>({getPropertyValue:()=>''})};
  for(const [name,value] of Object.entries(replacements)){
    const old=Object.getOwnPropertyDescriptor(globalThis,name);
    Object.defineProperty(globalThis,name,{value,configurable:true});
    t.after(()=>old?Object.defineProperty(globalThis,name,old):delete globalThis[name]);
  }
  t.mock.method(Terminal.prototype,'open',()=>{});
  t.mock.method(Terminal.prototype,'focus',()=>{});
  t.mock.method(FitAddon.prototype,'fit',()=>{});
  const s={id:'s',hostId:'sw',chatId:'chat',state:'open',shared:true,user:'root',terminalType:'vrp',
    controlMode:'observe',controlEpoch:0,view:'<SW>',terminalState:'ready'};
  const snapshot={hosts:[{id:'sw',name:'Switch',terminalType:'vrp',elevation:{user:'admin'}}],connections:[s]};
  const calls=[];
  async function api(op,args) {
    calls.push(op);
    if(op==='terminal.list')return [];
    if(op==='terminal.attachManaged')return {...s};
    if(op==='terminal.read')return {...s,data:'',offset:0,
      recentCommands:args.lastCommandId?undefined:[{id:'1',command:'display version',user:'root'}]};
    if(op==='terminal.takeControl')return {...s,controlMode:'manual',controlEpoch:1,controlToken:'local',controlOffset:0};
    if(op==='terminal.releaseControl')return {...s,controlMode:'observe',controlEpoch:2};
  }
  const dispose=await mountTerminal(new Element(),api,{snapshot,storageKey:'vrp',sharedConnection:'s'});
  t.after(dispose);
  async function until(check){
    for(let n=0;n<150;n++){if(check())return;await wait(20);}
    assert.fail('Not observed '+check);
  }
  await until(()=>find('et-command-line')?.textContent==='display version');
  assert.equal(find('文件').hidden,true);
  assert.equal(find('et-password-picker').hidden,true);
  assert.equal(find('切换到 admin'),undefined);
  assert.equal(find('打开文件浏览器'),undefined);
  assert.match(find('et-address').textContent,/华为 VRP.*<SW>/);
  s.devicePrompt='confirm';
  await until(()=>find('et-state').textContent.includes('确认'));
  find('et-control').click();
  await until(()=>find('et-control').textContent==='交还 AI');
  assert.equal(find('粘贴密码 ▾').disabled,true);
  assert.equal(find('快捷命令').disabled,false);
  Object.assign(s,{devicePrompt:null,controlMode:'manual',controlEpoch:1,view:'[*SW]',pendingConfiguration:true});
  await until(()=>find('et-address').textContent.includes('[*SW]') && find('et-state').textContent.includes('待提交'));
  Object.assign(s,{view:'<SW>',pendingConfiguration:false});
  await until(()=>find('et-state').textContent==='已就绪');
  find('et-control').click();
  await until(()=>find('et-control').textContent==='接管输入' && !find('et-control').disabled);
  assert.equal(find('快捷命令').disabled,true);
  assert.ok(!calls.some(op=>/files|password|elevate|terminal.input/.test(op)));
});
