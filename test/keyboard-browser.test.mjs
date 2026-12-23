import test from 'node:test';
import assert from 'node:assert/strict';
import {Readable} from 'node:stream';
import {readFile} from 'node:fs/promises';
import {runInNewContext} from 'node:vm';
import {HumanAnswers, ROUTE} from '../dsh/browser-route.js';
import {createAdmin} from '../web/admin.js';

test('keyboard grants require a live matching offer, never an ordinary terminal reply',async()=>{
  const answers=new HumanAnswers();
  const peer={principal:{kind:'owner'}};
  const handle=answers.handle({browserPeer:peer,admit:()=>({peer})},{sessionAllowed:id=>id==='chat'});
  async function request(payload) {
    const req=Object.assign(Readable.from(payload?[Buffer.from(JSON.stringify(payload))]:[]),{
      method:payload?'POST':'GET',url:ROUTE+'?session=chat',
      headers:{'x-dsh-environment-ui':'1',host:'localhost',origin:'http://localhost','content-type':'application/json'}
    });
    const res={writeHead(code){this.code=code;},end(body){this.data=JSON.parse(body);}};
    await handle(req,res);
    return res;
  }
  async function prompt(id,options={}) {
    const answer=answers.ask('chat',{id,kind:'terminal_reply',keyboard:true,allowSessionKeyboard:true,...options});
    const row=(await request()).data.requests.find(item=>item.id===id);
    return {answer,send:async extra=>(await request({id,chatId:'chat',challenge:row.challenge,allow:true,...extra})).code};
  }
  for(const options of [{kind:'run'},{keyboard:false},{allowSessionKeyboard:false}]) {
    const once=await prompt('once',options);
    assert.equal(await once.send({keyboard:'session'}),409);
    assert.equal(await once.send({}),200);
    assert.equal(await once.answer,true);
  }
  const grant=await prompt('grant');
  for(const other of [{scope:'configured-commands'}, {includeRoot:false}, {rememberCommand:true},
    {keyboard:'deny'}, {keyboard:'invalid'}, {allow:false}, {challenge:'wrong'}, {chatId:'other'}]){
    assert.equal(await grant.send({keyboard:'session',...other}),409);
  }
  assert.equal(await grant.send({keyboard:'session'}),200);
  assert.deepEqual(await grant.answer,{allow:true,keyboard:'session'});
  assert.equal(await grant.send({keyboard:'session'}),409);
  const deny=await prompt('deny',{allowSessionKeyboard:false});
  assert.equal(await deny.send({allow:false,keyboard:'deny'}),200);
  assert.deepEqual(await deny.answer,{allow:false,keyboard:'deny'});
});

test('hosted approval prompt keeps current input and connection-wide choices separate',async()=>{
  const source=await readFile(new URL('../dsh/client.js',import.meta.url),'utf8');
  const row={id:'k',chatId:'chat',kind:'terminal_reply',keyboard:true,allowSessionKeyboard:true,
    command:'Task\nEscape + ":q!" + Enter',challenge:'active',reason:'keyboard risk'};
  const posts=[];
  let entry,header;
  const win={location:new URL('http://localhost/'),__ModuleLoader__:{load:x=>entry=x}};
  const react={
    Fragment:Symbol(),createElement:(type,props,...children)=>({type,props,children}),
    useSyncExternalStore:(_,read)=>read(),useEffect(){},useRef:()=>({}),
    useState:value=>[value?.requests?{requests:[row]}:value,()=>{}]
  };
  const fetch=async(_,opts)=>{posts.push(JSON.parse(opts.body));return {ok:true};};
  runInNewContext(source,{window:win,document:{baseURI:win.location.href},URL,fetch});
  entry.factory(()=>react).apply({slots:{
    inject:(name,mount)=>{if(name==='conversation.session.header.actions')mount();},
    register:(_,component)=>{header=component;}
  },layout:{}});
  function render(){
    const slot=header({sessionId:'chat'});
    const prompt=slot.type(slot.props).children.find(child=>child?.type);
    const dialog=prompt.type(prompt.props);
    const buttons=dialog.children.find(child=>child?.type==='div').children.filter(Boolean);
    return Object.fromEntries(buttons.map(btn=>[btn.children[0],btn.props.onClick]));
  }
  const buttons=render();
  await buttons['仅发送本次按键']();
  await buttons['本连接允许助手按键']();
  await buttons['本连接禁止助手按键']();
  const base={id:'k',chatId:'chat',challenge:'active'};
  assert.deepEqual(posts,[{...base,allow:true},{...base,allow:true,keyboard:'session'},{...base,allow:false,keyboard:'deny'}]);
  row.allowSessionKeyboard=false;
  assert.equal(render()['本连接允许助手按键'],undefined);
  row.keyboard=false;
  assert.equal(render()['本连接禁止助手按键'],undefined);
});

test('console escapes keyboard previews and exposes only the choices offered by the server',()=>{
  const requests=[];
  const action={kind:'terminal_reply',keyboard:true,allowSessionKeyboard:true,command:'editor',replyLabel:'<test>  Enter'};
  const body={
    buttons:{},querySelectorAll(){return [];},
    querySelector(selector){return this.buttons[selector]??={};}
  };
  const admin=createAdmin({
    getData:()=>({pending:[{id:'keyboard',action}]}),
    dialog:()=>body,closeDialog(){},feedback(){},refresh:async()=>{},report:assert.fail,
    api:async(op,args)=>{requests.push({op,args});return {status:args.allow?'approved':'rejected'};}
  });
  admin.reviewApproval('keyboard');
  assert.match(body.innerHTML,/&lt;test&gt;  Enter/);
  assert.match(body.innerHTML,/命令黑白名单无法逐条检查/);
  assert.match(body.innerHTML,/data-action="allowKeyboard"/);
  body.buttons['[data-action="allowKeyboard"]'].onclick();
  assert.deepEqual(requests,[{op:'access.decide',args:{id:'keyboard',allow:true,keyboard:'session'}}]);
  action.allowSessionKeyboard=false;
  admin.reviewApproval('keyboard');
  assert.doesNotMatch(body.innerHTML,/data-action="allowKeyboard"/);
  assert.match(body.innerHTML,/data-action="denyKeyboard"/);
});

test('the connection list resets the exact chat and account, including a denied keyboard',async t=>{
  // Confirmations use an empty HTML form. Node's FormData does not accept a form.
  t.mock.method(globalThis,'FormData',function(){return new Map();});
  const target={chatId:'selected',hostId:'h',identityId:'ops'};
  const grant={...target,keyboardAccess:'denied'};
  const data={
    grants:[{...target,chatId:'other',keyboardAccess:'allowed'},grant],
    connections:[{...target,id:'active',state:'open'}]
  };
  const calls=[];
  const reset={dataset:{rowAction:'revokeKeyboard',key:'0'}};
  const listing={querySelectorAll:()=>[reset]};
  const placeholder={querySelectorAll:()=>[]};
  const panel={querySelector:key=>key==='[data-ai-conns]'?listing:placeholder};
  const main={querySelector:()=>panel,querySelectorAll:()=>[]};
  const form={querySelector:()=>({}),reportValidity:()=>true};
  const admin=createAdmin({
    main,getData:()=>data,dialog:()=>({querySelector:()=>form}),closeDialog(){},feedback(){},
    refresh:async()=>{},report:assert.fail,api:async(op,args)=>calls.push({op,args})
  });
  admin.setTab('approvals','connections');
  for(const [value,caption] of [['denied','解除键盘禁用'],['allowed','撤销键盘授权']]){
    grant.keyboardAccess=value;
    admin.render('approvals');
    assert.ok(listing.innerHTML.includes(caption));
    reset.onclick();
    await form.onsubmit({preventDefault(){}});
    assert.deepEqual(calls.pop(),{op:'access.revokeKeyboard',args:target});
  }
  grant.keyboardAccess='ask';
  admin.render('approvals');
  assert.doesNotMatch(listing.innerHTML,/revokeKeyboard/);
});
