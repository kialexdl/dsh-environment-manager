import test from 'node:test';
import assert from 'node:assert/strict';
import {ChatCommandIntents} from '../dsh/chat-command.js';

function fixture() {
  const target={hostId:'n1',hostName:'计算一',envId:'env',identityId:'ops',address:'192.0.2.1',signature:'one',isDefault:true,user:'alice'};
  const targets=[target], active=[];
  let now=100, member=true,workspace='w';
  const intents=new ChatCommandIntents({targetsForWorkspace:w=>targets.filter(t=>!t.onlyIn || t.onlyIn===w),transport:{listAI:()=>active}},
    {sessionAllowed:chat=>member && chat==='chat',workspaceFor:chat=>member && chat==='chat'?workspace:null},()=>now);
  const text='在计算一执行 cat /etc/resolv.conf';
  const expect={chatId:'chat',hostId:'n1',identityId:'ops',user:'alice',command:'cat /etc/resolv.conf'};
  const observe=(content,source={kind:'user',rpcId:'one'})=>intents.observe({id:'chat'},
    {type:'user/message',data:{role:'user',source,content:[{type:'text',text:content}]}});
  return {intents,text,expect,targets,active,observe,advance:()=>now+=150000,disconnect:()=>member=false,move:id=>workspace=id};
}

test('a literal browser-authored instruction in the active chat authorizes exactly one command and target',()=>{
  const {intents,text,expect,observe}=fixture();
  observe(text);
  assert.equal(intents.consume(expect),false);
  assert.equal(intents.submit('chat',text),true);
  for (const field of ['hostId','identityId','user','command','chatId']) assert.equal(intents.consume({...expect,[field]:'other'}),false);
  assert.equal(intents.consume(expect),true);
  assert.equal(intents.consume(expect),false);
});

test('an API-only instruction, pasted quotation, stale turn or bot cannot consent',()=>{
  for(const kind of ['api','other','quote','mismatch','end','expired','membership','target-change']){
    const {intents,text,expect,targets,observe,advance,disconnect}=fixture();
    if(kind!=='api')intents.submit('chat',kind==='quote'?'如果我说“'+text+'”呢？':text);
    observe(kind==='mismatch'?'请解释 '+text:text,kind==='other'?{kind:'user',rpcId:'one',principal:{kind:'peer'}}:undefined);
    if(kind==='end')intents.observe({id:'chat'},{type:'turn/end'});
    if(kind==='expired')advance();
    if(kind==='membership')disconnect();
    if(kind==='target-change')targets[0].signature='changed';
    assert.equal(intents.consume(expect),false,kind);
  }
});

test('deictic host must be unambiguous; in a multi-node conversation names remain explicit',()=>{
  const {intents,targets,active,text,expect,observe}=fixture();
  targets.push({...targets[0],hostId:'n2',hostName:'计算二',address:'192.0.2.2'});
  const implicit=text.replace('计算一','这台主机');
  assert.equal(intents.submit('chat',implicit),false);
  active.push({id:'one',state:'open',chatId:'chat',hostId:'n1',identityId:'ops'});
  observe(implicit);
  assert.equal(intents.submit('chat',implicit),true);
  active[0].id='replacement';
  assert.equal(intents.consume(expect),false);
  active.push({...active[0],id:'two',hostId:'n2'});
  assert.equal(intents.submit('chat',implicit),false);
  assert.equal(intents.submit('chat',text),true);
  observe(text);
  assert.equal(intents.consume(expect),true);
});

test('owner intent sees only the bound hosts and cannot migrate between workspaces or survive rebinding',()=>{
  const {intents,targets,active,text,expect,observe,move}=fixture();
  targets.push({...targets[0],hostId:'also',envId:'other',onlyIn:'other'});
  active.push({id:'hidden',state:'open',chatId:'chat',hostId:'also',identityId:'ops'});
  const implicit=text.replace('计算一','这台主机');
  assert.equal(intents.submit('chat',implicit),true);
  observe(implicit);
  assert.equal(intents.consume(expect),true);
  assert.equal(intents.submit('chat',text),true);
  observe(text);
  intents.clearBinding('env','w');
  assert.equal(intents.consume(expect),false);
  assert.equal(intents.submit('chat',text),true);
  observe(text);
  move('other');
  assert.equal(intents.consume(expect),false);
});

test('changing one target invalidates both halves of its exact command without disturbing another target',()=>{
  const {intents,text,expect,observe}=fixture();
  intents.submit('chat',text);observe(text);
  intents.clearHost('other');
  assert.equal(intents.consume(expect),true);
  intents.submit('chat',text);observe(text);
  intents.clearHost('n1');
  intents.submit('chat',text);
  assert.equal(intents.consume(expect),false);
  intents.clearHost('n1');
  observe(text);
  assert.equal(intents.consume(expect),false);
});

test('the browser composer attests only an explicit submit on the session that owns the editor',async()=>{
  const {readFile}=await import('node:fs/promises');
  const {runInNewContext}=await import('node:vm');
  const script=await readFile(new URL('../dsh/client.js',import.meta.url),'utf8');
  const root='http://localhost/';
  const handlers=new Map(), posts=[], effects=[], cleanups=[];
  let entry,header;
  const document={baseURI:root,addEventListener:(k,v)=>handlers.set(k,v),removeEventListener:k=>handlers.delete(k)};
  class Element{}
  const editor=Object.assign(new Element(),{innerText:'在计算一执行 cat /etc/resolv.conf',contains:x=>x===editor,querySelector:()=>null,hasAttribute:()=>false});
  const card={querySelector:()=>editor};
  editor.closest=s=>s==='[data-composer-card]'?card:null;
  const win={location:new URL(root),__ModuleLoader__:{load:x=>entry=x}};
  const react={Fragment:Symbol(),createElement:()=>null,useSyncExternalStore:(_,read)=>read(),useEffect:f=>effects.push(f),
    useState:x=>[x,()=>{}]};
  const fetch=async(_,opts)=>{
    if(opts.method==='POST')posts.push(JSON.parse(opts.body));
    return {ok:true,json:async()=>({requests:[]})};
  };
  runInNewContext(script,{window:win,document,Element,URL,fetch,AbortController,clearTimeout,setTimeout:()=>0});
  entry.factory(()=>react).apply({slots:{inject:(_,mount)=>mount(),register:(meta,component)=>{
    if(meta.name==='conversation.session.header.actions')header=component;
  }},layout:{selectPanel:()=>{}}});
  header({sessionId:'session-a'});
  for(const effect of effects)cleanups.push(effect());
  const press=(args={})=>handlers.get('keydown')({isTrusted:true,target:editor,key:'Enter',type:'keydown',...args});
  press({isTrusted:false});press({shiftKey:true});press({isComposing:true});
  assert.equal(posts.length,0);
  press();
  assert.deepEqual(posts,[{action:'submit-command',chatId:'session-a',text:editor.innerText}]);
  editor.innerText='解释一下 cat /etc/resolv.conf';
  press();
  assert.equal(posts.length,1);
  for(const clean of cleanups)clean?.();
});

test('resuming a delayed queue does not renew an expired browser submission',()=>{
  const {intents,text,expect,observe,advance}=fixture();
  assert.equal(intents.submit('chat',text),true);
  advance();
  observe(text);
  assert.equal(intents.consume(expect),false);
});
