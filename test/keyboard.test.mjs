import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {keyboardAnswer,inputsSchema} from '../lib/keyboard.mjs';
import {apply} from '../dsh/host.js';
import {guideInteraction} from '../lib/terminal-keyboard.mjs';

test('interaction hints follow current permissions without copying an input, prompt or token',()=>{
  const guide=options=>{
    const result=guideInteraction({status:'running',output:'private-value',inputToken:'old-token',...options});
    assert.doesNotMatch(result.nextStep,/private-value|old-token/);
    return result.nextStep;
  };
  assert.match(guide({canKeyboard:true,canInput:false}),/env_interact.*inputs.*Enter/);
  assert.match(guide({canInput:true}),/text 和 enter=true/);
  assert.match(guide({canKeyboard:true,interruptOnly:true}),/单独发送.*Ctrl\+C/);
  assert.match(guide({activity:'authentication_prompt',canKeyboard:true}),/操作者.*勿提交密码/);
  assert.match(guide({keyboardAccess:'denied'}),/禁止.*接管/);
  assert.match(guide({mode:'native',activity:'possible_input'}),/勿重复.*首次启动时选 mode="isolated"/);
  assert.match(guide({foregroundShell:{ready:false}}),/核对.*勿重发.*su -s/);
  assert.match(guide({dispatch:'managed-user'}),/shellReady=true.*env_run/);
  assert.match(guide({status:'taken_over'}),/等待操作者交还/);
  assert.match(guide({status:'unknown'}),/勿重发/);
  assert.match(guide({hasMore:true,canKeyboard:true}),/cursor.*env_terminal_state/);
  assert.deepEqual(guideInteraction({status:'completed',exitCode:0}),{status:'completed',exitCode:0});
});

const answer=(...inputs)=>keyboardAnswer({inputs});
const key=name=>({key:name});

test('keyboard serializes an ordered sequence, keeping literal text separate from named controls',()=>{
  assert.deepEqual(answer(key('Escape'),{text:':q!'},key('Enter')),{
    bytes:'\x1b:q!\r',label:'[Escape] → ":q!" → [Enter]',texts:[':q!']
  });
  assert.equal(answer(key('Esc'),{text:'q'},key('Return')).bytes,'\x1bq\r');
  assert.equal(answer({text:'\\n\\x03'}).bytes,'\\n\\x03');
  const sample=answer({text:'中文'},key('Space'),key('Left'),key('Backspace'),{text:'[Enter]'});
  assert.equal(sample.bytes,'中文 \x1b[D\x7f[Enter]');
  assert.equal(sample.label,'"中文" → [Space] → [ArrowLeft] → [Backspace] → "[Enter]"');
  assert.deepEqual(sample.texts,['中文','[Enter]']);
  assert.equal(answer(...['Tab','ArrowDown','Up','ArrowRight','Home','End','PageUp','PageDown','Insert','Delete'].map(key)).bytes,
    '\t\x1b[B\x1b[A\x1b[C\x1b[H\x1b[F\x1b[5~\x1b[6~\x1b[2~\x1b[3~');
  for(const name of inputsSchema.items.properties.key.enum)assert.ok(answer(key(name)).bytes.length>0,name);
});

test('interrupt, EOF and suspend are standalone only, with no bytes after a submit',()=>{
  for(const [name,byte] of [['Ctrl+C','\x03'],['Ctrl+D','\x04'],['Ctrl+Z','\x1a']]){
    assert.equal(answer(key(name)).bytes,byte);
    assert.throws(()=>answer({text:'x'},key(name)),/单独/);
    assert.throws(()=>answer(key(name),key('Enter')),/单独/);
  }
  for(const name of ['Enter','Return'])assert.throws(()=>answer(key(name),{text:'x'}),/末尾/);
  assert.equal(answer(key('Ctrl+A'),key('Ctrl+U')).bytes,'\x01\x15');
});

test('keyboard bounds are enforced on the full UTF-8 wire sequence',()=>{
  assert.equal(answer(...Array(32).fill(key('Tab'))).bytes.length,32);
  assert.throws(()=>answer(...Array(33).fill(key('Tab'))),/32/);
  assert.equal(Buffer.byteLength(answer({text:'中'.repeat(341)},key('Enter')).bytes),1024);
  assert.throws(()=>answer({text:'中'.repeat(341)},key('ArrowUp')),/1024/);
  assert.throws(()=>answer({text:'😀'.repeat(257)}),/1024/);
  assert.throws(()=>answer({text:'a'.repeat(1024)},{text:'b'}),/1024/);
});

test('keyboard rejects ambiguous shapes, injected control characters and unknown keys',()=>{
  for(const bad of [[],{},'abc',null,undefined,new Array(1)])
    assert.throws(()=>keyboardAnswer({inputs:bad}),/inputs/);
  for(const bad of [null,[],{},'x',1,{key:'Enter',text:'x'},{key:'Space',extra:1},{text:'x',enter:false},
    {text:1},{text:''},{text:'\x00'},{text:'\x1b'},{text:'\n'},{text:'x\r'},{text:'\u007f'},{text:'\u009b'},
    {text:'\u200d'},{text:'\u2028'},{text:'\u2029'},{text:'\u202e'},{text:'\ud800'},
    key('Ctrl+M'),key('Ctrl+J'),key('toString'),key('constructor'),key('__proto__'),key(null),key(['Enter'])])
    assert.throws(()=>answer(bad),/inputs/);
  for(const conflict of [{key:'Space'},{text:'x'},{enter:false}])
    assert.throws(()=>keyboardAnswer({inputs:[key('Enter')],...conflict}),/互斥/);
});

test('the host registers keyboard input without applying command-plan limits or changing legacy arguments',async t=>{
  const dir=await mkdtemp(join(tmpdir(),'env-keyboard-host-'));
  const agent={id:'chat',session:{id:'chat'}},cleanups=[],definitions=new Map();
  let hint;
  const ctx={
    agents:{get:()=>agent},
    workspaceRegistry:{list:()=>[{id:'w',path:dir,sessionIds:[agent.id]}],archivedSessionIds:[]},
    tools:{register(tool){definitions.set(tool.name,tool);},executable:name=>definitions.get(name)},
    systemPrompt:{section(s){hint=s.text;}},
    inject(keys,run){if(keys.every(k=>this[k]))run(this);},
    on(){},provide(name,value){this[name]=value;},effect(create){cleanups.push(create());}
  };
  t.after(async()=>{
    for(const cleanup of cleanups.reverse())await cleanup?.();
    await rm(dir,{recursive:true,force:true});
  });
  await apply(ctx,{dataDir:dir,consolePort:0});
  const tool=definitions.get('env_interact');
  assert.deepEqual(tool.parameters.required,['hostId','identityId','runId','inputToken']);
  const keyboard=tool.parameters.properties.inputs;
  assert.deepEqual(keyboard,{
    type:'array',description:inputsSchema.description,
    items:{type:'object',additionalProperties:false,properties:{
      key:{type:'string',enum:inputsSchema.items.properties.key.enum},
      text:{type:'string',description:inputsSchema.items.properties.text.description}
    }}
  });
  assert.deepEqual([inputsSchema.minItems,inputsSchema.maxItems],[1,32]);
  assert.deepEqual([inputsSchema.items.minProperties,inputsSchema.items.maxProperties],[1,1]);
  const prompt=hint({scope:agent,agent,toolSet:{}});
  for(const field of ['canKeyboard','keyboardAccess','interruptOnly','inputs','canInput'])assert.ok(prompt.includes(field),field);
  // Check the actual examples supplied to the model, including nested items.
  // They must pass host validation and reach inventory lookup unchanged.
  const examples=[...prompt.matchAll(/\{"hostId":.*?\}(?=[。，])/gu)].map(m=>m[0]);
  const exampleTools=['env_run','env_terminal_state','env_interact','env_interact'];
  assert.equal(examples.length,exampleTools.length);
  for(const [index,example] of examples.entries()){
    const definition=definitions.get(exampleTools[index]);
    assert.ok(definition.description.includes(example));
    const args=JSON.parse(example);
    assert.equal(args.hostId,'H');
    assert.equal(args.identityId,'I');
    await assert.rejects(definition.execute(args,{agent}),/节点或登录身份不存在/);
  }
  assert.equal(keyboardAnswer(JSON.parse(examples[2])).bytes,'1\r');
  assert.deepEqual(JSON.parse(examples[3]),{
    hostId:'H',identityId:'I',runId:'R',inputToken:'T',text:'1',enter:true,timeout:2
  });
  for(const part of ['result.canKeyboard=true','canInput=false','result.inputToken','result.runId','result.cursor',
    'session.effectiveUser','result.shellReady=true','commandExited=false','result.nextStep','JSON.parse'])
    assert.ok(prompt.includes(part),part);
  const invoke=args=>tool.execute({hostId:'missing',identityId:'login',runId:'task',inputToken:'token',...args},{agent});
  // A valid call reaches inventory resolution. No node is configured.
  for(const args of [{inputs:[key('Ctrl+C')]},{inputs:Array(32).fill(key('Space'))},{text:'yes',enter:true},{key:'Enter'}])
    await assert.rejects(invoke(args),/节点或登录身份不存在/);
  for(const inputs of [[],null,Array(33).fill(key('Space')),'x',['cmd'],[key('invalid')]])
    await assert.rejects(invoke({inputs}),/工具参数无效|inputs/);
  await assert.rejects(invoke({inputs:[key('Escape')],enter:false}),/互斥/);
  for(const malformed of [{},{key:'ArrowUp'},{inputs:['Enter']},{keys:['Enter']},{text:'abc',key:'Enter'}]){
    await assert.rejects(invoke(malformed),error=>error.message.includes(examples[2]) && error.message.includes(examples[3]));
  }
  await assert.rejects(tool.execute({hostId:'missing',identityId:'login',runId:'task',inputs:[key('Enter')]},{agent}),/result.inputToken/);
});
