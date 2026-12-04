import test from 'node:test';
import assert from 'node:assert/strict';
import {reviewCommandRisk} from '../dsh/risk-review.js';

test('review uses only the supplied operation data and current model selection',async()=>{
  let sent;
  const llm={async *stream(options){
    sent=options;
    yield {type:'block-end',index:0,block:{type:'text',text:'{"level":"low","reason":"查询状态"}'}};
    yield {type:'finish',reason:{kind:'stop'}};
  }};
  const operation={command:'pwd',purpose:'查看当前目录',expectedUser:'operator',cwd:'/tmp'};
  const result=await reviewCommandRisk(llm,{provider:'test',model:'test-model',reasoningEffort:'low'},operation);
  assert.deepEqual(result,{level:'low',reason:'查询状态'});
  assert.equal(sent.model,'test-model');
  assert.equal(sent.reasoningEffort,'low');
  assert.deepEqual(sent.tools,[]);
  assert.equal(sent.messages.length,1);
  assert.deepEqual(JSON.parse(sent.messages[0].content[0].text),operation);
  assert.equal(sent.sessionId,undefined);
});

test('unavailable or malformed independent review is unknown',async()=>{
  assert.equal((await reviewCommandRisk(undefined,{},{})).level,'unknown');
  const llm={async *stream(){
    yield {type:'block-end',index:0,block:{type:'text',text:'not json'}};
    yield {type:'finish',reason:{kind:'stop'}};
  }};
  assert.equal((await reviewCommandRisk(llm,{provider:'p',model:'m'},{})).level,'unknown');
});
