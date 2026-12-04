import assert from 'node:assert/strict';
import {Readable} from 'node:stream';
import test from 'node:test';
import {HumanAnswers, ROUTE} from '../dsh/browser-route.js';

test('only a displayed, live scope offer can carry a reusable owner decision',async()=>{
  const answers=new HumanAnswers();
  const peer={principal:{kind:'owner'}};
  const handle=answers.handle({browserPeer:peer,admit:()=>({peer})},{sessionAllowed:chat=>chat==='ops'});
  async function request(payload) {
    const req=Readable.from(payload?[Buffer.from(JSON.stringify(payload))]:[]);
    Object.assign(req,{method:payload?'POST':'GET',url:ROUTE+'?session=ops',headers:{
      'x-dsh-environment-ui':'1',host:'localhost',origin:'http://localhost','content-type':'application/json'
    }});
    const res={writeHead(code){this.code=code;},end(value){this.body=JSON.parse(value);}};
    await handle(req,res);
    return res;
  }
  async function pending(id,scopeOffer,kind='connect'){
    const answer=answers.ask('ops',{id,kind,scopeOffer});
    const rows=(await request()).body.requests;
    const row=rows.find(value=>value.id===id);
    return {answer,post:{id,allow:true,chatId:row.chatId,challenge:row.challenge}};
  }
  const plan=await pending('review-commands',undefined,'command_plan');
  assert.equal((await request(plan.post)).code,409);
  assert.equal((await request({...plan.post,reviewedPlan:false})).code,409);
  assert.equal((await request({...plan.post,reviewedPlan:true})).code,200);
  assert.deepEqual(await plan.answer,{allow:true,reviewedPlan:true});
  const refused=await pending('deny-commands',undefined,'command_plan');
  assert.equal((await request({...refused.post,allow:false})).code,200);
  assert.equal(await refused.answer,false);
  const checked={scope:'configured-commands',includeRoot:true};
  const offer={kind:'configured-commands',policyRevision:'r1',configFile:'approval-exemptions.sudoers'};
  const noOffer=await pending('login-only');
  assert.equal((await request({...noOffer.post,reviewedPlan:true})).code,409);
  assert.equal((await request({...noOffer.post,...checked})).code,409);
  assert.equal((await request(noOffer.post)).code,200);
  assert.equal(await noOffer.answer,true);

  const regular=await pending('configured',offer);
  for(const extra of [checked,{scope:'configured-commands'},{includeRoot:false},{scope:'network-read',includeRoot:false},
    {scope:'all',includeRoot:false},{scope:'host-read',includeRoot:false},{allow:false,scope:'configured-commands',includeRoot:false}]) {
    assert.equal((await request({...regular.post,...extra})).code,409);
  }
  assert.equal((await request({...regular.post,scope:'configured-commands',includeRoot:false})).code,200);
  assert.deepEqual(await regular.answer,{allow:true,scope:'configured-commands',includeRoot:false});

  const root=await pending('scoped-root',{...offer,rootRevision:'r1',rootCommand:'sudo su'});
  assert.equal((await request({...root.post,...checked})).code,200);
  assert.deepEqual(await root.answer,{allow:true,...checked});
  assert.equal((await request({...root.post,...checked})).code,409);
});
