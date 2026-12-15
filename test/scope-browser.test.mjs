import assert from 'node:assert/strict';
import { randomBytes, timingSafeEqual } from 'node:crypto';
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

  async function pendingRun(id,extra={}){
    const answer=answers.ask('ops',{id,kind:'run',command:'rm -rf /tmp/a',...extra});
    const rows=(await request()).body.requests;
    const row=rows.find(value=>value.id===id);
    return {answer,post:{id,allow:true,chatId:row.chatId,challenge:row.challenge}};
  }
  const forcedRun=await pendingRun('forced-run');
  assert.equal((await request({...forcedRun.post,rememberCommand:true})).code,409);
  assert.equal((await request(forcedRun.post)).code,200);
  assert.equal(await forcedRun.answer,true);

  const rememberRun=await pendingRun('remember-run',{allowSessionRemember:true,scopeOffer:offer});
  assert.equal((await request({...rememberRun.post,allow:false,rememberCommand:true})).code,409);
  assert.equal((await request({...rememberRun.post,rememberCommand:true,scope:'configured-commands',includeRoot:false})).code,409);
  assert.equal((await request({...rememberRun.post,rememberCommand:true})).code,200);
  assert.deepEqual(await rememberRun.answer,{allow:true,rememberCommand:true});
});

test('0.2.3 chat approval route accepts verified desktop session and rejects invalid, duplicate, revoked, or cross-origin approvals', async () => {
  const answers = new HumanAnswers();
  const secret = randomBytes(32).toString('base64url');
  const expected = Buffer.from(secret, 'ascii');
  const desktopController = new AbortController();
  const desktopPeer = { principal: { kind: 'owner' }, signal: desktopController.signal };
  const apiPeer = { principal: { kind: 'owner' }, signal: new AbortController().signal };
  const desktopCookie = 'dsh-desktop-session=' + secret;
  const apiCookie = 'dsh-auth-' + 'c'.repeat(43) + '=v2.YXBp.' + 'd'.repeat(43);

  const authentication = {
    authenticate({ headers }) {
      const cookie = headers.cookie;
      if (typeof cookie !== 'string') return { rejection: 401 };
      let value;
      for (const part of cookie.split(';')) {
        const equals = part.indexOf('=');
        if (equals < 0 || part.slice(0, equals).trim() !== 'dsh-desktop-session') continue;
        if (value !== undefined) return { rejection: 401 };
        value = part.slice(equals + 1).trim();
      }
      if (value === undefined || !/^[A-Za-z0-9_-]{43}$/u.test(value)) return { rejection: 401 };
      const actual = Buffer.from(value, 'ascii');
      return actual.length === expected.length && timingSafeEqual(actual, expected) && !desktopPeer.signal.aborted
        ? { peer: desktopPeer } : { rejection: 401 };
    }
  };

  const handle = answers.handle({}, { sessionAllowed: chat => chat === 'ops' }, undefined, authentication);

  async function request(payload, { peer = desktopPeer, cookie = desktopCookie, origin = null } = {}) {
    const req = Readable.from(payload ? [Buffer.from(JSON.stringify(payload))] : []);
    Object.assign(req, {
      method: payload ? 'POST' : 'GET',
      url: ROUTE + '?session=ops',
      headers: {
        'x-dsh-environment-ui': '1',
        host: '127.0.0.1:33221',
        'content-type': 'application/json',
        ...(cookie === null ? {} : { cookie }),
        ...(origin === null ? {} : { origin })
      }
    });
    const res = { writeHead(code) { this.code = code; }, end(value) { this.raw = String(value); this.body = JSON.parse(value); } };
    await handle(req, res, peer);
    return res;
  }

  const pendingAnswer = answers.ask('ops', { id: 'desk-1', kind: 'run', command: 'rm -rf /tmp/cache', allowSessionRemember: true });
  const listRes = await request(null);
  assert.equal(listRes.code, 200);
  assert.equal(listRes.body.requests.length, 1);
  assert.equal(listRes.raw.includes(secret), false);
  const row = listRes.body.requests[0];
  const approvePayload = { id: row.id, chatId: row.chatId, challenge: row.challenge, allow: true, rememberCommand: true };

  // Negative checks must reject without consuming the challenge or leaking the secret
  for (const opts of [
    { origin: 'https://evil.example' },
    { cookie: 'dsh-desktop-session=' + randomBytes(32).toString('base64url') },
    { cookie: null },
    { cookie: desktopCookie + '; ' + desktopCookie },
    { cookie: 'dsh-desktop-session=bad; ' + desktopCookie },
    { peer: apiPeer, cookie: desktopCookie },
    { peer: apiPeer, cookie: apiCookie },
  ]) {
    const denied = await request(approvePayload, opts);
    assert.equal(denied.code, 403);
    assert.equal(denied.raw.includes(secret), false);
  }

  // Valid desktop approval succeeds
  const ok = await request(approvePayload);
  assert.equal(ok.code, 200);
  assert.deepEqual(await pendingAnswer, { allow: true, rememberCommand: true });

  // Revoked desktop peer is rejected
  desktopController.abort();
  assert.equal((await request(null)).code, 403);
});


test('cross-session notices expose only live summaries and open the exact original request',async()=>{
  const answers=new HumanAnswers();
  const owner={principal:{kind:'owner'}};
  let peer=owner, bound=true;
  const handle=answers.handle({browserPeer:owner,admit:()=>({peer})},{sessionAllowed:id=>id!=='archived'});
  const expiresAt=Date.now()+120000;
  const abort=new AbortController();
  const ask=(chatId,id,current)=>answers.ask(chatId,{id,kind:'run',expiresAt,command:'private command',user:'private user'},
    abort.signal,current);
  const waiting=[ask('A','one',()=>bound),ask('A','two'),ask('B','three'),ask('archived','four')];
  async function get(query){
    const req=Object.assign(Readable.from([]),{method:'GET',url:ROUTE+query,headers:{host:'localhost'}});
    const res={writeHead(status){this.status=status;},end(body){this.json=JSON.parse(body);}};
    await handle(req,res);
    return res;
  }
  try{
    peer={principal:{kind:'owner'}};
    assert.equal((await get('?view=pending')).status,403);
    peer=owner;
    assert.deepEqual((await get('')).json.requests,[]);
    assert.deepEqual((await get('?view=pending')).json.requests,
      [['A','one'],['A','two'],['B','three']].map(([chatId,id])=>({id,chatId,kind:'run',expiresAt})));
    assert.deepEqual((await get('?session=B&id=one')).json.requests,[]);
    assert.deepEqual((await get('?session=archived&id=four')).json.requests,[]);
    const details=(await get('?session=A&id=two')).json.requests;
    assert.equal(details.length,1);
    assert.equal(details[0].command,'private command');
    assert.equal(typeof details[0].challenge,'string');
    bound=false;
    assert.deepEqual((await get('?view=pending')).json.requests.map(row=>row.id),['two','three']);
    assert.deepEqual((await get('?session=A&id=one')).json.requests,[]);
    abort.abort();
    assert.deepEqual((await get('?view=pending')).json.requests,[]);
  }finally{
    abort.abort();
    await Promise.all(waiting);
  }
});
