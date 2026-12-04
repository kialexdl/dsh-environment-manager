import test from 'node:test';
import assert from 'node:assert/strict';
import { ownerBrowserRejection, sameOriginIfPresent } from '../lib/dsh-ui-origin.mjs';

test('same origin browser POST and Desktop forwarded POST are both admissible after DSH authentication', () => {
  assert.equal(sameOriginIfPresent({host:'127.0.0.1:33221',origin:'http://127.0.0.1:33221'}),true);
  assert.equal(sameOriginIfPresent({host:'dsh.example:443',origin:'https://dsh.example:443'}),true);
  assert.equal(sameOriginIfPresent({host:'127.0.0.1:33221'}),true,'desktop Host forwarding removes Origin');
});

test('attached foreign/opaque/invalid Origins are still rejected', () => {
  const origins=['https://outside.example','https://dsh.example:444','dsh-app://app','null',
    'file:///index.html','https://dsh.example/other','https://dsh.example/?x=1',
    'https://user@dsh.example',':::bad:::',null];
  for(const origin of origins) {
    assert.equal(sameOriginIfPresent({host:'dsh.example',origin}),false,String(origin));
  }
  assert.equal(sameOriginIfPresent({origin:'https://dsh.example'}),false,'missing Host is not accepted');
});

test('0.2.3 routes require the very same owner from DSH browser authentication', () => {
  const owner={principal:{kind:'owner'},signal:new AbortController().signal};
  const api={principal:{kind:'owner'}};
  const browser={principal:{kind:'owner'}};
  const hash='h'.repeat(43),key='s'.repeat(43);
  const local='dsh-auth-'+hash+'=v1.ZGF0YQ.'+key;
  const paired='dsh-remote-'+hash+'=v1.cGFpcg.'+key;
  const program='dsh-auth-'+hash+'=v2.YXBp.'+key;
  const verified=new Map([[local,owner],[paired,browser]]);
  const auth={authenticate({headers}){
    assert.deepEqual(Object.keys(headers).sort(),headers.cookie?['cookie','host']:['host']);
    return verified.has(headers.cookie)?{peer:verified.get(headers.cookie)}:{rejection:401};
  }};
  const check=(peer,cookie,provider=auth)=>ownerBrowserRejection({},{
    headers:{host:'test.local',cookie,authorization:'unrelated'},url:'/ignored?token=unused'
  },peer,provider);
  assert.equal(check(owner,local),0);
  assert.equal(check(browser,paired),0);
  assert.equal(check(owner,program+'; '+local),0);
  for(const [peer,cookie] of [[undefined,local],[owner,undefined],[api,program],[api,local],
    [owner,paired],[owner,local.slice(0,-1)],[{principal:{kind:'guest'}},local]]){
    assert.equal(check(peer,cookie),403);
  }
  assert.equal(check(api,local,{authenticate:()=>({peer:api})}),403);
  verified.clear();
  assert.equal(check(owner,local),403);
});
