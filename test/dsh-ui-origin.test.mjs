import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, timingSafeEqual } from 'node:crypto';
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

test('0.2.3 desktop session cookie is verified by DSH authentication and rejects forged, duplicate, mismatched, or revoked peers', () => {
  const secret = randomBytes(32).toString('base64url');
  const otherSecret = randomBytes(32).toString('base64url');
  const expected = Buffer.from(secret, 'ascii');
  const desktopController = new AbortController();
  const desktopPeer = { principal: { kind: 'owner' }, signal: desktopController.signal };
  const webPeer = { principal: { kind: 'owner' }, signal: new AbortController().signal };
  const apiPeer = { principal: { kind: 'owner' }, signal: new AbortController().signal };
  const hash = 'd'.repeat(43), key = 'k'.repeat(43);
  const webCookie = 'dsh-auth-' + hash + '=v1.d2Vi.' + key;
  const remoteCookie = 'dsh-remote-' + hash + '=v1.cmVtb3Rl.' + key;
  const apiCookie = 'dsh-auth-' + hash + '=v2.YXBp.' + key;
  const desktopCookie = 'dsh-desktop-session=' + secret;

  // Mirrors official DSH v0.2.3-alpha.4 packages/host/authentication-desktop/src/index.ts.
  const desktopAuthenticate = ({ headers }) => {
    const cookie = headers.cookie;
    if (typeof cookie !== 'string') return undefined;
    let value;
    for (const part of cookie.split(';')) {
      const equals = part.indexOf('=');
      if (equals < 0 || part.slice(0, equals).trim() !== 'dsh-desktop-session') continue;
      if (value !== undefined) return undefined;
      value = part.slice(equals + 1).trim();
    }
    if (value === undefined || !/^[A-Za-z0-9_-]{43}$/u.test(value)) return undefined;
    const actual = Buffer.from(value, 'ascii');
    return actual.length === expected.length && timingSafeEqual(actual, expected) ? desktopPeer : undefined;
  };

  const auth = {
    authenticate(request) {
      assert.deepEqual(Object.keys(request.headers).sort(), request.headers.cookie ? ['cookie', 'host'] : ['host']);
      const desktop = desktopAuthenticate(request);
      if (desktop && !desktop.signal.aborted) return { peer: desktop };
      if (typeof request.headers.cookie === 'string') {
        const parts = request.headers.cookie.split(';').map(s => s.trim());
        if (parts.includes(webCookie) || parts.includes(remoteCookie)) return { peer: webPeer };
      }
      return { rejection: 401 };
    }
  };

  const check = (peer, cookie, provider = auth) => ownerBrowserRejection({}, {
    headers: { host: '127.0.0.1:33221', ...(cookie === undefined ? {} : { cookie }), authorization: 'Bearer ignored' },
    url: '/dsh-environment-manager/console/'
  }, peer, provider);

  // Positive: desktop owner routed peer re-authenticated via desktop cookie
  assert.equal(check(desktopPeer, desktopCookie), 0);
  assert.equal(check(desktopPeer, 'unrelated=1; ' + desktopCookie), 0);
  // Regression: web and remote paired cookies continue working
  assert.equal(check(webPeer, webCookie), 0);
  assert.equal(check(webPeer, remoteCookie), 0);
  assert.equal(check(webPeer, 'dsh-desktop-session=stale; ' + webCookie), 0);

  // Negative: wrong secret, malformed secret, missing cookie, programmatic cookie, wrong peer
  for (const [peer, cookie, label] of [
    [desktopPeer, 'dsh-desktop-session=' + otherSecret, 'wrong desktop secret'],
    [desktopPeer, 'dsh-desktop-session=too-short', 'malformed desktop secret'],
    [desktopPeer, undefined, 'missing cookie'],
    [desktopPeer, '', 'empty cookie'],
    [desktopPeer, desktopCookie + '; ' + desktopCookie, 'duplicate valid desktop cookie'],
    [desktopPeer, 'dsh-desktop-session=bad; ' + desktopCookie, 'malformed + valid duplicate desktop cookie'],
    [desktopPeer, desktopCookie + '; dsh-desktop-session=bad', 'valid + malformed duplicate desktop cookie'],
    [apiPeer, desktopCookie, 'different owner peer (apiPeer)'],
    [webPeer, desktopCookie, 'different owner peer (webPeer)'],
    [desktopPeer, webCookie, 'web cookie presented for desktop peer'],
    [apiPeer, apiCookie, 'programmatic v2 cookie only'],
    [{ principal: { kind: 'guest' }, signal: new AbortController().signal }, desktopCookie, 'non-owner peer'],
  ]) {
    assert.equal(check(peer, cookie), 403, label);
  }

  // Negative: ambient provider that authenticates without cookie must still be rejected
  assert.equal(check(desktopPeer, desktopCookie, { authenticate: () => ({ peer: desktopPeer }) }), 403);

  // Negative: revoked desktop peer must be rejected
  desktopController.abort();
  assert.equal(check(desktopPeer, desktopCookie), 403);
});

