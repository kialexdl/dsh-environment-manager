import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import {Readable} from 'node:stream';
import {OWNER_CONSOLE,registerOwnerConsole} from '../lib/owner-console.mjs';

test('only the owner can load the same-origin embedded console and submit its actions', async () => {
  const handlers=new Map();
  const browserPeer={principal:{kind:'owner'}};
  let admission={peer:browserPeer};
  const web={connection:{browserPeer,admit:()=>admission},webServer:{
    register({path,handler}) {handlers.set(path,handler);return ()=>handlers.delete(path);}
  }};
  const stop=registerOwnerConsole(web,{human:async op=>op});
  async function request(method,path,origin='https://dsh.test',overrides={}) {
    const body=method==='POST'?[Buffer.from(JSON.stringify({op:'snapshot',args:{}}))]:[];
    const headers={host:'dsh.test','content-type':'application/json','x-dsh-console':'1',
      ...(origin===null?{}:{origin}),...overrides};
    const req=Object.assign(Readable.from(body),{method,url:path,headers});
    const res={writeHead(status,headers){this.status=status;this.headers=headers;},end(body){this.body=String(body);}};
    await handlers.get(path)(req,res);
    return res;
  }
  try {
    const page=await request('GET',OWNER_CONSOLE);
    assert.equal(page.status,200);
    assert.equal(page.headers['X-Frame-Options'],'SAMEORIGIN');
    assert.match(page.headers['Content-Security-Policy'],/(?:^|;\s*)frame-ancestors 'self'(?:;|$)/);
    assert.match(page.body,/dsh-environment-app/);
    assert.equal((await request('POST',OWNER_CONSOLE+'api','https://other.test')).status,403);
    assert.equal((await request('POST',OWNER_CONSOLE+'api','null')).status,403);
    assert.equal((await request('POST',OWNER_CONSOLE+'api')).status,200);
    // DSH 0.2.2-rc.5 Electron forwards an authenticated request without Origin.
    assert.equal((await request('POST',OWNER_CONSOLE+'api',null)).status,200);
    assert.equal((await request('POST',OWNER_CONSOLE+'api',null,{'x-dsh-console':'0'})).status,403);
    assert.equal((await request('POST',OWNER_CONSOLE+'api',null,{'content-type':'text/plain'})).status,403);
    admission={rejection:403};
    assert.equal((await request('POST',OWNER_CONSOLE+'api',null)).status,403);
    admission={peer:browserPeer};
    admission={peer:{principal:{kind:'owner'}}};
    assert.equal((await request('GET',OWNER_CONSOLE)).status,403);
    admission={rejection:401};
    assert.equal((await request('GET',OWNER_CONSOLE)).status,401);
  } finally { stop(); }
});

test('0.2.3 embedded console admits verified desktop session and blocks invalid, duplicate, programmatic, revoked, or cross-origin requests', async () => {
  const handlers = new Map();
  const secret = randomBytes(32).toString('base64url');
  const expected = Buffer.from(secret, 'ascii');
  const desktopController = new AbortController();
  const desktopPeer = { principal: { kind: 'owner' }, signal: desktopController.signal };
  const webPeer = { principal: { kind: 'owner' }, signal: new AbortController().signal };
  const apiPeer = { principal: { kind: 'owner' }, signal: new AbortController().signal };
  const webCookie = 'dsh-auth-' + 'a'.repeat(43) + '=v1.d2Vi.' + 'b'.repeat(43);
  const apiCookie = 'dsh-auth-' + 'a'.repeat(43) + '=v2.YXBp.' + 'b'.repeat(43);
  const desktopCookie = 'dsh-desktop-session=' + secret;

  const authentication = {
    authenticate({ headers }) {
      const cookie = headers.cookie;
      if (typeof cookie !== 'string') return { rejection: 401 };
      let value;
      let duplicate = false;
      for (const part of cookie.split(';')) {
        const equals = part.indexOf('=');
        if (equals < 0 || part.slice(0, equals).trim() !== 'dsh-desktop-session') continue;
        if (value !== undefined) { duplicate = true; break; }
        value = part.slice(equals + 1).trim();
      }
      if (!duplicate && value !== undefined && /^[A-Za-z0-9_-]{43}$/u.test(value)) {
        const actual = Buffer.from(value, 'ascii');
        if (actual.length === expected.length && timingSafeEqual(actual, expected) && !desktopPeer.signal.aborted) {
          return { peer: desktopPeer };
        }
      }
      if (cookie.split(';').map(s => s.trim()).includes(webCookie)) return { peer: webPeer };
      return { rejection: 401 };
    }
  };

  const web = {
    connection: {},
    webServer: { register({ path, handler }) { handlers.set(path, handler); return () => handlers.delete(path); } }
  };
  const stop = registerOwnerConsole(web, { human: async op => op }, authentication);

  async function request(method, path, { peer = desktopPeer, cookie = desktopCookie, origin = null, extra = {} } = {}) {
    const body = method === 'POST' ? [Buffer.from(JSON.stringify({ op: 'snapshot', args: {} }))] : [];
    const headers = {
      host: '127.0.0.1:33221',
      'content-type': 'application/json',
      'x-dsh-console': '1',
      ...(cookie === null ? {} : { cookie }),
      ...(origin === null ? {} : { origin }),
      ...extra
    };
    const req = Object.assign(Readable.from(body), { method, url: path, headers });
    const res = { writeHead(status, h) { this.status = status; this.headers = h; }, end(b) { this.body = String(b); } };
    await handlers.get(path)(req, res, peer);
    return res;
  }

  try {
    const page = await request('GET', OWNER_CONSOLE);
    assert.equal(page.status, 200);
    assert.equal(page.body.includes(secret), false, 'desktop secret must never appear in page output');

    const paletteAsset = await request('GET', OWNER_CONSOLE + 'palette.js');
    assert.equal(paletteAsset.status, 200);
    assert.match(paletteAsset.headers['Content-Type'], /text\/javascript/);
    assert.match(paletteAsset.headers['Content-Security-Policy'], /script-src 'self'/);
    assert.match(paletteAsset.body, /createCommandPalette/);

    const post = await request('POST', OWNER_CONSOLE + 'api');
    assert.equal(post.status, 200);
    assert.deepEqual(JSON.parse(post.body), { ok: true, result: 'snapshot' });

    // Cross-origin write request is still rejected
    assert.equal((await request('POST', OWNER_CONSOLE + 'api', { origin: 'https://evil.example' })).status, 403);

    // Web browser owner continues to work
    assert.equal((await request('POST', OWNER_CONSOLE + 'api', {
      peer: webPeer, cookie: webCookie, origin: 'http://127.0.0.1:33221'
    })).status, 200);

    // Negative cases: wrong, missing, duplicate, mismatched peer, programmatic cookie
    for (const opts of [
      { cookie: 'dsh-desktop-session=' + randomBytes(32).toString('base64url') },
      { cookie: null },
      { cookie: desktopCookie + '; ' + desktopCookie },
      { cookie: 'dsh-desktop-session=bad; ' + desktopCookie },
      { peer: apiPeer, cookie: desktopCookie },
      { peer: apiPeer, cookie: apiCookie },
    ]) {
      const res = await request('POST', OWNER_CONSOLE + 'api', opts);
      assert.equal(res.status, 403);
      assert.equal(res.body.includes(secret), false, 'desktop secret must never leak into error response');
    }

    // Revoked peer rejected for both HTML and static JS assets
    desktopController.abort();
    assert.equal((await request('GET', OWNER_CONSOLE)).status, 403);
    assert.equal((await request('GET', OWNER_CONSOLE + 'palette.js')).status, 403);
  } finally { stop(); }
});

