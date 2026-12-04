import test from 'node:test';
import assert from 'node:assert/strict';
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
