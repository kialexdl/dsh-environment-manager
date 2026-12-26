import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Readable} from 'node:stream';
import {apply} from '../dsh/host.js';
import {ROUTE} from '../dsh/browser-route.js';

const dotted='connection.authentication';
const colon='connection:authentication';
const cookie='dsh-desktop-session='+'a'.repeat(43);

for(const [version,keys] of [['0.3.0-rc.5',[dotted]],['0.4.0-alpha.1',[colon]],['0.4 aliases',[colon,dotted]]]){
  test(version+' uses one authentication service for console and approval, with no ambient fallback',async t=>{
    const dataDir=await mkdtemp(join(tmpdir(),'env-auth-'));
    const routes=new Map(),injections=[],cleanup=[];
    const peer={principal:{kind:'owner'},signal:new AbortController().signal};
    const ctx={
      workspaceRegistry:{list:()=>[],archivedSessionIds:[]},agents:{},tools:{include(){}},
      connection:{browserPeer:peer,admit(){throw Error('must not switch to an ambient browser');}},
      webServer:{register(route){
        assert.equal(route.auth,'required');
        assert.ok(!routes.has(route.path));
        routes.set(route.path,route);
        return ()=>routes.delete(route.path);
      }},
      inject(names,fn){
        if(names.some(k=>k===colon||k===dotted))injections.push(...names);
        if(names.every(k=>this[k]))fn(this);
      },
      effect(start){cleanup.push(start());},get(key){return this[key];},on(){},provide(){}
    };
    for(const key of keys)ctx[key]={authenticate({headers}){
      assert.equal(key,keys[0]);
      return headers.cookie===cookie?{peer}:{rejection:403};
    }};
    t.after(async()=>{
      for(const dispose of cleanup.reverse())await dispose?.();
      assert.equal(routes.size,0);
      await rm(dataDir,{recursive:true,force:true});
    });
    await apply(ctx,{dataDir,consolePort:0});
    assert.deepEqual(injections,[keys[0]]);
    for(const path of [ROUTE,'/dsh-environment-manager/console/']){
      async function request(value,owner=peer){
        const req=Object.assign(Readable.from([]),{url:path,method:'GET',headers:{host:'localhost',cookie:value}});
        const res={writeHead(code){this.status=code;},end(){}};
        await routes.get(path).handler(req,res,owner);
        return res.status;
      }
      assert.equal(await request(cookie),200);
      assert.equal(await request(undefined),403);
      assert.equal(await request(cookie,{principal:{kind:'owner'}}),403);
    }
  });
}
