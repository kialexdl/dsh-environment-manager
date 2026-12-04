import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import test from 'node:test';

test('backend PTY splits a Unicode wait literal, excludes stale text, guards paste and writes once',
  {skip:process.platform!=='linux',timeout:22000},t=>{
    const fixture=fileURLToPath(new URL('./fixtures/password_wire.py',import.meta.url));
    const run=spawnSync('python3',['-IB',fixture],{encoding:'utf8',timeout:19000});
    if(run.error?.code==='ENOENT')return t.skip('needs Python 3');
    assert.equal(run.status,0,run.error?.message || run.stderr);
  });
