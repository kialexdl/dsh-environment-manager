import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {SSHTransport} from '../lib/transport.mjs';

test('fingerprint inspection reports native startup failures and abnormal exits before authentication',async t=>{
  if(process.platform==='win32')return t.skip('test requires an executable POSIX fixture');
  const directory=await mkdtemp(join(tmpdir(),'dsh-ssh-runtime-'));
  t.after(()=>rm(directory,{recursive:true,force:true}));
  const endpoint={address:'127.0.0.1',port:22};
  async function check(python,code,reason) {
    const transport=new SSHTransport({backend:'native',python});
    try {
      await assert.rejects(transport.probeHostKey(endpoint),error=>{
        assert.equal(error.code,code);
        assert.match(error.message,reason);
        assert.doesNotMatch(error.message,/private-test-marker|结果未知/);
        return true;
      });
    } finally {transport.shutdown();}
  }
  await check(join(directory,'no-python'),'SSH_PYTHON',/DSH_SSH_PYTHON/);
  const broken=join(directory,'unsupported-ssh-runtime');
  await writeFile(broken,`#!/bin/sh
export DSH_LIBSSH2_PATH=/directory-that-does-not-exist-for-this-test/private-test-marker
exec python3 "$@"
`,{mode:0o700});
  await check(broken,'SSH_NATIVE_LIBRARY',/DSH_LIBSSH2_PATH/);
  const stopped=join(directory,'exit-before-read');
  await writeFile(stopped,'#!/bin/sh\necho private-test-marker >&2\nexit 42\n',{mode:0o700});
  await check(stopped,'SSH_WORKER_EXIT',/未发送登录凭据.*退出码 42/);
});
