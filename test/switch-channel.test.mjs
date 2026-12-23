import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {userInfo} from 'node:os';

// With a single mapped UID we can still reproduce the target account's
// traverse-only access to the FIFO directory, including the denial of read().
test('the switched bootstrap needs directory traversal only and refuses an unpinned program',t=>{
  if(process.platform!=='linux' || userInfo().uid===0)return t.skip('requires a non-root Linux process');
  const result=spawnSync('/usr/bin/python3',['-I','-S','-c',`
import base64, hashlib, os, select, struct, subprocess, sys, tempfile, zlib
source = b"def main(*args, **kwargs): print('guard active')"
encoded = base64.b64encode(zlib.compress(b'test')).decode('ascii')
for valid in (True, False):
    with tempfile.TemporaryDirectory(dir='/tmp', prefix='.dsh-pty-') as path:
        for name in ('down','up'):
            os.mkfifo(path+'/'+name, 0o600)
        read_end = os.open(path+'/up', os.O_RDONLY | os.O_NONBLOCK)
        os.chmod(path, 0o100)
        try:
            try:
                os.listdir(path)
                raise AssertionError('directory is readable')
            except PermissionError:
                pass
            digest = hashlib.sha256(source).hexdigest() if valid else '0'*64
            child = subprocess.Popen([sys.executable, '-I', '-S', '-u', 'switched_bootstrap.py',
                path.split('.dsh-pty-')[1], str(os.getpid()), digest, encoded], stderr=subprocess.PIPE)
            assert select.select([read_end], [], [], 3)[0]
            assert int(os.read(read_end, 32)) == child.pid
            with open(path+'/down','wb', buffering=0) as writer:
                os.chmod(path, 0o700)
                os.unlink(path+'/down')
                os.unlink(path+'/up')
                writer.write(struct.pack('!III',len(source),80,24)+source)
                _, errors=child.communicate(timeout=3)
            assert (child.returncode==0)==valid, errors
            assert os.read(read_end, 128).strip()==(b'guard active' if valid else b'')
        finally:
            os.chmod(path, 0o700)
            os.close(read_end)
`],{cwd:new URL('../lib/',import.meta.url),encoding:'utf8',timeout:10000});
  assert.equal(result.status,0,result.stderr);
});
