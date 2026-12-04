import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import ssh2 from '../vendor/ssh2.cjs';
import {testEd25519Key} from './fixtures/ssh-key.mjs';
import {EnvironmentService} from '../lib/service.mjs';
import {SSHTransport} from '../lib/transport.mjs';

test('Windows SSH login through the operator service: inspect, save, restart, open and resize a PTY', {timeout: 22000}, async t => {
  const directory = await mkdtemp(join(tmpdir(), 'dsh-ssh-smoke-'));
  const password = randomBytes(24).toString('hex');
  const hostKey = testEd25519Key().private;
  const publicKey = ssh2.utils.parseKey(hostKey).getPublicSSH();
  const fingerprint = 'SHA256:' + createHash('sha256').update(publicKey).digest('base64').replace(/=+$/, '');
  const clients = new Set();
  const authMethods = [];
  const sizes = [];
  let switchCommands = 0;
  let shellCount = 0;
  let service;
  const server = new ssh2.Server({hostKeys: [hostKey]}, client => {
    clients.add(client);
    client.on('close', () => clients.delete(client));
    // A fingerprint-only client disconnects during key exchange.
    client.on('error', () => {});
    client.on('authentication', auth => {
      authMethods.push(auth.method);
      if (auth.method === 'password' && auth.username === 'operator' && auth.password === password) auth.accept();
      else auth.reject(['password']);
    });
    client.on('ready', () => client.on('session', accept => {
      const session = accept();
      session.on('pty', (accept, reject, info) => {
        sizes.push([info.cols, info.rows]);
        accept?.();
      });
      session.on('window-change', (accept, reject, info) => {
        sizes.push([info.cols, info.rows]);
        accept?.();
      });
      session.on('exec', (accept, reject, request) => {
        // This target has no optional remote Python guard. Ordinary terminal remains available.
        reject();
      });
      session.on('shell', accept => {
        shellCount++;
        const stream = accept();
        stream.on('error', () => {});
        stream.on('data', data => {
          if(data.toString().includes('test-switch'))switchCommands++;
          stream.write(Buffer.concat([Buffer.from('REMOTE:'), data]));
        });
      });
    }));
  });
  t.after(async () => {
    try {
      await service?.close();
    } finally {
      for (const client of clients) client.end();
      if (server.address()) await new Promise(resolve => server.close(resolve));
      await rm(directory, {recursive: true, force: true});
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');

  function openService() {
    const transport = new SSHTransport({
      ...(process.platform === 'win32' ? {} : {backend: 'node'}),
      python: 'dsh-nonexistent-python-for-regression-test'
    });
    assert.equal(transport.backend, 'node');
    return new EnvironmentService({directory, transport});
  }
  service = openService();
  const hostId = 'loopback';
  const terminal = {hostId, identityId: 'ops', cols: 92, rows: 28};
  await service.human('host.put', {host: {
    id: hostId, name: 'Loopback', envId: 'default', address: '127.0.0.1', port: server.address().port,
    identities: [{id: 'ops', user: 'operator', authMode: 'hostPassword', password}]
  }});
  await assert.rejects(service.human('terminal.open', terminal), {code: 'HOST_KEY_UNTRUSTED'});
  const observation = await service.human('host.key.inspect', {hostId});
  assert.equal(observation.status, 'new');
  assert.equal(observation.fingerprint, fingerprint);
  await service.human('host.key.confirm', {hostId, ticket: observation.ticket});
  await service.close();
  service = undefined;
  service = openService();
  assert.equal((await service.human('host.key.inspect', {hostId})).status, 'matches');
  assert.deepEqual(authMethods, []);

  const {id} = await service.human('terminal.open', terminal);
  await service.human('terminal.resize', {id, cols: 104, rows: 36});
  const keystrokes = Buffer.from('tab\t中文\r', 'utf8');
  await service.human('terminal.input', {id, data: keystrokes.toString('base64')});
  const expected = Buffer.concat([Buffer.from('REMOTE:'), keystrokes]);
  const deadline = Date.now() + 4000;
  let output;
  do {
    const read = await service.human('terminal.read', {id});
    output = Buffer.from(read.data, 'base64');
    if (output.equals(expected) && sizes.length >= 2) break;
    await delay(15);
  } while (Date.now() < deadline);
  assert.deepEqual(output, expected);
  assert.deepEqual(sizes, [[92, 28], [104, 36]]);
  assert.equal(authMethods.filter(method => method === 'password').length, 1);
  await service.human('host.put',{host:{id:hostId,elevation:{user:'root',command:'test-switch'}}});
  // This endpoint deliberately echoes keystrokes and never starts a real shell.
  // Tests against a genuine remote Bash cover the verified success path.
  await assert.rejects(service.human('terminal.elevate.begin',{id}),/提示符|终端|身份/);
  assert.notEqual((await service.human('terminal.read',{id})).effectiveUser,'root');
  assert.equal(switchCommands,0);
  assert.equal(shellCount,1);
  assert.equal(authMethods.filter(method=>method==='password').length,1);
});
