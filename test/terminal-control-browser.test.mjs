import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir, userInfo } from 'node:os';
import { join } from 'node:path';
import { setTimeout as pause } from 'node:timers/promises';
import { EnvironmentService } from '../lib/service.mjs';
import { SSHTransport } from '../lib/transport.mjs';
import { localEndpoint } from './fixtures/loopback-shell.mjs';
import { mountTerminal } from '../web/terminal.js';
import { Terminal } from '../web/vendor/xterm.mjs';
import { FitAddon } from '../web/vendor/fit.mjs';

// Use the real xterm parser and application handlers without a layout engine.
class Element extends EventTarget {
  children = [];
  dataset = {};
  classList = { toggle() {} };
  style = { setProperty() {} };
  clientWidth = 1280;
  clientHeight = 800;
  setAttribute(name, value) { this[name] = value; }
  get firstElementChild() { return this.children[0]; }
  get lastElementChild() { return this.children.at(-1); }
  get isConnected() { return !!this.parent; }
  append(...nodes) {
    for (const node of nodes) {
      node.parent = this;
      this.children.push(node);
    }
  }
  before(...nodes) { this.parent.children.splice(this.parent.children.indexOf(this), 0, ...nodes); }
  replaceChildren(...nodes) { this.children = []; this.append(...nodes); }
  remove() {
    if (this.parent) this.parent.children = this.parent.children.filter(c => c !== this);
    this.parent = null;
  }
  querySelectorAll() { return []; }
  showModal() { this.open = true; }
  close() { this.open = false; this.dispatchEvent(new Event('close')); }
  click() { if (!this.disabled) this.dispatchEvent(new Event('click')); }
}

async function until(condition) {
  for (let i = 0; i < 250; i++) {
    if (condition()) return;
    await pause(10);
  }
  assert.fail('Timed out waiting for ' + condition);
}

function browserFixture(t) {
  const nodes = [];
  const find = label => nodes.find(n => n.className === label || n.textContent === label);
  const document = Object.assign(new EventTarget(), {
    documentElement: new Element(),
    createElement() { const node = new Element(); nodes.push(node); return node; }
  });
  const globals = {
    document, getComputedStyle: () => ({ getPropertyValue: () => '' }),
    ResizeObserver: class { observe() {} disconnect() {} }
  };
  for (const [key, value] of Object.entries(globals)) {
    const saved = Object.getOwnPropertyDescriptor(globalThis, key);
    Object.defineProperty(globalThis, key, { value, configurable: true });
    t.after(() => saved ? Object.defineProperty(globalThis, key, saved) : delete globalThis[key]);
  }
  let term;
  t.mock.method(Terminal.prototype, 'open', function () { term = this; });
  t.mock.method(Terminal.prototype, 'focus', () => {});
  t.mock.method(FitAddon.prototype, 'fit', () => {});
  return { find, get term() { return term; } };
}

test('a read-only view shows submitted commands on a silent shell and after a full screen erase',
  { skip: process.platform !== 'linux', timeout: 20000 }, async t => {
    const home = await mkdtemp(join(tmpdir(), 'dsh-command-view-'));
    let endpoint, service, dispose;
    t.after(async () => {
      dispose?.();
      await service?.close();
      await endpoint?.close();
      await rm(home, { recursive: true, force: true });
    });
    await writeFile(join(home, '.bashrc'), "readonly PS0=''; stty -echo\n");
    endpoint = await localEndpoint(home, userInfo().username);
    service = new EnvironmentService({ directory: join(home, 'store'), transport: new SSHTransport({backend:'node'}) });
    const target = {hostId:'host',identityId:'login'};
    await service.human('host.put',{host:{...endpoint.host,id:target.hostId,name:'local'}});
    await service.human('access.mode',{hostId:target.hostId,mode:'all'});
    const run = command => service.ai({chatId:'chat',approve:()=>true},'run',{...target,command,timeout:3});
    const first = await run('echo BEFORE');
    const id = first.session.connectionId;
    const called = new Set();
    const api = async (op,args) => {
      called.add(op);
      return service.human(op,args);
    };
    const view = browserFixture(t);
    dispose = await mountTerminal(new Element(), api, {
      sharedConnection:id, storageKey:'test', snapshot:await service.human('snapshot',{})
    });
    const line = () => view.find('et-command-line')?.textContent;
    await until(() => line() === 'echo BEFORE');
    const erase = "printf '\\033[2J\\033[HAFTER\\n'";
    await run(erase);
    await until(() => line() === erase);
    // An accepted write can be observed before its output, and xterm may
    // move the erased screen into scrollback.
    const buffer = view.term.buffer.active;
    await until(() => buffer.getLine(buffer.baseY).translateToString(true) === 'AFTER');
    assert.equal(view.term.options.disableStdin,true);
    view.find('et-command-button').click();
    assert.deepEqual(view.find('et-command-history').children.map(item=>item.lastElementChild.textContent),
      [erase,'echo BEFORE']);
    assert.deepEqual(called,new Set(['terminal.list','terminal.attachManaged','terminal.read']));
  });

test('shared view replays terminal queries silently and releases after all manual input', async t => {
  const fixture = browserFixture(t);
  const {find} = fixture;
  const row = {
    id: 'conn', state: 'open', shared: true, chatId: 'chat', hostId: 'host', user: 'dev',
    terminalState: 'busy', controlMode: 'observe', controlEpoch: 0
  };
  const snapshot = { hosts: [{ id: 'host', name: 'Node', address: '192.0.2.1' }], connections: [row] };
  // Cursor position, device attributes, status and focus reporting each
  // trigger unsolicited xterm responses when the input channel is enabled.
  let history = 'REPLAY\x1b[6n\x1b[c\x1b[5n\x1b[?1004h';
  const commands = [{id:'a',user:'dev',command:'clear'}];
  let lastCommandId;
  const calls = [];
  const hold = Promise.withResolvers();
  let unfinished = false;
  async function api(op, args) {
    if (op === 'terminal.list') return [];
    if (op === 'terminal.read') {
      lastCommandId = args.lastCommandId;
      const recentCommands = lastCommandId === commands.at(-1).id ? undefined : commands.slice();
      return { ...row, data: btoa(history.slice(args.offset)), offset: history.length, recentCommands };
    }
    calls.push({ op, ...args });
    if (op === 'terminal.attachManaged') return { ...row };
    if (op === 'terminal.takeControl') {
      row.controlMode = 'manual';
      row.controlEpoch++;
      return { ...row, controlToken: 'token-' + row.controlEpoch, controlOffset: history.length };
    }
    if (op === 'terminal.input') await hold.promise;
    if (op === 'terminal.releaseControl') {
      if (unfinished) throw Error('命令行还有未提交的输入');
      row.controlMode = 'observe';
      row.controlEpoch++;
      return { ...row };
    }
  }
  const destroy = await mountTerminal(new Element(), api, {
    sharedConnection: row.id, storageKey: 'test', snapshot
  });
  t.after(destroy);
  const output = () => fixture.term?.buffer.active.getLine(0).translateToString(true);
  await until(() => output() === 'REPLAY');
  const {term} = fixture;
  await until(() => lastCommandId === 'a');
  assert.equal(find('et-command-bar').hidden, false);
  assert.equal(find('et-command-line').textContent, 'clear');
  // A redraw or a batch of silent commands need not advance the byte cursor.
  const command = "echo '<sample>'\nprintf '第二行'";
  commands.push({id:'b',user:'dev',command:'true'}, {id:'c',user:'root',command});
  await until(() => lastCommandId === 'c');
  assert.equal(find('et-command-line').textContent, command.replace('\n', ' ↵ '));
  assert.equal(find('et-command-user').textContent, 'root');
  find('et-command-button').click();
  assert.deepEqual(find('et-command-history').children.map(item=>item.lastElementChild.textContent),
    [command,'true','clear']);
  find('et-dialog').close();
  assert.equal(output(), 'REPLAY');
  assert.deepEqual(calls, [{ op: 'terminal.attachManaged', connectionId: row.id }]);
  const button = find('et-control');
  assert.equal(button.textContent, '接管输入');
  assert.equal(find('快捷命令').disabled, true);
  assert.equal(find('粘贴密码 ▾').disabled, true);
  assert.equal(find('查找输出').disabled, false);
  term.input('observer');
  find('et-screen').dispatchEvent(Object.assign(new Event('paste'), {
    clipboardData: { getData: () => assert.fail('observer attempted to read clipboard') }
  }));

  // This query predates takeover but is still waiting to be displayed.
  history += 'LATE\x1b[6n';
  button.click();
  await until(() => output() === 'REPLAYLATE' && !term.options.disableStdin);
  assert.equal(button.textContent, '交还 AI');
  assert.equal(find('快捷命令').disabled, false);
  assert.equal(calls[1].op, 'terminal.takeControl');
  assert.equal(calls[1].controlEpoch, 0);
  term.input('\x1b[I');
  term.input('a');
  term.input('b');
  term.input('\x1b[O');
  button.click();
  term.input('after');
  await pause(10);
  assert.equal(calls.at(-1).op, 'terminal.input');
  hold.resolve();
  await until(() => button.textContent === '接管输入' && !button.disabled);
  history += 'DONE\x1b[6n';
  await until(() => output() === 'REPLAYLATEDONE');
  assert.equal(term.options.disableStdin, true);
  assert.deepEqual(calls.filter(c => c.op === 'terminal.input').map(c => atob(c.data)), ['a', 'b']);
  assert.ok(calls.slice(2).every(c => c.controlToken === 'token-1'));
  assert.deepEqual(calls.at(-1), { op: 'terminal.releaseControl', id: row.id, controlToken: 'token-1' });

  // The active view must stop writing before it parses data belonging to
  // another controller. Reclaiming that view requires explicit confirmation.
  button.click();
  await until(() => !term.options.disableStdin);
  row.controlEpoch++;
  history += 'OTHER\x1b[6n';
  await until(() => output() === 'REPLAYLATEDONEOTHER');
  assert.equal(term.options.disableStdin, true);
  assert.equal(button.textContent, '转到本窗口');
  term.input('stale');
  assert.equal(calls.filter(c => c.op === 'terminal.input').length, 2);
  const before = calls.length;
  button.click();
  assert.equal(calls.length, before);
  find('确认接管').click();
  await until(() => !term.options.disableStdin);
  assert.deepEqual(calls[before], { op: 'terminal.takeControl', id: row.id, controlEpoch: 4, replace: true });

  // Refusing an unsafe release leaves the operator in control. Closing the
  // shared tab after handling the line returns control without disconnecting.
  unfinished = true;
  button.click();
  await until(() => !button.disabled);
  assert.equal(button.textContent, '交还 AI');
  assert.equal(term.options.disableStdin, false);
  unfinished = false;
  find('et-tab').lastElementChild.click();
  await until(() => !find('et-tab').isConnected);
  assert.deepEqual(calls.at(-1), { op: 'terminal.releaseControl', id: row.id, controlToken: 'token-5' });
});
