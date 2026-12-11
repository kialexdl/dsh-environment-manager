import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {runInNewContext} from 'node:vm';

const script = await readFile(new URL('../web/theme.js', import.meta.url),'utf8');

function mount(host) {
  const tokens = new Map(), changes = [], lifecycle = new Map();
  const root = {
    dataset:{},
    style:{setProperty:(key,val)=>tokens.set(key,val),removeProperty:key=>tokens.delete(key)},
    dispatchEvent:()=>changes.push(root.dataset.theme)
  };
  const window = {addEventListener:(event,fn)=>lifecycle.set(event,fn)};
  window.parent = host ? {document:host} : window;
  let refresh;
  class MutationObserver {
    constructor(callback) { refresh = callback; }
    observe() {}
    disconnect() { refresh = null; }
  }
  runInNewContext(script, {window, document:{documentElement:root}, MutationObserver, Event});
  return {window,root,tokens,changes,lifecycle,refresh:()=>refresh?.()};
}

test('standalone and an uninitialized host start dark', () => {
  assert.equal(mount().root.dataset.theme,'dark');
  assert.equal(mount({documentElement:{style:{},getAttribute:()=>null}}).root.dataset.theme,'dark');
});

test('embedded console follows the resolved DSH palette and live color overrides', () => {
  const theme = {colorScheme:'light'}, color = '--dsw-alias-bg-layer-1';
  const overrides = new Map([
    [color,'#fbf9f7'],
    ['--dsw-specific-sidebar-fill','#f5f5f5'],
    ['--dsw-alias-brand-primary','#111111'],
  ]);
  const host = {documentElement:{style:theme,getAttribute:()=> 'system'},
    body:{hasAttribute:()=>false},
    defaultView:{getComputedStyle:()=>({getPropertyValue:key=>overrides.get(key)||''})}};
  const page = mount(host);
  assert.equal(page.root.dataset.theme,'light');
  assert.equal(page.tokens.get(color),'#fbf9f7');
  assert.equal(page.tokens.get('--dsw-specific-sidebar-fill'),'#f5f5f5');
  assert.equal(page.tokens.get('--dsw-alias-brand-primary'),'#111111');
  theme.colorScheme = 'dark';
  overrides.set(color,'#171c20');
  page.refresh();
  assert.equal(page.root.dataset.theme,'dark');
  assert.equal(page.tokens.get(color),'#171c20');
  overrides.delete(color);
  page.refresh();
  assert.equal(page.tokens.has(color),false);
  assert.deepEqual(page.changes,['light','dark']);
  page.lifecycle.get('pagehide')();
  theme.colorScheme = 'light';
  page.refresh();
  assert.equal(page.root.dataset.theme,'dark');
  page.lifecycle.get('pageshow')();
  assert.equal(page.root.dataset.theme,'light');
});

test('standalone __dshEnvTheme toggles dark and light modes cleanly', () => {
  const page = mount();
  const api = page.window.__dshEnvTheme;
  assert.ok(api);
  assert.equal(api.embedded, false);
  assert.equal(api.current(), 'dark');
  assert.equal(api.toggle(), 'light');
  assert.equal(page.root.dataset.theme, 'light');
  assert.equal(api.toggle(), 'dark');
  assert.equal(page.root.dataset.theme, 'dark');
  assert.deepEqual(page.changes, ['dark', 'light', 'dark']);
});
