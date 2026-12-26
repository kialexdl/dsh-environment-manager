import assert from 'node:assert/strict';
import {existsSync} from 'node:fs';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import test from 'node:test';

// Use the packaged console and a local, intercepted API. No real DSH account is needed.
const require = createRequire(import.meta.url);
let chromium;
try { ({chromium} = require('playwright')); }
catch (error) { if (error.code !== 'MODULE_NOT_FOUND') throw error; }
const executablePath = process.env.CHROMIUM_PATH || chromium?.executablePath();
const skip = !chromium ? 'Playwright is optional' :
  !process.env.CHROMIUM_PATH && !existsSync(executablePath) ? 'Install Chromium for Playwright or set CHROMIUM_PATH' : false;

test('workspace picker verifies all directories and distinguishes same-name workspaces before saving', {skip}, async t => {
  const browser = await chromium.launch({executablePath, headless:true});
  t.after(() => browser.close());
  const page = await browser.newPage({viewport:{width:1280, height:850}});
  const errors = [], writes = [];
  page.on('pageerror', error => errors.push(error.message));
  const path = 'D:\\Project\\cloud';
  const first = {id:'12345678-a', name:'联调', path, paths:[path, 'D:\\Shared\\alpha']};
  const second = {id:'12345678-b', name:'联调', path, paths:[path, 'D:\\Shared\\beta', '/tmp/<b>example</b>']};
  const old = {id:'old-workspace', name:'旧工作区', path:'/opt/legacy'};
  const removed = {id:'removed', name:'removed', available:false, path:'', paths:[]};
  const state = {envId:'lab', choices:[first,second,old], bound:[], migrationPending:true};
  const snapshot = {workspaceAvailable:true, environments:[{id:'lab', name:'测试环境'}], hosts:[]};
  await page.route('**/*', async route => {
    const request = route.request();
    const file = new URL(request.url()).pathname.slice(1);
    if (file !== 'api') {
      if (!/^[a-z-]+\.(html|css|js)$/.test(file)) return route.abort();
      return route.fulfill({path:fileURLToPath(new URL('../web/' + file, import.meta.url))});
    }
    const {op,args} = request.postDataJSON();
    if (op === 'workspace.bind' || op === 'workspace.unbind') {
      writes.push({op,args});
      state.migrationPending = false;
      if (op === 'workspace.bind') state.bound.push({...state.choices.find(w=>w.id===args.workspaceId), available:true});
      else state.bound = state.bound.filter(w=>w.id!==args.workspaceId);
    }
    return route.fulfill({json:{ok:true,result:op === 'snapshot' ? snapshot : state}});
  });
  await page.goto('http://localhost/index.html');
  const open = () => page.locator('[data-tab=workspaces]').click();
  const query = page.locator('[data-bind-content] input[type=search]');
  const rows = page.locator('.de-bind-rows label');
  const review = () => page.locator('[data-action=review]').click();
  const confirm = () => page.locator('dialog[open] [type=submit]').click();
  const ready = async () => {
    await page.locator('[data-action=review]:disabled').waitFor();
    await rows.first().waitFor();
  };
  await open();
  await ready();
  assert.match(await page.locator('.de-ws-pending').innerText(), /未自动授权/);
  assert.equal(await rows.count(), 3);
  assert.deepEqual(await rows.locator('.de-ws-id bdi').allTextContents(), [first.id,second.id,'old-work…']);
  assert.equal(await rows.locator('b').count(), 0, 'directory markup is escaped');
  await query.fill('d:/SHARED/beta');
  assert.equal(await rows.count(), 1);
  assert.match(await rows.first().innerText(), /附加目录.*beta/);
  await rows.first().click();
  await query.fill(first.id);
  assert.equal(await rows.first().locator('input').isChecked(), false);
  await review();
  const dialog = page.locator('dialog[open]');
  const details = await dialog.innerText();
  for (const text of [second.id, ...second.paths]) assert.ok(details.includes(text), text);
  assert.ok(!details.includes(first.id));
  second.paths[1] = 'D:\\Shared\\changed';
  await confirm();
  assert.match(await page.locator('[data-link-error]').innerText(), /12345678-b.*工作区已变化/);
  assert.equal(writes.length, 0);
  const target = rows.filter({hasText:second.id});
  await target.click(); // Undo the stale request and select the refreshed directory set.
  await target.click();
  await review();
  await confirm();
  await ready();
  assert.equal(await page.locator('.de-ws-pending').count(), 0);
  assert.deepEqual(writes, [{op:'workspace.bind',args:{envId:'lab',workspaceId:second.id,
    expectedWorkspace:{name:second.name,path,paths:second.paths,available:true}}}]);
  assert.equal(await target.locator('input').isChecked(), true);
  await page.locator('[data-action=filter1]').click();
  assert.equal(await rows.count(), 1);
  await page.locator('[data-action=filter2]').click();
  await query.fill('/opt/legacy');
  await rows.first().click();
  await review();
  assert.ok((await dialog.innerText()).includes(old.id));
  await confirm();
  await ready();
  assert.deepEqual(writes[1], {op:'workspace.bind',args:{envId:'lab',workspaceId:old.id}});

  state.bound.push(removed);
  await open();
  await page.setViewportSize({width:390,height:820});
  await rows.filter({hasText:'已从宿主移除'}).click();
  await review();
  await confirm();
  await ready();
  assert.deepEqual(writes[2], {op:'workspace.unbind',args:{envId:'lab',workspaceId:removed.id,
    expectedWorkspace:{name:removed.id,path:'',paths:[],available:false}}});
  assert.deepEqual(state.bound.map(w=>w.id),[second.id,old.id]);
  assert.deepEqual(errors, []);
});
