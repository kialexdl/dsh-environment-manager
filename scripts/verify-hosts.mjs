// Usage: node scripts/verify-hosts.mjs plugin.tgz host-rc-directory host-alpha-directory
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {mkdir, mkdtemp, readFile, realpath, rm, writeFile} from 'node:fs/promises';
import {createHash,randomUUID} from 'node:crypto';
import {join,resolve,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {execFile,spawn} from 'node:child_process';
import {promisify} from 'node:util';
import {setTimeout as delay} from 'node:timers/promises';
import {verifyTools} from './verify-tools.mjs';

const json=async file=>JSON.parse(await readFile(file,'utf8'));
const {chromium}=createRequire(import.meta.url)('playwright');
const pkg=await json(new URL('../package.json',import.meta.url));
const [archive,rc,alpha]=process.argv.slice(2);
assert.ok(archive && rc && alpha,'Expected one .tgz and two directories containing the installed DSH releases');
const artifact=await realpath(archive);
const digest=async()=>createHash('sha256').update(await readFile(artifact)).digest('hex');
const hash=await digest();
console.log(pkg.name,pkg.version,'sha256',hash);

// Use the actual storage formats. Never seed an existing profile.
async function seed(root,home,multi){
  const ids=[randomUUID(),randomUUID()];
  const workspaces={},environments={};
  const stamp=new Date().toISOString();
  const dates={createdAt:stamp,updatedAt:stamp};
  const dirs=await Promise.all(['main-project','secondary-project'].map(async name=>{
    const path=join(root,name);
    await mkdir(path);
    return realpath(path);
  }));
  for(const [index,id] of ids.entries()){
    const record={title:'联调',sessionIds:[],...dates};
    if(multi){
      record.defaultEnvironmentId=randomUUID();
      environments[record.defaultEnvironmentId]={...dates,resources:dirs.slice(0,index+1).map(path=>({kind:'dir',path}))};
    }else record.path=dirs[index];
    workspaces[id]=record;
  }
  const db={unit:{name:'workspace',version:multi?3:2},
    global:{initialized:true,workspaceIds:ids,archivedSessionIds:[],pinnedSessionIds:[]},
    tables:multi?{workspaces,environments}:{workspaces}};
  await mkdir(join(home,'storages'),{recursive:true});
  await writeFile(join(home,'storages','workspace.json'),JSON.stringify(db));
  return {id:ids[1],paths:multi?dirs:[dirs[1]]};
}

async function web(bin,opts,visit){
  const proc=spawn(process.execPath,[bin,'web','--host','127.0.0.1','--port','0','--no-open'],opts);
  let logs='',failure;
  for(const stream of [proc.stdout,proc.stderr])stream.on('data',b=>{logs=(logs+b).slice(-65536);});
  proc.once('error',e=>{failure=e;});
  const closed=new Promise(res=>proc.once('close',res));
  try{
    for(let i=0;i<2400;i++){
      if(failure)throw failure;
      if(proc.exitCode!==null || proc.signalCode)break;
      const link=logs.match(/dsh web: (http:\/\/127\.0\.0\.1:\d+[^\s]*)\s/);
      if(link)return await visit(new URL(link[1]));
      await delay(100);
    }
    throw new Error('DSH startup failed: '+logs.slice(-1200));
  }finally{
    if(proc.exitCode===null && !proc.signalCode)proc.kill('SIGTERM');
    await Promise.race([closed,delay(5000,null,{ref:false})]);
    if(proc.exitCode===null && !proc.signalCode)proc.kill('SIGKILL');
    await closed;
  }
}

async function inspect(url,selected,browser){
  const pending='/dsh-environment-manager/browser?view=pending';
  const anon=await fetch(url.origin+pending,{redirect:'manual'});
  await anon.body?.cancel();
  assert.ok([401,403].includes(anon.status),'anonymous request returned '+anon.status);
  const page=await browser.newPage({locale:'zh-CN',viewport:{width:1440,height:960}});
  try{
    page.setDefaultTimeout(90000);
    await page.goto(url.href,{waitUntil:'domcontentloaded',timeout:90000});
    const enter=page.getByRole('button',{name:'继续',exact:true});
    const nav=page.getByRole('button',{name:'环境管理',exact:true});
    // Fresh profiles show the preview notice, then the model setup dialog.
    await nav.waitFor();
    const later=page.getByRole('button',{name:'稍后配置',exact:true});
    await enter.click();
    await enter.waitFor({state:'hidden'});
    // Depending on installed providers, the next step may present either
    // the credential editor or an optional account login. Never start login.
    await page.addLocatorHandler(later,async button=>button.click());
    const signIn=page.getByRole('dialog').filter({has:page.getByRole('button',{name:'添加 API Key',exact:true})});
    await page.addLocatorHandler(signIn,async dialog=>dialog.getByRole('button',{name:'关闭',exact:true}).click());
    console.log('  Owner signed in, preview acknowledged');
    await nav.click({timeout:30000});
    const frame=page.frameLocator('iframe[title="环境管理控制台"]');
    await frame.locator('[data-tab=workspaces]').click();
    console.log('  Opened workspace panel from DSH sidebar');
    const rows=frame.locator('.de-bind-rows label');
    await rows.first().waitFor();
    assert.equal(await rows.count(),2);
    assert.equal(await page.evaluate(async path=>(await fetch(path)).status,pending),200);
    const api=(op='workspace.describe',args={})=>page.evaluate(async ({op,args})=>{
      const response=await fetch('/dsh-environment-manager/console/api',{method:'POST',
        headers:{'content-type':'application/json','x-dsh-console':'1'},
        body:JSON.stringify({op,args:{envId:'default',...args}})});
      return response.json();
    },{op,args});
    const before=await api();
    assert.equal(before.ok,true);
    assert.equal(before.result.bound.length,0);
    const choice=before.result.choices.find(w=>w.id===selected.id);
    assert.deepEqual(choice.paths,selected.paths);
    assert.equal(choice.path,selected.paths[0]);
    const stale=await api('workspace.bind',{workspaceId:selected.id,expectedWorkspace:{...choice,available:true,name:'旧名'}});
    assert.equal(stale.ok,false);
    assert.equal((await api()).result.bound.length,0);
    const search=frame.locator('[data-bind-content] input[type=search]');
    for(const adding of [true,false]){
      await search.fill(adding?'secondary-project':selected.id);
      assert.equal(await rows.count(),1);
      await rows.first().click();
      await frame.locator('[data-action=review]').click();
      const dialog=frame.locator('dialog[open]');
      const text=await dialog.innerText();
      for(const value of [selected.id,...selected.paths])assert.ok(text.includes(value),value);
      await dialog.locator('[type=submit]').click();
      await frame.locator('[data-action=review]:disabled').waitFor();
      assert.deepEqual((await api()).result.bound.map(w=>w.id),adding?[selected.id]:[]);
    }
    console.log('  Browser session, anonymous denial, sidebar, directory search, stale selection, bind/unbind passed');
  }catch(error){
    const labels=await page.getByRole('dialog').getByRole('button').allTextContents().catch(()=>[]);
    console.error('Dialog buttons:',labels.map(label=>label.slice(0,40)).slice(0,6));
    throw error;
  }finally{await page.close();}
}

async function check(directory,version,browser){
  const bin=await realpath(resolve(directory,'node_modules/@deepseek-ai/dsh/lib/bin.js'));
  assert.equal((await json(join(dirname(bin),'../package.json'))).version,version);
  assert.equal(await digest(),hash);
  const root=await mkdtemp(join(tmpdir(),'env-host-'));
  try{
    const user=join(root,'user'),home=join(root,'dsh');
    await mkdir(user);
    await mkdir(home);
    const env={...process.env,HOME:user,USERPROFILE:user,DSH_HOME:home,DSH_NO_UPDATE_CHECK:'1',
      NO_PROXY:'localhost,127.0.0.1',npm_config_update_notifier:'false'};
    delete env.ALL_PROXY;
    delete env.all_proxy;
    const opts={cwd:root,env};
    await promisify(execFile)(process.execPath,[bin,'plugin','--profile','web','add',artifact,
      ...(process.env.DSH_TEST_OFFLINE==='1'?['--offline']:[])],{...opts,timeout:240000});
    const profile=join(home,'profiles/web');
    assert.ok((await json(join(profile,'package.json'))).dsh.profile.bundles.includes(pkg.name));
    const installed=await realpath(join(profile,'node_modules',pkg.name));
    assert.equal((await json(join(installed,'package.json'))).version,pkg.version);
    console.log(version+' · installed via DSH plugin management');
    await verifyTools(bin,installed,version);
    const selected=await seed(root,home,version.startsWith('0.4.'));
    await web(bin,opts,url=>inspect(url,selected,browser));
  }finally{await rm(root,{recursive:true,force:true,maxRetries:3});}
}

const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH || undefined,headless:true});
try{
  for(const [dir,version] of [[rc,'0.3.0-rc.5'],[alpha,'0.4.0-alpha.1']]){
    try{await check(dir,version,browser);}
    catch(error){
      process.exitCode=1;
      console.error(version,String(error.stack || error).replace(/http\S+/g,'[url]').replace(/token=\S+/ig,'[redacted]').slice(-1800));
    }
  }
}finally{await browser.close();}
