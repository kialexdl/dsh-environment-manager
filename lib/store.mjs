import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from 'node:crypto';
import { chmodSync, existsSync, linkSync, lstatSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { isIP } from 'node:net';
import {commandPolicy} from './command-policy.mjs';
import {vrpCommandPolicy} from './vrp-policy.mjs';
import { DatabaseSync } from 'node:sqlite';

const MAX_ROWS = 10000;
const MAX_BYTES = 5 * 1024 * 1024;
const scopePattern = /^(?:global|(?:env|host):[A-Za-z0-9_-][A-Za-z0-9_.-]{0,119})$/;
const idPattern = /^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,119}$/;
const own = (obj, key) => Object.hasOwn(obj, key);
const fail = message => { throw new Error(message); };

const seedShortcuts = [
  ['host-name', '查看主机名', 'hostname'],
  ['host-load', '查看运行负载', 'uptime'],
  ['host-space', '查看磁盘空间', 'df -h'],
  ['host-links', '查看网络接口', 'ip -br link'],
].map(([id,name,command]) => ({id,name,command,scope:'global'}));
const initial = () => ({
  schemaVersion:1, environments:[{id:'default', name:'默认环境'}], hosts:[], credentials:[],
  shortcuts:structuredClone(seedShortcuts), policies:{}, providers:[], receipts:{}, sourceLoginRefs:{}
});

function object(v,label) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) fail(label+'必须为对象');
  return v;
}
function fields(v,allowed,label) {
  object(v,label);
  for (const key of Object.keys(v)) if (!allowed.includes(key)) fail(label+'不支持字段 '+key);
}
function text(v,label,max=120) {
  if (typeof v !== 'string' || !v.trim() || v.length > max || /[\u0000-\u001f\u007f]/u.test(v)) fail(label+'无效');
  return v.trim();
}
function id(v,label='标识') {
  if (typeof v !== 'string' || !idPattern.test(v) || ['constructor','prototype','__proto__'].includes(v)) fail(label+'无效');
  return v;
}
function workspaceKey(value) {
  const key=text(value,'工作区标识',2048);
  if(key!==value)fail('工作区标识无效');
  return key;
}
function list(v,label,max=MAX_ROWS) {
  if (!Array.isArray(v) || v.length>max) fail(label+'必须为有效列表');
  return v;
}
function unique(items,key,label) {
  const set=new Set();
  for(const item of items) {
    const value=key(item);
    if(set.has(value)) fail(label+'重复：'+value);
    set.add(value);
  }
}
function find(rows, identifier) { return rows.find(x=>x.id===identifier); }
function put(rows, item) {
  const i=rows.findIndex(x=>x.id===item.id);
  if(i===-1) rows.push(item); else rows[i]=item;
  return item;
}
function digest(bytes) {return createHash('sha256').update(bytes).digest('hex');}
function canonical(value) {
  if(Array.isArray(value)) return value.map(canonical);
  if(value && typeof value==='object') return Object.fromEntries(Object.entries(value).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,v])=>[k,canonical(v)]));
  return value;
}
function equal(a,b) {return JSON.stringify(canonical(a))===JSON.stringify(canonical(b));}
function providerConfigVersion(provider) {return provider ? digest(JSON.stringify(canonical(provider))) : null;}
function checkProviderVersion(provider,expected) {
  if(expected!==undefined && expected!==providerConfigVersion(provider))fail('来源登记已变化，请刷新后重试');
}
function bounded(v) {
  if (typeof v!=='string' || Buffer.byteLength(v,'utf8')>MAX_BYTES) fail('导入内容超过限制或格式错误');
  return v;
}
function address(v) {
  const value=text(v,'主机地址',253);
  if (!isIP(value) && (!value.split('.').every(x=>/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(x)) || /^\d+(?:\.\d+)+$/.test(value))) fail('非法主机地址');
  return value;
}
function normalizeHost(state, raw) {
  const h={
    id:id(raw.id), name:text(raw.name,'主机名'), envId:id(raw.envId||'default','环境'),
    kind:raw.kind||'vm',address:address(raw.address),port:Number(raw.port??22),
    terminalType:raw.terminalType===undefined?'bash':raw.terminalType,
    identities:list(raw.identities??[],'登录账号',64).map(login=>{
      fields(login,['id','user','credentialId','authMode'],'登录账号');
      const identityId=id(login.id||'default','账号编号');
      const user=text(login.user,'登录用户名',128);
      if (user.startsWith('-') || /\s/.test(user)) fail('登录用户名无效');
      const credentialId=login.credentialId ? id(login.credentialId,'凭据编号') : '';
      const meta=credentialId && find(state.credentials,credentialId);
      if (credentialId && !meta) fail('未知凭据：'+credentialId);
      if (login.authMode==='hostPassword') {
        if(meta?.owner?.hostId!==raw.id || meta.owner.identityId!==identityId)fail('主机密码与账号不匹配');
        return {id:identityId,user,authMode:'hostPassword',credentialId};
      }
      if ((login.authMode!==undefined && login.authMode!=='shared') || meta?.owner) fail('请选择共享凭据或此账号自己的密码');
      return {id:identityId,user,credentialId};
    }),
    defaultIdentityId:raw.defaultIdentityId||raw.identities?.[0]?.id||(raw.identities?.length?'default':''),
    hostKey:raw.hostKey||'',source:raw.source||'manual',
  };
  if (!find(state.environments,h.envId)) {
    // Older callers omitted envId to create a host in the default environment.
    if (raw.envId===undefined && h.envId==='default') state.environments.push({id:'default',name:'默认环境'});
    else fail('未知环境：'+h.envId);
  }
  if (!['vm','physical'].includes(h.kind)) fail('主机类型无效');
  if (!['bash','vrp'].includes(h.terminalType)) fail('终端类型无效，请选择 Linux Bash 或华为 VRP');
  if (!Number.isSafeInteger(h.port) || h.port<1 || h.port>65535) fail('端口无效');
  unique(h.identities,x=>x.id,'登录账号标识');
  if ((h.identities.length || h.defaultIdentityId) && !h.identities.some(l=>l.id===h.defaultIdentityId)) fail('默认账号无效');
  if(h.hostKey && (typeof h.hostKey!=='string' || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(h.hostKey))) fail('主机密钥须为 OpenSSH SHA256 指纹');
  if(raw.externalId) h.externalId=raw.externalId;
  return h;
}
const hostFields=['id','name','envId','kind','address','port','identities','defaultIdentityId','terminalType'];
function environment(raw) {
  fields(raw,['id','name'],'环境');
  return {id:id(raw.id),name:text(raw.name,'环境名')};
}
function targetScope(state, key) {
  if(typeof key!=='string'||!scopePattern.test(key)) fail('作用域无效');
  if(key!=='global') {
    const [type,ref]=key.split(':');
    if(!find(type==='env'?state.environments:state.hosts,ref)) fail('作用域不存在');
  }
  return key;
}

const csvHeader=['id','name','envId','envName','kind','address','port','identityId','user','credentialId','defaultIdentityId','terminalType'];
function parseCSV(input) {
  const rows=[];let row=[],value='',quoted=false,closed=false;
  for(let i=0;i<input.length;i++) {
    const c=input[i];
    if(quoted){
      if(c==='"' && input[i+1]==='"'){value+='"';i++;}
      else if(c==='"'){quoted=false;closed=true;} else value+=c;
    } else if(c===','){row.push(value);value='';closed=false;}
    else if(c==='\n'||c==='\r'){
      if(c==='\r' && input[i+1]==='\n')i++;
      row.push(value);if(row.some(v=>v!==''))rows.push(row);
      row=[];value='';closed=false;
      if(rows.length>MAX_ROWS+1)fail('表格行数过多');
    } else if(c==='"'&&!value&&!closed){quoted=true;}
    else if(c==='"'||closed){fail('CSV 引号位置无效');}
    else value+=c;
  }
  if(quoted)fail('CSV 引号未闭合');
  row.push(value);if(row.some(v=>v!==''))rows.push(row);
  const header=rows.shift()||[];unique(header,k=>k,'表头');
  if(!['name','address'].every(k=>header.includes(k)) || !header.every(k=>csvHeader.includes(k)))fail('CSV 表头不合法，至少需要 name,address');
  const envs=new Map(),hosts=new Map();
  for(const cells of rows){
    if(cells.length!==header.length)fail('CSV 列数不匹配');
    const record=Object.fromEntries(header.map((k,i)=>[k,/^'[=+@\-\t\r']/.test(cells[i])?cells[i].slice(1):cells[i]]));
    const envId=record.envId||'default';
    if(record.envName){
      if(envs.has(envId) && envs.get(envId)!==record.envName) fail('同一环境的名称不一致');
      envs.set(envId,record.envName);
    }
    const hostId=record.id||manualId(envId,record.address,record.port);
    const desc={id:hostId,envId,name:record.name,address:record.address,kind:record.kind||'vm',port:Number(record.port||22)};
    if(record.terminalType)desc.terminalType=record.terminalType;
    if(hosts.has(hostId) && !equal(hosts.get(hostId).desc,desc))fail('同一主机的属性不一致');
    if(!hosts.has(hostId))hosts.set(hostId,{desc,logins:[],defaultId:'',implicitEnv:!record.envId});
    const group=hosts.get(hostId);
    if(record.user)group.logins.push({id:record.identityId||'default',user:record.user,credentialId:record.credentialId||''});
    if(record.defaultIdentityId){
      if(group.defaultId && group.defaultId!==record.defaultIdentityId)fail('默认账号冲突');
      group.defaultId=record.defaultIdentityId;
    }
  }
  return {schemaVersion:1,environments:[...envs].map(([id,name])=>({id,name})),hosts:[...hosts.values()].map(g=>({...g.desc,envId:g.implicitEnv?undefined:g.desc.envId,identities:g.logins,defaultIdentityId:g.defaultId||g.logins[0]?.id||''}))};
}
function manualId(envId,addr,port){return 'host-'+digest(JSON.stringify([envId,addr,Number(port||22)])).slice(0,26);}
function asCSV(data) {
  const rows=[csvHeader];
  for(const h of data.hosts) for(const login of h.identities.length?h.identities:[{}]) {
    const row={...h,envName:find(data.environments,h.envId)?.name,identityId:login.id,user:login.user,credentialId:login.credentialId};
    rows.push(csvHeader.map(k=>row[k]??''));
  }
  // CSV is data interchange. Do not allow spreadsheet formula cells in an exported file.
  return rows.map(r=>r.map(v=>{
    let s=String(v);
    if(/^[=+@\-\t\r']/.test(s)) s="'"+s;
    return '"'+s.replaceAll('"','""')+'"';
  }).join(',')).join('\r\n')+'\r\n';
}

function readKey(dir) {
  const file=join(dir,'vault.key');
  if(!existsSync(file)){
    const temp=join(dir,'.key-'+randomUUID());
    writeFileSync(temp,randomBytes(32),{flag:'wx',mode:0o600});
    try {linkSync(temp,file);} catch(e){if(e.code!=='EEXIST')throw e;} finally {unlinkSync(temp);}
  }
  const st=lstatSync(file);
  if(!st.isFile()||st.size!==32)fail('凭据密钥文件无效');
  if(process.platform!=='win32' && (st.mode & 0o077))fail('凭据密钥文件权限过宽');
  return readFileSync(file);
}

function encrypt(key, context, value) {
  const iv=randomBytes(12);
  const cipher=createCipheriv('aes-256-gcm',key,iv);
  cipher.setAAD(Buffer.from(context));
  const ciphertext=Buffer.concat([cipher.update(JSON.stringify(value),'utf8'),cipher.final()]);
  return Buffer.concat([iv,cipher.getAuthTag(),ciphertext]);
}
function decrypt(key, context, bytes) {
  const blob=Buffer.from(bytes);
  const cipher=createDecipheriv('aes-256-gcm',key,blob.subarray(0,12));
  cipher.setAAD(Buffer.from(context));
  cipher.setAuthTag(blob.subarray(12,28));
  return JSON.parse(Buffer.concat([cipher.update(blob.subarray(28)),cipher.final()]).toString('utf8'));
}
const elevationColumns='user, command, revision, waitFor, passwordSource, startupMode, secret IS NOT NULL AS hasPassword';
const publicElevation=row=>row ? {user:row.user,command:row.command,revision:row.revision,hasPassword:!!row.hasPassword,
  ...(row.waitFor?{waitFor:row.waitFor,passwordSource:row.passwordSource}:{}),...(row.startupMode?{startupMode:row.startupMode}:{})} : null;
const elevationContext=(hostId,{user,command,revision,waitFor,passwordSource,startupMode})=>
  JSON.stringify(['elevation',hostId,user,command,revision,...(waitFor?[waitFor,passwordSource]:[]),...(startupMode==='literal'?['literal']:[])]);

export function prepareStoreDirectory(directory) {
  mkdirSync(directory,{recursive:true,mode:0o700});
  if(!lstatSync(directory).isDirectory())fail('存储目录无效');
  if(process.platform!=='win32')chmodSync(directory,0o700);
}

export class Store {
  constructor(directory) {
    prepareStoreDirectory(directory);
    const filename=join(directory,'environment.sqlite');
    if(existsSync(filename) && !lstatSync(filename).isFile())fail('数据库文件无效');
    this.removalTickets=new Map();
    this.legacyPreviews=new Map();
    this.key=readKey(directory);
    this.db=new DatabaseSync(filename);
    try{
      if(process.platform!=='win32')chmodSync(filename,0o600);
      this.db.exec("PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS catalog(id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL); CREATE TABLE IF NOT EXISTS vault(id TEXT PRIMARY KEY, blob BLOB NOT NULL)");
      // Operator-only settings live separately from login credentials and portable inventory.
      this.db.exec('BEGIN IMMEDIATE; CREATE TABLE IF NOT EXISTS host_elevation(hostId TEXT PRIMARY KEY, user TEXT NOT NULL, command TEXT NOT NULL, revision TEXT NOT NULL, secret BLOB, waitFor TEXT, passwordSource TEXT, startupMode TEXT)');
      const columns=this.db.prepare('PRAGMA table_info(host_elevation)').all().map(column=>column.name);
      for(const column of ['waitFor','passwordSource','startupMode']){
        if(!columns.includes(column))this.db.exec('ALTER TABLE host_elevation ADD COLUMN '+column+' TEXT');
      }
      const firstBindingSchema=!this.db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='environment_workspaces'").get();
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS environment_workspaces(
          env TEXT NOT NULL, workspace TEXT NOT NULL, PRIMARY KEY(env,workspace)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS workspace_environments ON environment_workspaces(workspace,env);
        CREATE TABLE IF NOT EXISTS import_epochs(source TEXT,env TEXT,epoch TEXT NOT NULL,PRIMARY KEY(source,env));
        CREATE TABLE IF NOT EXISTS import_events(source TEXT,env TEXT,request TEXT,record TEXT NOT NULL,updated INTEGER NOT NULL,PRIMARY KEY(source,env,request));
        CREATE INDEX IF NOT EXISTS import_events_updated ON import_events(source,env,updated DESC);
        CREATE TABLE IF NOT EXISTS import_versions(source TEXT,env TEXT,version INTEGER NOT NULL,PRIMARY KEY(source,env));
        CREATE TABLE IF NOT EXISTS import_requests(source TEXT,env TEXT,request TEXT,hash TEXT NOT NULL,ticket TEXT NOT NULL,
          expires INTEGER NOT NULL,base TEXT NOT NULL,body TEXT,status TEXT NOT NULL,result TEXT NOT NULL,PRIMARY KEY(source,env,request));
        CREATE TABLE IF NOT EXISTS pending_workspace_migration(
          env TEXT PRIMARY KEY, state TEXT NOT NULL DEFAULT 'new'
        ) WITHOUT ROWID;
      `);
      if(!this.db.prepare('PRAGMA table_info(pending_workspace_migration)').all().some(column=>column.name==='state')){
        this.db.exec("ALTER TABLE pending_workspace_migration ADD COLUMN state TEXT NOT NULL DEFAULT 'new'");
      }
      // Record only pre-upgrade assets. A later DSH startup can supply the old
      // binding even if this database was first upgraded by the standalone console.
      if(firstBindingSchema)this.db.exec(`INSERT INTO pending_workspace_migration(env)
        SELECT json_extract(e.value,'$.id') FROM catalog, json_each(catalog.body,'$.environments') AS e`);
      this.db.prepare('INSERT OR IGNORE INTO catalog(id,body) VALUES(1,?)').run(JSON.stringify(initial()));
      this.db.exec('COMMIT');
    }catch(e){this.db.close();this.key.fill(0);throw e;}
  }
  _read() {
    const state=JSON.parse(this.db.prepare('SELECT body FROM catalog WHERE id=1').get().body);
    for(const host of state.hosts)if(!own(host,'terminalType'))host.terminalType='bash';
    return state;
  }
  _write(fn,preview=false){
    this.db.exec('BEGIN IMMEDIATE');
    try{
      const state=this._read();const output=fn(state);
      if(preview){this.db.exec('ROLLBACK');}else{
        this._removeUnusedHostPasswords(state);
        this.db.prepare('UPDATE catalog SET body=? WHERE id=1').run(JSON.stringify(state));this.db.exec('COMMIT');
      }
      return output;
    }catch(err){this.db.exec('ROLLBACK');throw err;}
  }
  close(){this.db.close();this.key.fill(0);}
  snapshot(){
    const {receipts,sourceLoginRefs,pendingHostRevocations,...publicState}=this._read();
    const elevations=new Map(this.db.prepare('SELECT hostId, '+elevationColumns+' FROM host_elevation')
      .all().map(row=>[row.hostId,publicElevation(row)]));
    const revisions=new Map(publicState.credentials.filter(c=>c.owner).map(c=>[c.id,c.revision]));
    publicState.credentials=publicState.credentials.filter(c=>!c.owner);
    for(const host of publicState.hosts){
      host.elevation=host.terminalType==='vrp'?null:elevations.get(host.id)??null;
      for(const login of host.identities){
        if(login.authMode==='hostPassword')login.credentialRevision=revisions.get(login.credentialId);
      }
    }
    publicState.providers=publicState.providers.map(provider=>({
      id:provider.id,name:provider.name??provider.id,environmentIds:provider.environmentIds,credentialMap:provider.credentialMap,
      configVersion:providerConfigVersion(provider),revision:receipts['src:'+provider.id]?.revision??null
    }));
    return publicState;
  }
  getHost(hostId){return find(this._read().hosts,id(hostId))||null;}
  firstUseTrustEnabled(){return this._read().firstUseTrust===true;}
  setFirstUseTrust(enabled){
    if(typeof enabled!=='boolean')fail('首次指纹信任设置无效');
    return this._write(s=>{s.firstUseTrust=enabled;return enabled;});
  }
  getElevation(hostId){
    return publicElevation(this.db.prepare('SELECT '+elevationColumns+' FROM host_elevation WHERE hostId=?').get(id(hostId)));
  }
  getElevationPassword(hostId,revision){
    if(typeof revision!=='string')fail('本次切换设置已失效，请重新开始');
    const row=this.db.prepare('SELECT user,command,revision,waitFor,passwordSource,startupMode,secret FROM host_elevation WHERE hostId=? AND revision=?').get(id(hostId),revision);
    if(!row?.secret)fail('切换密码未设置或设置已变更，请重新开始');
    return decrypt(this.key,elevationContext(hostId,row),row.secret);
  }
  _writeElevation(hostId,settings) {
    if(settings===null){this.db.prepare('DELETE FROM host_elevation WHERE hostId=?').run(hostId);return;}
    fields(settings,['user','command','password','clearPassword','waitFor','passwordSource','startupMode'],'切换设置');
    const old=this.getElevation(hostId);
    const user=settings.user??old?.user??'root';
    if(typeof user!=='string' || !/^[A-Za-z_][A-Za-z0-9_.-]{0,63}\$?$/.test(user) || /[\r\n]/.test(user))fail('切换用户名无效');
    let command=settings.command??(old?.user===user?old.command:'');
    if(typeof command!=='string'||command.length>2048||/[\p{Cc}\u2028\u2029]/u.test(command)||!command.isWellFormed())fail('切换命令须为一行可打印文字');
    command=command.trim() || 'su - '+user;
    if(own(settings,'clearPassword')&&typeof settings.clearPassword!=='boolean')fail('清除密码设置无效');
    const password=settings.password??'';
    if(typeof password!=='string'||Buffer.byteLength(password)>1024||/[\p{Cc}\u2028\u2029]/u.test(password)||!password.isWellFormed())
      fail('切换密码须在 1024 字节以内，且不含换行或控制字符');
    if(password && settings.clearPassword)fail('请在更换密码和清除密码中选择一项');
    const sameTarget=old?.user===user && old.command===command;
    const startupMode=own(settings,'startupMode')?settings.startupMode:(old?.startupMode||'auto');
    if(!['auto','literal'].includes(startupMode))fail('请选择有效的管理员命令行启动方式');
    const waitFor=own(settings,'waitFor')?settings.waitFor:(sameTarget && old.waitFor || '');
    if(typeof waitFor!=='string' || Buffer.byteLength(waitFor)>128 || !waitFor.isWellFormed() ||
      /[\p{Cc}\u2028\u2029]/u.test(waitFor) || (waitFor && !waitFor.trim()))
      fail('等待字符须为一行可打印文字，最多 128 字节');
    const passwordSource=own(settings,'passwordSource')?settings.passwordSource:(sameTarget && old.passwordSource || 'target');
    if(passwordSource!=='target' && passwordSource!=='login')fail('请选择目标用户密码或登录账号密码');
    if(sameTarget && (old.startupMode||'auto')===startupMode && (old.waitFor||'')===waitFor && (!waitFor || old.passwordSource===passwordSource) &&
      !password && (!settings.clearPassword || !old.hasPassword))return;
    // Updating the prompt rotates the revision. Reseal the existing password for this
    // exact host, account and command; never carry it to a different switch command.
    const revision=randomUUID();
    const savedPassword=password || (sameTarget && old.hasPassword && !settings.clearPassword
      ? this.getElevationPassword(hostId,old.revision) : '');
    const secret=savedPassword ? encrypt(this.key,elevationContext(hostId,{user,command,revision,waitFor,passwordSource,startupMode}),savedPassword) : null;
    this.db.prepare('INSERT OR REPLACE INTO host_elevation (hostId,user,command,revision,secret,waitFor,passwordSource,startupMode) VALUES (?,?,?,?,?,?,?,?)')
      .run(hostId,user,command,revision,secret,waitFor||null,waitFor?passwordSource:null,startupMode==='literal'?startupMode:null);
  }
  _saveHost(state,old,next,elevation) {
    if(next.terminalType==='vrp' && elevation!=null)fail('华为 VRP 终端不支持切换系统账号');
    const rebound=old && (old.address!==next.address || old.port!==next.port || old.envId!==next.envId ||
      old.source!==next.source || old.externalId!==next.externalId || (old.hostKey && old.hostKey!==next.hostKey));
    if(!old || rebound)this._writeElevation(next.id,null);
    // An edit form may resubmit unchanged settings when moving a host to a new endpoint.
    // Require an explicit second edit at the new address before configuring elevation again.
    if(elevation!==undefined && !rebound)this._writeElevation(next.id,elevation);
    if(rebound && elevation?.password)fail('请先保存目标地址或指纹，再为新目标设置切换密码');
    return put(state.hosts,next);
  }
  putEnvironment(raw){
    return this._write(s=>put(s.environments,environment({...raw,id:raw.id||randomUUID()})));
  }
  getEnvironment(envId){return find(this._read().environments,id(envId,'环境标识'))||null;}
  boundWorkspaces(envId){
    return this.db.prepare('SELECT workspace FROM environment_workspaces WHERE env=? ORDER BY workspace')
      .all(id(envId,'环境标识')).map(row=>row.workspace);
  }
  boundEnvironmentIds(workspaceId){
    return this.db.prepare('SELECT env FROM environment_workspaces WHERE workspace=? ORDER BY env')
      .all(workspaceKey(workspaceId)).map(row=>row.env);
  }
  _changeWorkspaceBinding(envId,workspaceId,add){
    id(envId,'环境标识');workspaceKey(workspaceId);
    return this._write(state=>{
      if(!find(state.environments,envId))fail('环境不存在或已删除');
      // An explicit owner choice made before migration must win over the old pin.
      this.db.prepare('DELETE FROM pending_workspace_migration WHERE env=?').run(envId);
      const sql=add?'INSERT OR IGNORE INTO environment_workspaces(env,workspace) VALUES(?,?)'
        :'DELETE FROM environment_workspaces WHERE env=? AND workspace=?';
      return this.db.prepare(sql).run(envId,workspaceId).changes!==0;
    });
  }
  linkWorkspace(envId,workspaceId){return this._changeWorkspaceBinding(envId,workspaceId,true);}
  unlinkWorkspace(envId,workspaceId){return this._changeWorkspaceBinding(envId,workspaceId,false);}
  workspaceMigrationPending(envId) {
    if(envId===undefined)return !!this.db.prepare('SELECT 1 FROM pending_workspace_migration LIMIT 1').get();
    return !!this.db.prepare('SELECT 1 FROM pending_workspace_migration WHERE env=?').get(id(envId,'环境标识'));
  }
  deferWorkspaceBindings(state) {
    if(!['confirm','retry'].includes(state))throw new Error('无效的工作区迁移状态');
    // A once-ambiguous directory must not silently grant access after a
    // restart with only one of the original workspaces still registered.
    this.db.prepare("UPDATE pending_workspace_migration SET state=? WHERE state!='confirm' AND state!=?").run(state,state);
  }
  migrateWorkspaceBindings(legacyWorkspaceId=null){
    if(legacyWorkspaceId!==null)workspaceKey(legacyWorkspaceId);
    // Only finalize an unpinned legacy catalog on its first unambiguous open.
    // Deferred entries survive a later startup with the old config missing.
    const eligible=legacyWorkspaceId===null?"state='new'":"state IN ('new','retry')";
    if(!this.db.prepare('SELECT 1 FROM pending_workspace_migration WHERE '+eligible+' LIMIT 1').get())return 0;
    return this._write(()=>{
      const added=legacyWorkspaceId===null?0:this.db.prepare(`
        INSERT OR IGNORE INTO environment_workspaces(env,workspace)
        SELECT env,? FROM pending_workspace_migration WHERE ${eligible}
      `).run(legacyWorkspaceId).changes;
      this.db.exec('DELETE FROM pending_workspace_migration WHERE '+eligible);
      return added;
    });
  }
  _removeUnusedHostPasswords(state) {
    const privateIds=state.credentials.filter(c=>c.owner);
    if(!privateIds.length)return;
    const used=new Set(state.hosts.flatMap(h=>h.identities.map(i=>i.credentialId)));
    const removed=new Set(privateIds.filter(c=>!used.has(c.id)).map(c=>c.id));
    if(!removed.size)return;
    const del=this.db.prepare('DELETE FROM vault WHERE id=?');
    for(const key of removed)del.run(key);
    state.credentials=state.credentials.filter(c=>!removed.has(c.id));
  }
  _editLogin(state, hostId, old, login) {
    fields(login,['id','user','authMode','credentialId','password'],'登录账号');
    const identityId=id(login.id||'default','账号编号');
    const previous=old && find(old.identities,identityId);
    if(login.authMode!=='hostPassword') {
      if(own(login,'password'))fail('填写本机密码时请选择主机独立密码');
      return login;
    }
    const owned=previous?.authMode==='hostPassword' && find(state.credentials,previous.credentialId);
    if(login.credentialId && (!owned || login.credentialId!==owned.id))fail('主机独立密码不能引用其他账号的凭据');
    if(login.password===undefined || login.password==='') {
      if(!owned || previous.user!==text(login.user,'登录用户名',128))fail('请为此主机账号输入密码');
      return {id:identityId,user:login.user,authMode:'hostPassword',credentialId:owned.id};
    }
    this._validateSecret('password',{password:login.password});
    const key=owned?.id||randomUUID();
    const meta={id:key,name:'主机独立密码',type:'password',revision:(owned?.revision||0)+1,owner:{hostId,identityId}};
    this._seal(state,meta,{password:login.password});
    return {id:identityId,user:login.user,authMode:'hostPassword',credentialId:key};
  }
  putHost(raw){
    fields(raw,[...hostFields,'hostKey','elevation'],'主机');
    return this._write(s=>{
      const old=raw.id?find(s.hosts,id(raw.id)):null;
      const hostId=id(raw.id||randomUUID());
      const identities=own(raw,'identities')
        ? list(raw.identities,'登录账号',64).map(login=>this._editLogin(s,hostId,old,login))
        : old?.identities??[];
      if(old && old.source!=='manual'){
        const provider=find(s.providers,old.source);
        if(!provider?.environmentIds.includes(old.envId) && (own(raw,'identities')||raw.elevation!=null))fail('此环境已超出来源授权范围');
        // An explicit owner choice takes precedence, even if it matches the current source.
        // A null edit clears the override and immediately restores the latest source value.
        const sourceType=old.sourceTerminalType??old.terminalType;
        const reset=raw.terminalType===null;
        const terminalType=reset?sourceType:raw.terminalType??old.terminalType;
        const merged=normalizeHost(s,{...old,...raw,terminalType,identities});
        if(!reset && (own(raw,'terminalType') || old.sourceTerminalType))merged.sourceTerminalType=sourceType;
        const inventory=({terminalType,sourceTerminalType,...h})=>({...h,hostKey:'',identities:h.identities.map(({id,user})=>({id,user}))});
        if(!equal(inventory(old),inventory(merged)))fail('来源插件管理的主机仅允许本地更新终端类型、指纹和账号密码');
        for(const login of merged.identities){
          if(login.authMode==='hostPassword')continue;
          const alias=s.sourceLoginRefs?.[old.id]?.[login.id];
          const mapped=(provider?.environmentIds.includes(old.envId) && alias && provider.credentialMap[alias]) || '';
          if(login.credentialId && login.credentialId!==mapped)fail('来源账号只能使用来源映射的共享凭据或本机独立密码');
          login.credentialId=mapped;
        }
        return this._saveHost(s,old,merged,raw.elevation);
      }
      const entry={...old,...raw,id:hostId,identities,source:'manual'};
      if(old && (old.address!==entry.address || old.port!==Number(entry.port)))entry.hostKey='';
      return this._saveHost(s,old,normalizeHost(s,entry),raw.elevation);
    });
  }
  _removalPlan(s,kind,key) {
    id(key);
    if(kind!=='host' && kind!=='environment')fail('删除目标类型无效');
    const isHost=kind==='host';
    const item=find(isHost?s.hosts:s.environments,key);
    if(!item)fail(isHost?'主机不存在或已删除':'环境不存在或已删除');
    const hosts=isHost?[item]:s.hosts.filter(h=>h.envId===key);
    const ids=new Set(hosts.map(h=>h.id));
    const scopes=new Set(hosts.map(h=>'host:'+h.id));
    if(!isHost)scopes.add('env:'+key);
    const summary={id:key,name:item.name,hostCount:hosts.length,sourceHostCount:hosts.filter(h=>h.source!=='manual').length};
    if(isHost)Object.assign(summary,{address:item.address,port:item.port,envId:item.envId});
    const credentials=s.credentials.filter(c=>c.owner && ids.has(c.owner.hostId));
    const elevations=this.db.prepare('SELECT hostId,revision FROM host_elevation ORDER BY hostId')
      .all().filter(r=>ids.has(r.hostId));
    const providers=isHost?[]:s.providers.filter(p=>p.environmentIds.includes(key)).map(p=>p.id);
    const policies=Object.entries(s.policies).filter(([scope])=>scopes.has(scope));
    const shortcuts=s.shortcuts.filter(shortcut=>scopes.has(shortcut.scope));
    const workspaces=isHost?[]:this.boundWorkspaces(key);
    const signature=digest(JSON.stringify(canonical([kind,item,hosts,credentials,elevations,providers,policies,shortcuts,workspaces])));
    return {summary,signature,hosts,ids,scopes};
  }
  previewRemoval(kind,key) {
    const {summary,signature}=this._removalPlan(this._read(),kind,key);
    const now=Date.now();
    for(const [ticket,row] of this.removalTickets)if(row.expires<=now)this.removalTickets.delete(ticket);
    if(this.removalTickets.size>=256)this.removalTickets.delete(this.removalTickets.keys().next().value);
    const ticket=randomUUID();
    this.removalTickets.set(ticket,{kind,key,signature,expires:now+300000});
    return {...summary,ticket};
  }
  _removeAssets(s,kind,key,{hosts,ids,scopes}) {
    const affectedEnvironments=new Set(hosts.map(h=>h.envId));
    if(kind==='environment'){
      affectedEnvironments.add(key);
      for(const provider of s.providers)this._forgetImports(s,provider.id,key);
      s.environments=s.environments.filter(env=>env.id!==key);
      this.db.prepare('DELETE FROM environment_workspaces WHERE env=?').run(key);
      this.db.prepare('DELETE FROM pending_workspace_migration WHERE env=?').run(key);
      // Removing an environment revokes the source's right to repopulate that scope.
      // The registration and its revision watermark can still belong to retained source-owned assets.
      for(const provider of s.providers)provider.environmentIds=provider.environmentIds.filter(envId=>envId!==key);
    }
    for(const hostId of ids){
      this._writeElevation(hostId,null);
      if(s.sourceLoginRefs)delete s.sourceLoginRefs[hostId];
    }
    s.hosts=s.hosts.filter(h=>!ids.has(h.id));
    for(const scope of scopes)delete s.policies[scope];
    s.shortcuts=s.shortcuts.filter(shortcut=>!scopes.has(shortcut.scope));
    // Grant records occupy a separate database. Persist cleanup with the inventory so a restart
    // cannot grant a newly imported same-id node access under the deleted node's permissions.
    if(ids.size)s.pendingHostRevocations=[...new Set([...(s.pendingHostRevocations||[]),...ids])];
    for(const [ticket,row] of this.removalTickets){
      if(row.kind==='host'?ids.has(row.key):affectedEnvironments.has(row.key))this.removalTickets.delete(ticket);
    }
  }
  confirmRemoval(kind,key,ticket) {
    const row=this.removalTickets.get(ticket);
    if(!row || row.kind!==kind || row.key!==key || row.expires<=Date.now())fail('删除确认已失效，请重新查看删除范围');
    this.removalTickets.delete(ticket);
    return this._write(s=>{
      const plan=this._removalPlan(s,kind,key);
      if(plan.signature!==row.signature)fail('资产或删除范围已变化，请重新查看后确认');
      this._removeAssets(s,kind,key,plan);
      return plan.summary;
    });
  }
  removeHost(hostId){return this._write(s=>{
    const old=find(s.hosts,id(hostId));
    if(!old)return false;
    if(old.source!=='manual')fail('请预览并确认来源资产的本地删除');
    this._removeAssets(s,'host',hostId,{hosts:[old],ids:new Set([hostId]),scopes:new Set(['host:'+hostId])});
    return true;
  });}
  pendingRevocations() {return this._read().pendingHostRevocations||[];}
  acknowledgeRevocations(ids) {
    const cleared=new Set(ids);
    this._write(s=>{
      s.pendingHostRevocations=(s.pendingHostRevocations||[]).filter(id=>!cleared.has(id));
      if(!s.pendingHostRevocations.length)delete s.pendingHostRevocations;
    });
  }
  putCredential(raw){
    fields(raw,['id','name','type','password','privateKey','passphrase'],'凭据');
    return this._write(s=>{
      const key=id(raw.id||randomUUID());
      const old=find(s.credentials,key);
      if(old?.owner)fail('主机独立密码只能在所属主机的账号中修改');
      const type=raw.type??old?.type;
      if(!['password','key'].includes(type))fail('凭据类型无效');
      if(type==='password' && (own(raw,'privateKey')||own(raw,'passphrase')) || type==='key' && own(raw,'password'))fail('凭据字段与类型不匹配');
      const before=old?.type===type?this.getCredential(key):{};
      const secret=type==='password'?{password:raw.password??before.password}:{privateKey:raw.privateKey??before.privateKey,passphrase:raw.passphrase??before.passphrase??''};
      this._validateSecret(type,secret);
      const meta={id:key,name:text(raw.name??old?.name,'凭据名称'),type,revision:(old?.revision||0)+1};
      return this._seal(s,meta,secret);
    });
  }
  _validateSecret(type,secret) {
    const required=type==='key'?secret.privateKey:secret.password;
    if(typeof required!=='string' || !required.length || Buffer.byteLength(required)>256*1024 || (type==='key' && (typeof secret.passphrase!=='string'||secret.passphrase.length>8192)))fail('凭据内容无效');
  }
  _seal(state,meta,secret) {
    const blob=encrypt(this.key,meta.id+'|'+meta.type+'|'+meta.revision,secret);
    this.db.prepare('INSERT INTO vault VALUES(?,?) ON CONFLICT(id) DO UPDATE SET blob=excluded.blob').run(meta.id,blob);
    return put(state.credentials,meta);
  }
  getCredential(key){
    id(key,'凭据标识');
    const row=this.db.prepare("SELECT catalog.body, vault.blob FROM vault CROSS JOIN catalog WHERE vault.id=? AND catalog.id=1").get(key);
    if(!row)return null;
    const meta=find(JSON.parse(row.body).credentials,key);
    const decoded=decrypt(this.key,key+'|'+meta.type+'|'+meta.revision,row.blob);
    return {...meta,...decoded};
  }
  removeCredential(key){return this._write(s=>{
    id(key);const meta=find(s.credentials,key);if(!meta)return false;
    if(meta.owner)fail('主机独立密码由所属主机管理');
    if(s.hosts.some(h=>h.identities.some(i=>i.credentialId===key)) || s.providers.some(p=>Object.values(p.credentialMap).includes(key)))fail('凭据仍被主机或来源引用');
    this.db.prepare('DELETE FROM vault WHERE id=?').run(key);s.credentials=s.credentials.filter(c=>c.id!==key);return true;
  });}
  putShortcut(raw){return this._write(s=>{
    fields(raw,['id','name','command','scope'],'快捷命令');
    const item={id:id(raw.id||randomUUID()),name:text(raw.name,'快捷命令名称'),command:text(raw.command,'命令',2048),scope:targetScope(s,raw.scope||'global')};
    return put(s.shortcuts,item);
  });}
  removeShortcut(key){return this._write(s=>{id(key);const old=s.shortcuts.length;s.shortcuts=s.shortcuts.filter(x=>x.id!==key);return old!==s.shortcuts.length;});}
  setPolicy(scope,rule){return this._write(s=>{
    targetScope(s,scope);fields(rule,['allowEnabled','allow','deny','requireApproval','aiReviewEnabled','forceAllApproval'],'命令策略');
    if(typeof rule.allowEnabled!=='boolean')fail('白名单开关无效');
    const limits=entries=>[...new Set(list(entries??[],'策略条目',500).map(v=>text(v,'策略命令',2048)))];
    const previous=s.policies[scope]??{};
    const result={allowEnabled:rule.allowEnabled,allow:limits(rule.allow),deny:limits(rule.deny),
      requireApproval:limits(rule.requireApproval??previous.requireApproval)};
    for(const key of ['aiReviewEnabled','forceAllApproval']){
      if(own(rule,key) && (scope!=='global' || typeof rule[key]!=='boolean'))fail('全局审批设置无效');
      if(scope==='global')result[key]=rule[key]??previous[key]??false;
    }
    return s.policies[scope]=result;
  });}
  _commandPolicy(state,host){
    if(!host)return ()=>({allowed:false,reason:'未知主机'});
    const environmentName=find(state.environments,host.envId)?.name??host.envId;
    const scopes=[['global','全局'],['env:'+host.envId,'环境「'+environmentName+'」'],['host:'+host.id,'主机「'+host.name+'」']];
    const compile=host.terminalType==='vrp'?vrpCommandPolicy:commandPolicy;
    return compile(scopes.filter(([scope])=>state.policies[scope]).map(([scope,label])=>({scope,label,rule:state.policies[scope]})));
  }
  evaluate(hostId,command,stages,options){
    const state=this._read();
    return this._commandPolicy(state,find(state.hosts,hostId))(command,stages,options);
  }
  approvalSettings(){
    const global=this._read().policies.global??{};
    return {forceAllApproval:global.forceAllApproval===true,aiReviewEnabled:global.aiReviewEnabled===true};
  }
  approvalPolicy(hostId,command,stages,options){
    const state=this._read(),host=find(state.hosts,hostId);
    const global=state.policies.global??{};
    if(!host)return {required:true,reason:'未知主机',aiReviewEnabled:false};
    if(global.forceAllApproval)return {required:true,reason:'全量人工审批',aiReviewEnabled:false};
    const env=find(state.environments,host.envId)?.name??host.envId;
    const scopes=[['global','全局'],['env:'+host.envId,'环境「'+env+'」'],['host:'+host.id,'主机「'+host.name+'」']];
    const rules=scopes.map(([scope,label])=>({scope,label,rule:{
      deny:state.policies[scope]?.requireApproval??[],allow:[],allowEnabled:false
    }}));
    const device=host.terminalType==='vrp';
    const compile=device?vrpCommandPolicy:commandPolicy;
    const result=compile(rules)(command,stages,options);
    if(device && result.allowed){
      const diagnostic=result.category==='diagnostic' && result.ordinaryDiagnostic===true;
      // Current configuration keeps its output handling while using display approval.
      const current=result.category==='configuration' && result.rawConfiguration===true;
      if(result.redacted || (result.category!=='query' && !current && !diagnostic))
        return {required:true,reason:result.reason,scope:'vrp',aiReviewEnabled:false};
      // Mandatory review and permission to execute have separate rule sets.
      // Check both before offering automatic approval. "dir" stays separate.
      if((diagnostic || result.command.startsWith('display ')) && this._commandPolicy(state,host)(result.command).allowed)
        return {required:false,reason:'',aiReviewEnabled:global.aiReviewEnabled===true,
          ...(diagnostic?{autoApproveDiagnostic:true}:{autoApproveDisplay:true})};
    }
    return {required:!result.allowed,scope:result.scope,ruleIndex:result.ruleIndex,
      reason:result.allowed?'':result.reason.replaceAll('黑名单','强制审批规则').replace('禁止此命令','要求人工审批'),
      aiReviewEnabled:global.aiReviewEnabled===true};
  }
  evaluateTransfer(hostId,operation){
    if(!['files.list','files.read','files.write'].includes(operation))return {allowed:false,reason:'未知文件操作'};
    return this.evaluate(hostId,operation);
  }
  listShortcuts(hostId){
    const s=this._read(),h=find(s.hosts,hostId);if(!h)return [];
    const check=this._commandPolicy(s,h);
    return s.shortcuts.filter(x=>['global','env:'+h.envId,'host:'+h.id].includes(x.scope)&&check(x.command).allowed);
  }
  exportInventory(format='json'){
    if(!['json','csv'].includes(format))fail('导出格式无效');
    const state=this._read();
    const data={schemaVersion:1,environments:state.environments,hosts:state.hosts.map(h=>({
      ...Object.fromEntries(hostFields.map(k=>[k,h[k]])),
      identities:h.identities.map(({id,user,credentialId,authMode})=>({id,user,credentialId:authMode==='hostPassword'?'':credentialId}))
    }))};
    return format==='csv'?asCSV(data):JSON.stringify(data,null,2);
  }
  importInventory(format,input,{preview=false}={}){
    if(!['json','csv'].includes(format))fail('导入格式无效');
    const source=bounded(input).replace(/^\uFEFF/,'');
    const data=format==='csv'?parseCSV(source):JSON.parse(source);
    fields(data,['schemaVersion','environments','hosts'],'导入配置');
    if(data.schemaVersion!==1)fail('不支持的导入版本');
    const envs=list(data.environments??[],'环境',MAX_ROWS).map(environment);
    unique(envs,x=>x.id,'环境编号');
    const rawHosts=list(data.hosts,'主机');
    return this._write(s=>{
      const changes=[],warnings=[],seen=new Set();
      for(const env of envs){
        const old=find(s.environments,env.id);
        if(!old || !equal(old,env))changes.push({kind:'environment',id:env.id,name:env.name,action:old?'update':'create'});
        put(s.environments,env);
      }
      for(const row of rawHosts){
        fields(row,hostFields,'导入主机');
        const hostId=id(row.id||manualId(row.envId||'default',row.address,row.port));
        if(seen.has(hostId))fail('主机标识重复：'+hostId);seen.add(hostId);
        const old=find(s.hosts,hostId);
        const sameEndpoint=old && old.address===row.address && old.port===Number(row.port??22);
        const identities=list(row.identities??[],'登录账号',64).map(item=>{
          fields(item,['id','user','credentialId'],'导入登录账号');
          const login={...item};
          const saved=old && find(old.identities,login.id||'default');
          if(!login.credentialId && saved?.authMode==='hostPassword' && saved.user===login.user &&
              sameEndpoint && old.envId===(row.envId||'default'))return saved;
          if(login.credentialId && find(s.credentials,login.credentialId)?.owner)fail('资产导入不能引用主机独立密码');
          if(login.credentialId&&!find(s.credentials,login.credentialId)){
            warnings.push({id:hostId,identityId:login.id||'default',message:'未匹配本地凭据，请在导入后关联'});
            login.credentialId='';
          }
          return login;
        });
        const next=normalizeHost(s,{terminalType:old?.terminalType,...row,id:hostId,identities,hostKey:sameEndpoint?old.hostKey:'',
          source:old?.source||'manual',externalId:old?.externalId});
        if(old?.sourceTerminalType)next.sourceTerminalType=old.sourceTerminalType;
        const action=old?(equal(old,next)?'unchanged':'update'):'create';
        if(old && old.source!=='manual' && action!=='unchanged')fail('手工导入不能覆盖来源插件管理的主机：'+old.name);
        changes.push({kind:'host',id:hostId,name:next.name,action});
        this._saveHost(s,old,next);
      }
      return this._receipt(changes,warnings,preview);
    },preview);
  }
  _receipt(changes,warnings,preview){
    const summary={created:0,updated:0,unchanged:0};
    for(const r of changes)summary[{create:'created',update:'updated',unchanged:'unchanged'}[r.action]]++;
    return {preview:Boolean(preview),...summary,changes,warnings};
  }
  configureProvider(raw,expectedVersion){
    fields(raw,['id','name','environmentIds','credentialMap'],'来源配置');
    const providerId=id(raw.id,'来源标识');
    if(providerId==='manual')fail('来源标识保留');
    return this._write(s=>{
      const old=find(s.providers,providerId);
      checkProviderVersion(old,expectedVersion);
      const environmentIds=list(raw.environmentIds,'来源环境',MAX_ROWS).map(v=>id(v,'环境编号'));
      unique(environmentIds,x=>x,'来源环境');
      if(!environmentIds.length || environmentIds.some(v=>!find(s.environments,v)))fail('授权环境不存在或为空');
      for(const removed of old?.environmentIds||[])if(!environmentIds.includes(removed)){
        this.db.prepare('INSERT OR REPLACE INTO import_epochs VALUES(?,?,?)').run(providerId,removed,randomUUID());
        this.db.prepare("UPDATE import_requests SET status='cancelled',body=NULL WHERE source=? AND env=? AND status='preview'").run(providerId,removed);
      }
      const mappings=Object.entries(object(raw.credentialMap??{},'凭据映射'));
      if(mappings.length>1024)fail('凭据映射过多');
      for(const [alias,ref] of mappings){
        id(alias,'来源凭据别名');id(ref,'本地凭据编号');
        const credential=find(s.credentials,ref);
        if(!credential || credential.owner)fail('来源只能映射已有的共享凭据');
      }
      // Older registrations use their original source-only host namespace. A new
      // registration must never take ownership of local hosts retained after deletion.
      const next={...(old??{registration:randomUUID()}),id:providerId,name:text(raw.name??old?.name??providerId,'来源名称'),
        environmentIds,credentialMap:Object.fromEntries(mappings)};
      for(const host of s.hosts.filter(h=>h.source===providerId)){
        if(!environmentIds.includes(host.envId))this._writeElevation(host.id,null);
        const refs=s.sourceLoginRefs?.[host.id] || {};
        for(const login of host.identities){
          if(login.authMode==='hostPassword' && environmentIds.includes(host.envId))continue;
          const alias=refs[login.id];
          const valid=environmentIds.includes(host.envId) && alias && own(next.credentialMap,alias);
          delete login.authMode;
          login.credentialId=valid?next.credentialMap[alias]:'';
        }
      }
      return put(s.providers,next);
    });
  }
  renameProvider(key,name,expectedVersion){
    return this._write(s=>{
      const provider=find(s.providers,id(key,'来源标识'));
      if(!provider)fail('来源不存在或已删除');
      checkProviderVersion(provider,expectedVersion);
      provider.name=text(name,'来源名称');
      return {id:provider.id,name:provider.name};
    });
  }
  removeProvider(key,expectedVersion){
    return this._write(s=>{
      const provider=find(s.providers,id(key,'来源标识'));
      if(!provider)fail('来源不存在或已删除');
      checkProviderVersion(provider,expectedVersion);
      let retainedHosts=0;
      for(const host of s.hosts){
        if(host.source!==key)continue;
        host.source='manual';delete host.externalId;delete host.sourceTerminalType;
        if(s.sourceLoginRefs)delete s.sourceLoginRefs[host.id];
        retainedHosts++;
      }
      for(const env of s.environments)this._forgetImports(s,key,env.id);
      delete s.receipts['src:'+key];
      s.providers=s.providers.filter(p=>p.id!==key);
      return {id:key,name:provider.name??key,retainedHosts};
    });
  }
  _forgetImports(s,source,envId){
    this.db.prepare('INSERT OR REPLACE INTO import_epochs VALUES(?,?,?)').run(source,envId,randomUUID());
    this.db.prepare('DELETE FROM import_events WHERE source=? AND env=?').run(source,envId);
    delete s.receipts['legacy:'+JSON.stringify([source,envId])];
    this.db.prepare('DELETE FROM import_requests WHERE source=? AND env=?').run(source,envId);
    this.db.prepare('DELETE FROM import_versions WHERE source=? AND env=?').run(source,envId);
  }
  _importVersion(source,envId){
    return this.db.prepare('SELECT version FROM import_versions WHERE source=? AND env=?').get(source,envId)?.version??0;
  }
  _importScope(s,source,envId){
    const config=find(s.providers,id(source)),env=find(s.environments,id(envId));
    if(!env||!config?.environmentIds.includes(envId))throw Object.assign(Error('来源未获准写入目标环境，请刷新可选目标'),{code:'TARGET_UNAVAILABLE'});
    const version=this._importVersion(source,envId);
    const hosts=s.hosts.filter(h=>h.source===source && h.envId===envId);
    // Include edits made via the local asset forms, as well as legacy writes.
    const epoch=this.db.prepare('SELECT epoch FROM import_epochs WHERE source=? AND env=?').get(source,envId)?.epoch;
    const ids=new Set(hosts.map(h=>h.id));
    const scopes=new Set(hosts.map(h=>'host:'+h.id));
    const settings=this.db.prepare('SELECT hostId,revision FROM host_elevation ORDER BY hostId').all().filter(r=>ids.has(r.hostId));
    const credentials=s.credentials.filter(c=>c.owner && ids.has(c.owner.hostId)).map(c=>[c.id,c.revision]);
    const rules=Object.entries(s.policies).filter(([key])=>scopes.has(key));
    const shortcuts=s.shortcuts.filter(row=>scopes.has(row.scope));
    const legacyHash=s.receipts['legacy:'+JSON.stringify([source,envId])]?.hash;
    const base=digest(JSON.stringify(canonical([version,epoch,legacyHash,config.registration,config.credentialMap,hosts,settings,credentials,rules,shortcuts])));
    return {config,env,version,base};
  }
  importTargets(source){
    const s=this._read(),p=find(s.providers,id(source));
    if(!p)return [];
    return p.environmentIds.map(envId=>{
      const {env,version,base}=this._importScope(s,source,envId);
      return {source,sourceName:p.name||source,envId,envName:env.name,version,base};
    });
  }
  importRequest(source,envId,requestId){
    id(requestId,'请求编号');
    this._importScope(this._read(),source,envId);
    const r=this.db.prepare('SELECT status,result,expires FROM import_requests WHERE source=? AND env=? AND request=?').get(source,envId,requestId);
    if(!r)return {source,envId,requestId,status:'notFound'};
    if(r.status==='expired' || (r.status==='preview' && r.expires<=Date.now()))return {source,envId,requestId,status:'expired'};
    return {...JSON.parse(r.result),status:r.status};
  }
  _scopedChanges(s,config,envId,body,preview){
    const {changes,warnings,seen}=this._applyProviderRows(s,config,body.hosts,envId);
    const result=this._receipt(changes,warnings,preview);
    const removed=body.mode==='append'?[]:s.hosts.filter(h=>h.source===config.id && h.envId===envId && !seen.has(h.externalId));
    if(removed.length){
      const ids=new Set(removed.map(h=>h.id));
      if(!preview)this._removeAssets(s,'hosts',envId,{hosts:removed,ids,scopes:new Set(removed.map(h=>'host:'+h.id))});
      for(const h of removed)changes.push({kind:'host',id:h.id,name:h.name,action:'remove'});
    }
    return {...result,removed:removed.length,outside:s.hosts.filter(h=>h.envId===envId && h.source!==config.id).length};
  }
  prepareImport(source,args){
    const {envId,requestId,base,mode,hosts,complete,mappingVersion}=args;
    fields(args,['source','envId','requestId','base','mode','hosts','complete','mappingVersion'],'导入请求');
    id(requestId,'请求编号');id(envId,'环境编号');
    if(!['append','replace','clear'].includes(mode))fail('导入方式无效');
    list(hosts,'来源主机');
    if(mode==='replace' && complete!==true)throw Object.assign(Error('来源采集不完整，原资产已保留'),{code:'INCOMPLETE'});
    if(mode==='clear' && hosts.length)fail('清空操作不得携带主机');
    const body={mode,hosts,complete:complete===true,mappingVersion:mappingVersion??null};
    const serialized=bounded(JSON.stringify(body));
    const hash=digest(JSON.stringify(canonical([base,body])));
    return this._write(s=>{
      const scope=this._importScope(s,source,envId);
      const existing=this.db.prepare('SELECT hash FROM import_requests WHERE source=? AND env=? AND request=?').get(source,envId,requestId);
      if(existing){
        if(existing.hash!==hash)throw Object.assign(Error('同一请求编号对应不同内容'),{code:'REQUEST_CONFLICT'});
        return this.importRequest(source,envId,requestId);
      }
      if(scope.base!==base)throw Object.assign(Error('该环境的资产或配置已变化，请重新预览'),{code:'STALE_TARGET'});
      // Validate using the real row reconciliation including vault/elevation writes, then undo the dry run.
      this.db.exec('SAVEPOINT import_preview');
      let diff;
      try{diff=this._scopedChanges(structuredClone(s),scope.config,envId,body,true);}
      finally{this.db.exec('ROLLBACK TO import_preview; RELEASE import_preview');}
      const ticket=randomUUID(),expires=Date.now()+15*60_000;
      // Retain compact idempotency tombstones after the detailed receipt expires.
      this.db.prepare("UPDATE import_requests SET result=json_remove(result,'$.changes','$.warnings') WHERE status='committed' AND expires<? AND json_type(result,'$.changes') IS NOT NULL").run(Date.now()-7*86400000);
      const result={source,envId,requestId,ticket,expires,version:scope.version,mode,...diff,status:'preview'};
      this.db.prepare("UPDATE import_requests SET status='expired',body=NULL,result=json_remove(result,'$.changes') WHERE status='preview' AND expires<=?").run(Date.now());
      this.db.prepare('INSERT INTO import_requests VALUES(?,?,?,?,?,?,?,?,?,?)')
        .run(source,envId,requestId,hash,ticket,expires,base,serialized,'preview',JSON.stringify(result));
      return result;
    });
  }
  finishImport(source,{envId,requestId,ticket},cancel=false,validateMapping){
    id(requestId,'请求编号');id(ticket,'预览编号');
    return this._write(s=>{
      const scope=this._importScope(s,source,envId);
      const r=this.db.prepare('SELECT * FROM import_requests WHERE source=? AND env=? AND request=?').get(source,envId,requestId);
      if(!r||r.ticket!==ticket)throw Object.assign(Error('预览不存在，请重新预览'),{code:'UNKNOWN_PREVIEW'});
      if(r.status==='committed')return {...JSON.parse(r.result),replayed:true};
      if(r.status!=='preview'||r.expires<=Date.now())throw Object.assign(Error('预览已过期或已取消，请重新预览'),{code:'PREVIEW_CLOSED'});
      if(cancel){
        const result={source,envId,requestId,status:'cancelled'};
        this.db.prepare("UPDATE import_requests SET status='cancelled',body=NULL,result=? WHERE source=? AND env=? AND request=?")
          .run(JSON.stringify(result),source,envId,requestId);
        return result;
      }
      if(scope.base!==r.base)throw Object.assign(Error('该环境已变化，请重新预览'),{code:'STALE_TARGET'});
      const body=JSON.parse(r.body);
      validateMapping?.(body.mappingVersion);
      const diff=this._scopedChanges(s,scope.config,envId,body,false);
      const version=scope.version+1,result={source,envId,requestId,mode:body.mode,version,...diff,status:'committed'};
      this.db.prepare('INSERT OR REPLACE INTO import_versions VALUES(?,?,?)').run(source,envId,version);
      this.db.prepare("UPDATE import_requests SET status='committed',body=NULL,result=? WHERE source=? AND env=? AND request=?")
        .run(JSON.stringify(result),source,envId,requestId);
      return result;
    });
  }
  _applyProviderRows(s,config,records,scopeEnv){
    const source=config.id;
    const changes=[],warnings=[],seen=new Set();
    const byId=new Map(s.hosts.map(host=>[host.id,host]));
    for(const [index,row] of records.entries()){
      try{
        fields(row,['externalId','envId','name','kind','address','port','identities','defaultIdentityId','terminalType'],'来源主机');
        const externalId=text(row.externalId,'外部资源标识',320);
        if(seen.has(externalId))fail('外部资源标识重复：'+externalId);seen.add(externalId);
        const envId=id(row.envId??scopeEnv??(config.environmentIds.length===1?config.environmentIds[0]:undefined),'来源环境');
        if(scopeEnv && envId!==scopeEnv)fail('清单含有其他环境：'+envId);
        const legacyParts=config.registration ? [source,config.registration,externalId] : [source,externalId];
        const legacyId='src-'+digest(JSON.stringify(legacyParts)).slice(0,32);
        const original=byId.get(legacyId);
        const scopedId='src-'+digest(JSON.stringify(['environment',...legacyParts,envId])).slice(0,32);
        const scoped=byId.has(scopedId) || (original && original.envId!==envId) || (scopeEnv && !original && config.environmentIds.length>1);
        const hostId=scoped?scopedId:legacyId;
        if(!config.environmentIds.includes(envId))fail('来源未获准写入环境：'+envId);
        const env=find(s.environments,envId);if(!env)fail('环境不存在');
        const old=byId.get(hostId);
        if(old && (old.source!==source || old.externalId!==externalId))fail('资产标识与现有所有者冲突');
        const sameEndpoint=old && old.address===row.address && old.port===Number(row.port??22);
        const identities=list(row.identities??[],'来源登录账号',64).map(login=>{
          fields(login,['id','user','credentialRef'],'来源登录账号');
          const ref=login.credentialRef? id(login.credentialRef,'来源凭据别名') : '';
          if(ref && !own(config.credentialMap,ref))fail('来源未获准使用凭据别名：'+ref);
          const saved=old && find(old.identities,login.id||'default');
          if(sameEndpoint && old.envId===envId && saved?.authMode==='hostPassword' && saved.user===login.user)return saved;
          return {id:login.id||'default',user:login.user,credentialId:ref?config.credentialMap[ref]:''};
        });
        s.sourceLoginRefs??={};
        s.sourceLoginRefs[hostId]=Object.fromEntries((row.identities||[]).map(login=>[login.id||'default',login.credentialRef||'']));
        // A legacy source that omitted terminalType must not put a known switch back on Bash.
        const declared=row.terminalType===undefined ? (old?.sourceTerminalType??old?.terminalType) : row.terminalType;
        const next=normalizeHost(s,{...row,terminalType:declared,id:hostId,envId,source,externalId,identities,
          hostKey:sameEndpoint?old.hostKey:''});
        if(old?.sourceTerminalType){
          next.sourceTerminalType=next.terminalType;
          next.terminalType=old.terminalType;
        }
        const action=old?(equal(old,next)?'unchanged':'update'):'create';
        changes.push({kind:'host',id:hostId,name:next.name,action});
        this._saveHost(s,old,next);
      }catch(error){throw Error('第 '+(index+1)+' 条主机记录：'+error.message,{cause:error});}
    }
    return {changes,warnings,seen};
  }
  syncProvider(source,envelope,{preview=false}={}){
    id(source,'来源标识');
    fields(envelope,['schemaVersion','revision','mode','hosts','envId'],'来源请求');
    if(Buffer.byteLength(JSON.stringify(envelope))>MAX_BYTES)fail('来源请求过大');
    if(envelope.schemaVersion!==1 || !Number.isSafeInteger(envelope.revision) || envelope.revision<1)fail('来源版本无效');
    if(!['full','partial'].includes(envelope.mode))fail('来源模式须为 full 或 partial');
    const records=list(envelope.hosts,'来源主机');
    const hash=digest(JSON.stringify(canonical(envelope)));
    return this._write(s=>{
      const config=find(s.providers,source);
      if(!config)fail('未配置此来源');
      if(!config.environmentIds.length)fail('此来源当前没有获准写入的环境');
      const fixed=envelope.envId===undefined?null:id(envelope.envId,'目标环境');
      const targets=[...new Set(records.map(row=>row?.envId || fixed || (config.environmentIds.length===1?config.environmentIds[0]:null)))];
      if(fixed && targets.some(env=>env!==fixed))fail('请求包含目标环境以外的主机');
      const legacyTarget=fixed || (targets.length===1 ? targets[0] : !targets.length && config.environmentIds.length===1 ? config.environmentIds[0]:null);
      if(legacyTarget && !config.environmentIds.includes(legacyTarget))fail('来源未获准写入环境：'+legacyTarget);
      const receiptKey=legacyTarget?'legacy:'+JSON.stringify([source,legacyTarget]):'src:'+source;
      const affected=legacyTarget?[legacyTarget]:targets.length?targets:config.environmentIds;
      const coordinated=affected.some(env=>env && this._importVersion(source,env)>0);
      if(coordinated && !legacyTarget)fail('请逐环境预览和提交，空清单须指定 envId');
      const guardKey=JSON.stringify([source,legacyTarget]);
      const guard=coordinated?this._importScope(s,source,legacyTarget).base:null;
      const oldReceipt=s.receipts['src:'+source];
      const historicIds=new Set(oldReceipt?.receipt?.changes?.map(row=>row.id));
      const knownScopes=new Set(s.hosts.filter(h=>historicIds.has(h.id)).map(h=>h.envId));
      const historic=oldReceipt && !oldReceipt.scoped && (oldReceipt.hash===hash ||
        (knownScopes.size===1 && knownScopes.has(legacyTarget)) || (!knownScopes.size && config.environmentIds.length===1));
      if(oldReceipt && !oldReceipt.scoped && knownScopes.size===1 && historicIds.size &&
        s.hosts.filter(h=>historicIds.has(h.id)).length===historicIds.size){
        const historicKey='legacy:'+JSON.stringify([source,[...knownScopes][0]]);
        s.receipts[historicKey]??=oldReceipt;
      }
      const prior=s.receipts[receiptKey] || (historic?oldReceipt:null);
      if(!legacyTarget){
        for(const target of affected){
          const earlier=s.receipts['legacy:'+JSON.stringify([source,target])];
          if(earlier && earlier.hash!==hash && earlier.revision>=envelope.revision)fail('旧版混合清单与环境修订冲突，请逐环境导入');
        }
      }
      if(prior && prior.revision>envelope.revision)fail('来源修订过期');
      if(prior && prior.revision===envelope.revision){
        if(hash!==prior.hash)fail('同一来源修订的内容冲突');
        return {...prior.receipt,preview:Boolean(preview),replayed:true};
      }
      if(coordinated && !preview){
        const saved=this.legacyPreviews.get(guardKey);
        if(saved?.base!==guard || saved.hash!==hash || saved.expires<=Date.now())fail('环境已变化，请用相同清单先预览再提交');
      }
      const {changes,warnings,seen}=this._applyProviderRows(s,config,records,legacyTarget);
      // Missing rows in a full inventory are reported for review. A partial page is never a delete instruction.
      if(envelope.mode==='full')for(const h of s.hosts){
        if(h.source===source && (!legacyTarget||h.envId===legacyTarget) && !seen.has(h.externalId))warnings.push({id:h.id,externalId:h.externalId,message:'完整快照未包含本资产，已保留待核对'});
      }
      const receipt={source,revision:envelope.revision,...this._receipt(changes,warnings,preview),replayed:false};
      if(coordinated && preview)this.legacyPreviews.set(guardKey,{hash,base:guard,expires:Date.now()+900000});
      if(!preview){
        if(coordinated){
          this.legacyPreviews.delete(guardKey);
          this.db.prepare('UPDATE import_versions SET version=version+1 WHERE source=? AND env=?').run(source,legacyTarget);
        }
        const accepted={revision:envelope.revision,hash,receipt,scoped:!!legacyTarget};
        s.receipts[receiptKey]=accepted;
        s.receipts['src:'+source]=accepted;
        if(!legacyTarget)for(const target of affected)if(target)s.receipts['legacy:'+JSON.stringify([source,target])]=accepted;
      }
      return receipt;
    },preview);
  }
}
