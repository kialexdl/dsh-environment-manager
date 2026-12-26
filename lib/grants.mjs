import { createHash, randomUUID } from 'node:crypto';
import { closeSync, constants, fchmodSync, lstatSync, mkdirSync, openSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { offersConfiguredScope } from './task-scope.mjs';

const MODES = new Set(['ask', 'all', 'deny']);
const MAX_FIELD = 1024;
const MAX_ACTION = 8192;
const scopeKind='configured-commands';
function validateOffer(offer) {
  if(!offersConfiguredScope(offer,scopeKind) || typeof offer.policyRevision!=='string' || !/^[0-9a-f]{64}$/.test(offer.policyRevision))
    throw new TypeError('无效的免审批配置或版本');
  const hasRoot=offer.rootRevision!==undefined || offer.rootCommand!==undefined;
  if(hasRoot){field(offer.rootRevision,'切换配置版本');field(offer.rootCommand,'切换命令',2048);}
  return offer;
}
const reviewedOperation = action => ['run','elevate','command_plan','terminal_reply'].includes(action?.kind);
const auditOperation = action => action.kind==='command_plan'?{commands:action.commands}:{command:action.command};

function field(value, name, max = MAX_FIELD) {
  if (typeof value !== 'string' || !value.trim() || value.length > max || /[\x00-\x1f\x7f]/.test(value)) {
    throw new TypeError(`Invalid ${name}`);
  }
  return value;
}

function targetOf(target) {
  if (!target || typeof target !== 'object' || typeof target.isDefault !== 'boolean') {
    throw new TypeError('Expected a target resolved from the inventory');
  }
  return {
    hostId:field(target.hostId, 'host identifier'),
    identityId:field(target.identityId, 'login identifier'),
    user:field(target.user, 'login user'),
    signature:field(target.signature, 'target signature', 2048),
    isDefault:target.isDefault
  };
}

// The owner's node decision covers the exact login configurations in the dialog.
// Keep individual signed rights so later additions, rotations and revocations cannot
// silently expand an older grant.
export function accountScope(targets){
  const rows=targets.map(t=>[t.hostId,t.identityId,t.user,t.signature,t.isDefault]).sort((a,b)=>a[1]<b[1]?-1:a[1]>b[1]?1:0);
  return createHash('sha256').update(JSON.stringify(rows)).digest('hex');
}

// The originator supplies operation metadata and, for files, a content digest.
// Compare the complete, deterministic representation when resuming a request.
function encodeAction(action) {
  if (!action || Array.isArray(action) || typeof action !== 'object') throw new TypeError('Expected action metadata');
  let nodes = 0;
  function normalize(value, depth) {
    if (depth > 12 || ++nodes > 512) throw new TypeError('Action metadata is too large');
    if (value === null || typeof value === 'boolean') return value;
    if (typeof value === 'number' && Number.isFinite(value)) return value;
    if (typeof value === 'string' && value.length <= MAX_ACTION) return value;
    if (Array.isArray(value)) return value.map(item => normalize(item, depth + 1));
    if (value && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) {
      const result = Object.create(null);
      for (const key of Object.keys(value).sort()) {
        if (['__proto__','constructor','prototype'].includes(key) || !key || key.length > 128) {
          throw new TypeError('Invalid action field');
        }
        result[key] = normalize(value[key], depth + 1);
      }
      return result;
    }
    throw new TypeError('Unsupported action metadata');
  }
  const serialized = JSON.stringify(normalize(action, 0));
  if (Buffer.byteLength(serialized) > (Array.isArray(action.commands)?MAX_ACTION*2:MAX_ACTION)) throw new TypeError('Action metadata is too large');
  return serialized;
}

const scopeSchema = `CREATE TABLE IF NOT EXISTS task_scopes (
  chat TEXT NOT NULL REFERENCES chats(id) ON DELETE CASCADE, host TEXT NOT NULL, login TEXT NOT NULL,
  username TEXT NOT NULL, signature TEXT NOT NULL, root_revision TEXT, policy_revision TEXT NOT NULL,
  PRIMARY KEY(chat,host,login)
) STRICT;`;

const schema = `
CREATE TABLE IF NOT EXISTS chats (
  id TEXT PRIMARY KEY, label TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS chat_workspaces (
  chat TEXT PRIMARY KEY REFERENCES chats(id) ON DELETE CASCADE, workspace TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS chat_workspace_members ON chat_workspaces(workspace);
CREATE TABLE IF NOT EXISTS grant_migrations (name TEXT PRIMARY KEY) STRICT;
CREATE TABLE IF NOT EXISTS modes (
  host TEXT PRIMARY KEY, mode TEXT NOT NULL CHECK(mode IN ('ask','deny','all'))
) STRICT;
CREATE TABLE IF NOT EXISTS rights (
  chat TEXT NOT NULL REFERENCES chats(id) ON DELETE CASCADE, host TEXT NOT NULL, login TEXT NOT NULL,
  username TEXT NOT NULL, signature TEXT NOT NULL, blocked INTEGER NOT NULL CHECK(blocked IN (0,1)),
  PRIMARY KEY(chat,host,login)
) STRICT;
${scopeSchema}
CREATE TABLE IF NOT EXISTS approved_commands (
  chat TEXT NOT NULL REFERENCES chats(id) ON DELETE CASCADE, host TEXT NOT NULL, login TEXT NOT NULL,
  username TEXT NOT NULL, signature TEXT NOT NULL, effective_user TEXT NOT NULL, command TEXT NOT NULL,
  created INTEGER NOT NULL, command_context TEXT NOT NULL DEFAULT '',
  PRIMARY KEY(chat,host,login,effective_user,command)
) STRICT;
CREATE TABLE IF NOT EXISTS terminal_history (
  chat TEXT NOT NULL REFERENCES chats(id) ON DELETE CASCADE, host TEXT NOT NULL, login TEXT NOT NULL,
  signature TEXT NOT NULL, connection TEXT NOT NULL, effective_user TEXT NOT NULL, identity_epoch INTEGER NOT NULL,
  PRIMARY KEY(chat,host,login)
) STRICT;
CREATE TABLE IF NOT EXISTS requests (
  id TEXT PRIMARY KEY, chat TEXT NOT NULL, host TEXT NOT NULL, login TEXT NOT NULL,
  username TEXT NOT NULL, signature TEXT NOT NULL, is_default INTEGER NOT NULL,
  action TEXT NOT NULL, state TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS requests_pending
  ON requests(chat,host,login) WHERE state='pending';
CREATE INDEX IF NOT EXISTS requests_expiry ON requests(expires);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, event TEXT NOT NULL, actor TEXT NOT NULL, details TEXT NOT NULL
) STRICT;`;

function receipt(row) {
  if (!row) return null;
  return {id:row.id, chatId:row.chat, hostId:row.host, identityId:row.login,
    user:row.username, signature:row.signature, isDefault:!!row.is_default,
    action:JSON.parse(row.action), status:row.state, createdAt:row.created, expiresAt:row.expires};
}

export class Grants {
  #db;
  #now;
  #ttl;
  #notify;

  constructor(directory, {now = Date.now, ttlMs = 300_000, onInvalidate = () => {}} = {}) {
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > 86_400_000) throw new RangeError('Invalid approval lifetime');
    mkdirSync(directory, {recursive:true, mode:0o700});
    const filename = join(directory, 'grants.sqlite');
    if (process.platform==='win32') {
      const existing=lstatSync(filename,{throwIfNoEntry:false});
      if (existing && !existing.isFile()) throw new Error('授权数据库文件无效');
    }
    const fd = openSync(filename, constants.O_CREAT | constants.O_RDWR | (constants.O_NOFOLLOW ?? 0), 0o600);
    // Win32 files inherit the private data directory's ACL. POSIX mode bits apply on Unix.
    try { if (process.platform!=='win32') fchmodSync(fd, 0o600); } finally { closeSync(fd); }
    this.#db = new DatabaseSync(filename);
    this.#now = now;
    this.#ttl = ttlMs;
    this.#notify = onInvalidate;
    this.#db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;');
    try {
      this.#tx(()=>{
        this.#db.exec(schema);
        if(!this.#db.prepare('PRAGMA table_info(approved_commands)').all().some(c=>c.name==='command_context'))
          this.#db.exec("ALTER TABLE approved_commands ADD COLUMN command_context TEXT NOT NULL DEFAULT ''");
        const columns=this.#db.prepare('PRAGMA table_info(task_scopes)').all().map(column=>column.name);
        if(!columns.includes('policy_revision') || columns.includes('kind')){
          // A previous consent applied to a built-in read scope. Never assign it
          // to the new administrator-defined list. Preserve node rights and history.
          this.#db.exec('DROP TABLE task_scopes');
          this.#db.exec(scopeSchema);
          this.#db.exec(`UPDATE requests SET state='stale' WHERE state IN ('pending','approved')
            AND json_extract(action,'$.scopeOffer.kind') IN ('network-read','host-read')`);
        }
      });
    }catch(error){this.#db.close();throw error;}
  }

  #tx(work) {
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const value = work();
      this.#db.exec('COMMIT');
      return value;
    } catch (error) {
      this.#db.exec('ROLLBACK');
      throw error;
    }
  }

  #log(event, details, actor) {
    const result = this.#db.prepare('INSERT INTO audit(at,event,actor,details) VALUES(?,?,?,?)')
      .run(this.#now(), event, actor, encodeAction(details));
    if (Number(result.lastInsertRowid) % 128 === 0) {
      this.#db.prepare('DELETE FROM audit WHERE seq <= ?').run(Number(result.lastInsertRowid) - 50_000);
    }
  }

  audit(event, details = {}, actor = 'system') {
    this.#log(field(event,'audit event'), details, field(actor,'audit actor'));
  }

  auditList(limit = 200) {
    if (!Number.isInteger(limit) || limit < 1 || limit > 1000) throw new RangeError('Invalid audit limit');
    return this.#db.prepare('SELECT seq,at,event,actor,details FROM audit ORDER BY seq DESC LIMIT ?')
      .all(limit).map(row => ({...row, details:JSON.parse(row.details)}));
  }

  #expire() {
    const now = this.#now();
    const rows = this.#db.prepare("UPDATE requests SET state='expired' WHERE state IN ('pending','approved') AND expires <= ? RETURNING id,chat,host,login").all(now);
    for (const row of rows) this.#log('approval.expired', {id:row.id,chatId:row.chat,hostId:row.host,identityId:row.login}, 'system');
    this.#db.prepare('DELETE FROM requests WHERE expires < ?').run(now - 14 * 86_400_000);
  }

  registerChat(chatId, label = chatId) {
    field(chatId,'session identifier');
    field(label,'session name');
    this.#db.prepare('INSERT INTO chats(id,label) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET label=excluded.label WHERE label<>excluded.label')
      .run(chatId,label);
  }

  listChats() {
    return this.#db.prepare('SELECT id,label FROM chats ORDER BY label,id').all().map(row=>({...row}));
  }

  claimExemptionsInitialization() {
    return this.#db.prepare("INSERT OR IGNORE INTO grant_migrations(name) VALUES('approval-exemptions-file-v1')").run().changes===1;
  }

  adoptLegacyWorkspace(workspaceId) {
    if(workspaceId!=null)field(workspaceId,'workspace identifier');
    this.#tx(()=>{
      const first=this.#db.prepare("INSERT OR IGNORE INTO grant_migrations(name) VALUES('environment-workspaces-v1')").run().changes;
      if(!first)return;
      if(workspaceId){
        this.#db.prepare('INSERT OR IGNORE INTO chat_workspaces(chat,workspace) SELECT id,? FROM chats').run(workspaceId);
      }else{
        // A database with no evidence of ownership cannot transfer an old grant
        // to whichever workspace happens to contain a similarly named chat.
        // Preserve explicit blocks and already scoped sessions. An owner may
        // confirm a pending binding later, but stale approvals never revive.
        const unowned='chat NOT IN (SELECT chat FROM chat_workspaces)';
        this.#db.exec(`
          UPDATE requests SET state='cancelled' WHERE state IN ('approved','pending') AND ${unowned};
          DELETE FROM rights WHERE blocked=0 AND ${unowned};
          DELETE FROM task_scopes WHERE ${unowned};
          DELETE FROM approved_commands WHERE ${unowned};
          DELETE FROM terminal_history WHERE ${unowned};
          DELETE FROM chats WHERE id NOT IN (SELECT chat FROM chat_workspaces) AND id NOT IN (SELECT chat FROM rights);
        `);
      }
    });
  }

  workspaceChats() {
    return new Map(this.#db.prepare('SELECT chat,workspace FROM chat_workspaces').all().map(row=>[row.chat,row.workspace]));
  }

  chatWorkspace(chatId) {
    return this.#db.prepare('SELECT workspace FROM chat_workspaces WHERE chat=?').get(chatId)?.workspace??null;
  }

  assignChat(chatId,label,workspaceId) {
    field(chatId,'session identifier');field(workspaceId,'workspace identifier');
    if(this.chatWorkspace(chatId)===workspaceId)return;
    const changed=this.#tx(()=>{
      const prior=this.#db.prepare('SELECT id FROM chats WHERE id=?').get(chatId);
      if(prior){
        this.#db.prepare("UPDATE requests SET state='cancelled' WHERE chat=? AND state IN ('approved','pending')").run(chatId);
        this.#db.prepare('DELETE FROM rights WHERE chat=? AND blocked=0').run(chatId);
        this.#db.prepare('DELETE FROM task_scopes WHERE chat=?').run(chatId);
        this.#db.prepare('DELETE FROM approved_commands WHERE chat=?').run(chatId);
        this.#db.prepare('DELETE FROM terminal_history WHERE chat=?').run(chatId);
        this.#log('session.workspace-changed',{chatId,workspaceId},'system');
      }
      this.registerChat(chatId,label);
      this.#db.prepare('INSERT INTO chat_workspaces(chat,workspace) VALUES(?,?) ON CONFLICT(chat) DO UPDATE SET workspace=excluded.workspace').run(chatId,workspaceId);
      return !!prior;
    });
    if(changed)this.#notify({chatId,reason:'session'});
  }

  clearWorkspaceHosts(workspaceId, hostIds) {
    field(workspaceId,'workspace identifier');
    this.#tx(()=>{
      const members='chat IN (SELECT chat FROM chat_workspaces WHERE workspace=?) AND host=?';
      const stale=this.#db.prepare("UPDATE requests SET state='cancelled' WHERE "+members+" AND state IN ('approved','pending')");
      const rights=this.#db.prepare('DELETE FROM rights WHERE '+members+' AND blocked=0');
      const scopes=this.#db.prepare('DELETE FROM task_scopes WHERE '+members);
      const commands=this.#db.prepare('DELETE FROM approved_commands WHERE '+members);
      const history=this.#db.prepare('DELETE FROM terminal_history WHERE '+members);
      for(const hostId of hostIds){
        stale.run(workspaceId,hostId);rights.run(workspaceId,hostId);
        scopes.run(workspaceId,hostId);commands.run(workspaceId,hostId);history.run(workspaceId,hostId);
      }
    });
  }

  forgetChat(chatId) {
    field(chatId,'session identifier');
    this.#tx(() => {
      this.#db.prepare("UPDATE requests SET state='cancelled' WHERE chat=? AND state IN ('pending','approved')").run(chatId);
      this.#db.prepare('DELETE FROM chats WHERE id=?').run(chatId);
      this.#log('session.closed',{chatId},'system');
    });
    this.#notify({chatId,reason:'session'});
  }

  getMode(hostId) {
    return this.#db.prepare('SELECT mode FROM modes WHERE host=?').get(field(hostId,'host identifier'))?.mode ?? 'ask';
  }

  setMode(hostId, mode, actor = 'user') {
    field(hostId,'host identifier');
    if (!MODES.has(mode)) throw new TypeError('Invalid node policy');
    const changed = this.#tx(() => {
      const old = this.getMode(hostId);
      if (old === mode) return false;
      this.#db.prepare('INSERT INTO modes(host,mode) VALUES(?,?) ON CONFLICT(host) DO UPDATE SET mode=excluded.mode').run(hostId,mode);
      if (mode === 'deny') {
        this.#db.prepare('DELETE FROM task_scopes WHERE host=?').run(hostId);
        this.#db.prepare('DELETE FROM approved_commands WHERE host=?').run(hostId);
        this.#db.prepare('DELETE FROM rights WHERE host=? AND blocked=0').run(hostId);
        this.#db.prepare("UPDATE requests SET state='cancelled' WHERE host=? AND state IN ('pending','approved')").run(hostId);
      } else if (mode === 'all') {
        // Opening a node must not dispatch an operation which a human never reviewed.
        this.#db.prepare("UPDATE requests SET state='cancelled' WHERE host=? AND state='pending' AND (is_default=1 OR json_type(action,'$.accountScope')='text')").run(hostId);
      }
      if(old==='all' && mode==='ask'){
        // Requiring individual node approval invalidates scopes and remembered
        // command approvals whose underlying access was supplied solely by the
        // previous implicit node policy.
        this.#db.prepare(`DELETE FROM task_scopes WHERE host=? AND NOT EXISTS (
          SELECT 1 FROM rights WHERE rights.chat=task_scopes.chat AND rights.host=task_scopes.host
          AND rights.login=task_scopes.login AND rights.username=task_scopes.username
          AND rights.signature=task_scopes.signature AND rights.blocked=0)`).run(hostId);
        this.#db.prepare(`DELETE FROM approved_commands WHERE host=? AND NOT EXISTS (
          SELECT 1 FROM rights WHERE rights.chat=approved_commands.chat AND rights.host=approved_commands.host
          AND rights.login=approved_commands.login AND rights.username=approved_commands.username
          AND rights.signature=approved_commands.signature AND rights.blocked=0)`).run(hostId);
      }
      this.#log('node.policy',{hostId,old,mode},field(actor,'actor'));
      return true;
    });
    if (changed) this.#notify({hostId,reason:'mode'});
    return mode;
  }

  #check(chatId, target) {
    if (!this.#db.prepare('SELECT id FROM chats WHERE id=?').get(chatId)) return {status:'denied',reason:'未知对话或对话已结束'};
    const mode = this.getMode(target.hostId);
    if (mode === 'deny') return {status:'denied',reason:'此节点已禁止对话调用'};
    const right = this.#db.prepare('SELECT blocked,signature,username FROM rights WHERE chat=? AND host=? AND login=?')
      .get(chatId,target.hostId,target.identityId);
    if (right?.blocked) return {status:'denied',reason:'节点管理者已撤销此对话的授权'};
    if (right && right.signature === target.signature && right.username === target.user) return {status:'allowed',via:'explicit'};
    if (mode === 'all' && target.isDefault) return {status:'allowed',via:'all'};
    return {status:'ask',reason:'此对话尚未获准接入该节点的当前账号配置'};
  }

  check(chatId, target) {
    return this.#check(field(chatId,'session identifier'),targetOf(target));
  }

  #writeRight(chatId, target, blocked) {
    this.#db.prepare(`INSERT INTO rights(chat,host,login,username,signature,blocked) VALUES(?,?,?,?,?,?)
      ON CONFLICT(chat,host,login) DO UPDATE SET username=excluded.username,signature=excluded.signature,blocked=excluded.blocked`)
      .run(chatId,target.hostId,target.identityId,target.user,target.signature,blocked ? 1 : 0);
  }

  #updateRight(chatId, target, blocked, actor) {
    field(chatId,'session identifier');
    const t = targetOf(target);
    this.#tx(() => {
      if (!this.#db.prepare('SELECT id FROM chats WHERE id=?').get(chatId)) throw new Error('Unknown conversation');
      if (!blocked && this.getMode(t.hostId) === 'deny') throw new Error('该节点已禁止调用');
      this.#writeRight(chatId,t,blocked);
      if(blocked){
        this.#db.prepare('DELETE FROM task_scopes WHERE chat=? AND host=? AND login=?').run(chatId,t.hostId,t.identityId);
        this.#db.prepare('DELETE FROM approved_commands WHERE chat=? AND host=? AND login=?').run(chatId,t.hostId,t.identityId);
      }
      this.#db.prepare("UPDATE requests SET state='cancelled' WHERE chat=? AND host=? AND login=? AND state IN ('pending','approved')")
        .run(chatId,t.hostId,t.identityId);
      this.#log(blocked?'grant.revoked':'grant.restored',{chatId,hostId:t.hostId,identityId:t.identityId,user:t.user},field(actor,'actor'));
    });
    if (blocked) this.#notify({hostId:t.hostId,chatId,identityId:t.identityId,reason:'revoke'});
  }

  revoke(chatId,target,actor='user') { this.#updateRight(chatId,target,true,actor); }
  restore(chatId,target,actor='user') { this.#updateRight(chatId,target,false,actor); }

  hasTaskScope(chatId,target,{kind,rootRevision,policyRevision}={}) {
    field(chatId,'session identifier');
    const t=targetOf(target);
    if(kind!==scopeKind || typeof policyRevision!=='string' || this.#check(chatId,t).status!=='allowed')return false;
    const row=this.#db.prepare('SELECT root_revision FROM task_scopes WHERE chat=? AND host=? AND login=? AND username=? AND signature=? AND policy_revision=?')
      .get(chatId,t.hostId,t.identityId,t.user,t.signature,policyRevision);
    return !!row && (rootRevision===undefined || (typeof rootRevision==='string' && rootRevision.length>0 && rootRevision===row.root_revision));
  }

  revokeTaskScope(chatId,target,actor='user') {
    field(chatId,'session identifier');
    const t=targetOf(target);
    this.#tx(()=>{
      const removed=this.#db.prepare('DELETE FROM task_scopes WHERE chat=? AND host=? AND login=? RETURNING chat').get(chatId,t.hostId,t.identityId);
      this.#db.prepare("UPDATE requests SET state='cancelled' WHERE chat=? AND host=? AND login=? AND state IN ('pending','approved') AND json_type(action,'$.scopeOffer')='object'")
        .run(chatId,t.hostId,t.identityId);
      this.#log('scope.revoked',{chatId,hostId:t.hostId,identityId:t.identityId,kind:removed?scopeKind:null},field(actor,'actor'));
    });
    this.#notify({hostId:t.hostId,chatId,identityId:t.identityId,reason:'scope-revoked'});
    return true;
  }

  hasApprovedCommand(chatId,target,{effectiveUser,command,commandContext=''}={}) {
    field(chatId,'session identifier');
    const t=targetOf(target);
    if(typeof effectiveUser!=='string' || !effectiveUser.trim() || typeof command!=='string' || !command.trim() ||
        this.#check(chatId,t).status!=='allowed')return false;
    return !!this.#db.prepare(`SELECT 1 FROM approved_commands
      WHERE chat=? AND host=? AND login=? AND username=? AND signature=? AND effective_user=? AND command=? AND command_context=?`)
      .get(chatId,t.hostId,t.identityId,t.user,t.signature,effectiveUser,command,commandContext);
  }

  revokeApprovedCommands(chatId,target,actor='user') {
    field(chatId,'session identifier');
    const t=targetOf(target);
    this.#tx(()=>{
      const removed=this.#db.prepare('DELETE FROM approved_commands WHERE chat=? AND host=? AND login=?')
        .run(chatId,t.hostId,t.identityId).changes;
      this.#db.prepare("UPDATE requests SET state='cancelled' WHERE chat=? AND host=? AND login=? AND state IN ('pending','approved') AND json_extract(action,'$.allowSessionRemember')=1")
        .run(chatId,t.hostId,t.identityId);
      this.#log('command-approval.revoked',{chatId,hostId:t.hostId,identityId:t.identityId,count:removed},field(actor,'actor'));
    });
    this.#notify({hostId:t.hostId,chatId,identityId:t.identityId,reason:'command-approval-revoked'});
    return true;
  }

  lastTerminal(chatId,target) {
    field(chatId,'session identifier');
    const t=targetOf(target);
    const row=this.#db.prepare('SELECT connection AS connectionId,effective_user AS effectiveUser,identity_epoch AS identityEpoch FROM terminal_history WHERE chat=? AND host=? AND login=? AND signature=?')
      .get(chatId,t.hostId,t.identityId,t.signature);
    return row?{...row}:null;
  }

  rememberTerminal(chatId,target,{connectionId,effectiveUser,identityEpoch}) {
    field(chatId,'session identifier');
    const t=targetOf(target);
    field(connectionId,'connection identifier');field(effectiveUser,'verified account');
    if(!Number.isSafeInteger(identityEpoch) || identityEpoch<0)throw new TypeError('无效的终端身份版本');
    this.#db.prepare(`INSERT INTO terminal_history(chat,host,login,signature,connection,effective_user,identity_epoch)
      VALUES(?,?,?,?,?,?,?) ON CONFLICT(chat,host,login) DO UPDATE SET signature=excluded.signature,
      connection=excluded.connection,effective_user=excluded.effective_user,identity_epoch=excluded.identity_epoch`)
      .run(chatId,t.hostId,t.identityId,t.signature,connectionId,effectiveUser,identityEpoch);
  }

  request(chatId, target, action) {
    field(chatId,'session identifier');
    const t = targetOf(target);
    const encoded = encodeAction(action);
    if(action.scopeOffer!==undefined){
      if(!['connect','run','elevate','scope'].includes(action.kind))throw new TypeError('该操作不支持执行范围授权');
      validateOffer(action.scopeOffer);
    }
    if(action.allowSessionRemember!==undefined){
      if(action.allowSessionRemember!==true || action.kind!=='run' || typeof action.command!=='string' || !action.command.trim() ||
          typeof action.expectedUser!=='string' || !action.expectedUser.trim())
        throw new TypeError('该操作不支持本会话命令复用授权');
    }
    if(action.kind==='scope' && !action.scopeOffer)throw new TypeError('缺少执行范围');
    return this.#tx(() => {
      this.#expire();
      const result = this.#check(chatId,t);
      if (result.status === 'denied')return result;
      if(result.status==='allowed' && !reviewedOperation(action)){
        if(action.kind!=='scope' || this.hasTaskScope(chatId,t,action.scopeOffer))return result;
      }
      if(action.kind==='connect' && action.accountScope){
        const pending=this.#db.prepare("SELECT id,action FROM requests WHERE chat=? AND host=? AND state='pending' AND json_extract(action,'$.kind')='connect' AND json_type(action,'$.accountScope')='text'").get(chatId,t.hostId);
        if(pending && JSON.parse(pending.action).accountScope===action.accountScope)return {status:'pending',id:pending.id,created:false,sameAction:true};
        if(pending)this.#db.prepare("UPDATE requests SET state='stale' WHERE id=?").run(pending.id);
      }
      const old = this.#db.prepare("SELECT * FROM requests WHERE chat=? AND host=? AND login=? AND state='pending'")
        .get(chatId,t.hostId,t.identityId);
      if (old && old.signature === t.signature && old.username === t.user && !!old.is_default === t.isDefault) {
        return {status:'pending', id:old.id, created:false, sameAction:old.action === encoded};
      }
      if (old) this.#db.prepare("UPDATE requests SET state='stale' WHERE id=?").run(old.id);
      const now = this.#now();
      const id = randomUUID();
      this.#db.prepare(`INSERT INTO requests(id,chat,host,login,username,signature,is_default,action,state,created,expires)
        VALUES(?,?,?,?,?,?,?,?,'pending',?,?)`).run(id,chatId,t.hostId,t.identityId,t.user,t.signature,t.isDefault ? 1 : 0,encoded,now,now+this.#ttl);
      this.#log('approval.requested',{id,chatId,hostId:t.hostId,identityId:t.identityId,user:t.user,
        ...(reviewedOperation(action)?auditOperation(action):{})},'tool');
      return {status:'pending',id,created:true,expiresAt:now+this.#ttl};
    });
  }

  isRequestPending(id) {
    return !!this.#db.prepare("SELECT 1 FROM requests WHERE id=? AND state='pending' AND expires>?")
      .get(field(id,'request identifier'),this.#now());
  }

  getRequest(id) {
    return this.#tx(() => {
      this.#expire();
      return receipt(this.#db.prepare('SELECT * FROM requests WHERE id=?').get(field(id,'request identifier')));
    });
  }

  decide(id, allow, currentTarget, actor = 'user', candidates = [], choice) {
    field(id,'request identifier');
    if (typeof allow !== 'boolean') throw new TypeError('A human decision must be a boolean');
    return this.#tx(() => {
      this.#expire();
      const row = this.#db.prepare('SELECT * FROM requests WHERE id=?').get(id);
      if (!row || row.state !== 'pending') return {id,status:row?.state === 'expired'?'expired':'closed'};
      const target = currentTarget && targetOf(currentTarget);
      const action=JSON.parse(row.action);
      const once=reviewedOperation(action);
      const scopeOnly=action.kind==='scope';
      const rememberCommand=choice?.rememberCommand===true;
      const grantsScope=choice!=null && (Object.hasOwn(choice,'scope') || Object.hasOwn(choice,'includeRoot'));
      if(scopeOnly && allow && !grantsScope)throw new TypeError('请选择本次允许的执行范围');
      if(choice!=null){
        if(!allow || (rememberCommand && grantsScope) || (!rememberCommand && !grantsScope))
          throw new TypeError('所选授权选项与原申请不符');
        if(grantsScope){
          if(!action.scopeOffer || !offersConfiguredScope(validateOffer(action.scopeOffer),choice.scope) ||
             typeof choice.includeRoot!=='boolean' || (choice.includeRoot && !action.scopeOffer.rootRevision))
            throw new TypeError('所选范围与原授权申请不符');
        }
        if(rememberCommand){
          if(action.kind!=='run' || action.allowSessionRemember!==true ||
              typeof action.command!=='string' || !action.command.trim() ||
              typeof action.expectedUser!=='string' || !action.expectedUser.trim())
            throw new TypeError('这项申请不支持本会话记住此命令');
        }
      }
      const access=target && this.#check(row.chat,target).status;
      const nodeDecision=action.kind==='connect' && !!action.accountScope;
      const scope=nodeDecision?candidates.map(targetOf):[];
      const matchesScope=!nodeDecision || (this.getMode(row.host)==='ask' && accountScope(scope)===action.accountScope &&
        scope.some(t=>t.identityId===row.login && t.signature===row.signature) &&
        scope.every(t=>t.hostId===row.host && this.#check(row.chat,t).status!=='denied'));
      let state;
      if (!matchesScope || !target || target.hostId !== row.host || target.identityId !== row.login || target.user !== row.username ||
          target.signature !== row.signature || target.isDefault !== !!row.is_default || access==='denied' || ((once || scopeOnly) ? access!=='allowed' : access!=='ask')) state = 'stale';
      else if (allow) {
        state = 'approved';
        if(nodeDecision){for(const t of scope)this.#writeRight(row.chat,t,false);}
        else if(!once && !scopeOnly)this.#writeRight(row.chat,target,false);
        if(grantsScope){
          const rootRevision=choice.includeRoot?action.scopeOffer.rootRevision:null;
          const policyRevision=action.scopeOffer.policyRevision;
          this.#db.prepare(`INSERT INTO task_scopes(chat,host,login,username,signature,root_revision,policy_revision) VALUES(?,?,?,?,?,?,?)
            ON CONFLICT(chat,host,login) DO UPDATE SET username=excluded.username,signature=excluded.signature,root_revision=excluded.root_revision,policy_revision=excluded.policy_revision`)
            .run(row.chat,row.host,row.login,row.username,row.signature,rootRevision,policyRevision);
          this.#log('scope.granted',{chatId:row.chat,hostId:row.host,identityId:row.login,kind:choice.scope,includeRoot:choice.includeRoot,policyRevision},field(actor,'actor'));
        }else if(rememberCommand){
          this.#db.prepare(`INSERT INTO approved_commands(chat,host,login,username,signature,effective_user,command,created,command_context) VALUES(?,?,?,?,?,?,?,?,?)
            ON CONFLICT(chat,host,login,effective_user,command) DO UPDATE SET username=excluded.username,signature=excluded.signature,
              created=excluded.created,command_context=excluded.command_context`)
            .run(row.chat,row.host,row.login,row.username,row.signature,action.expectedUser,action.command,this.#now(),action.commandContext??'');
          this.#log('command-approval.granted',{chatId:row.chat,hostId:row.host,identityId:row.login,
            effectiveUser:action.expectedUser,command:action.command},field(actor,'actor'));
        }
      } else state = 'rejected';
      this.#db.prepare('UPDATE requests SET state=? WHERE id=?').run(state,id);
      this.#log('approval.'+state,{id,chatId:row.chat,hostId:row.host,identityId:row.login,user:row.username,
        ...(nodeDecision?{identities:scope.map(t=>t.identityId)}:{}),...(once?auditOperation(action):{})},field(actor,'actor'));
      return {id,status:state};
    });
  }

  consume(id, chatId, currentTarget, action) {
    field(id,'request identifier');
    field(chatId,'session identifier');
    const target = targetOf(currentTarget);
    const encoded = encodeAction(action);
    return this.#tx(() => {
      this.#expire();
      const row = this.#db.prepare('SELECT * FROM requests WHERE id=?').get(id);
      const access=this.#check(chatId,target).status;
      if (!row || row.state !== 'approved' || row.chat !== chatId || row.host !== target.hostId ||
          row.login !== target.identityId || row.username !== target.user || row.signature !== target.signature ||
          !!row.is_default !== target.isDefault || row.action !== encoded || access!=='allowed') {
        return {allowed:false,reason:'原请求未获准、已失效或与本次操作不符'};
      }
      this.#db.prepare("UPDATE requests SET state='consumed' WHERE id=?").run(id);
      this.#log('approval.consumed',{id,chatId,hostId:target.hostId,identityId:target.identityId},'tool');
      return reviewedOperation(action) ? {allowed:true,action:JSON.parse(row.action),expiresAt:row.expires} : {allowed:true,action:JSON.parse(row.action)};
    });
  }

  cancel(id, chatId) {
    field(id,'request identifier');
    field(chatId,'session identifier');
    return this.#tx(() => {
      const result = this.#db.prepare("UPDATE requests SET state='cancelled' WHERE id=? AND chat=? AND state IN ('pending','approved')").run(id,chatId);
      if (result.changes) this.#log('approval.cancelled',{id,chatId},'system');
      return Boolean(result.changes);
    });
  }

  invalidateIdentity(hostId,identityId) {
    field(hostId,'host identifier'); field(identityId,'login identifier');
    this.#tx(() => {
      this.#db.prepare("UPDATE requests SET state='stale' WHERE host=? AND login=? AND state IN ('pending','approved')").run(hostId,identityId);
      this.#db.prepare('DELETE FROM rights WHERE host=? AND login=? AND blocked=0').run(hostId,identityId);
      this.#db.prepare('DELETE FROM task_scopes WHERE host=? AND login=?').run(hostId,identityId);
      this.#db.prepare('DELETE FROM approved_commands WHERE host=? AND login=?').run(hostId,identityId);
      this.#db.prepare('DELETE FROM terminal_history WHERE host=? AND login=?').run(hostId,identityId);
      this.#log('identity.changed',{hostId,identityId},'system');
    });
    this.#notify({hostId,identityId,reason:'inventory'});
  }

  // Invoke after an inventory edit or removing a credential. The host resolves current targets again.
  invalidateHost(hostId, {removed = false} = {}) {
    if(removed)return this.invalidateRemovedHosts([hostId]);
    field(hostId,'host identifier');
    this.#tx(() => {
      this.#db.prepare("UPDATE requests SET state='stale' WHERE host=? AND state IN ('pending','approved')").run(hostId);
      this.#log('node.changed',{hostId},'system');
    });
    this.#notify({hostId,reason:'inventory'});
  }

  invalidateRemovedHosts(hostIds) {
    this.#tx(()=>{
      const stale=this.#db.prepare("UPDATE requests SET state='stale' WHERE host=? AND state IN ('pending','approved')");
      const modes=this.#db.prepare('DELETE FROM modes WHERE host=?');
      const rights=this.#db.prepare('DELETE FROM rights WHERE host=?');
      for(const hostId of hostIds) {
        field(hostId,'host identifier');
        stale.run(hostId);modes.run(hostId);rights.run(hostId);
        this.#db.prepare('DELETE FROM task_scopes WHERE host=?').run(hostId);
        this.#db.prepare('DELETE FROM approved_commands WHERE host=?').run(hostId);
        this.#db.prepare('DELETE FROM terminal_history WHERE host=?').run(hostId);
        this.#log('node.removed',{hostId},'system');
      }
    });
    for(const hostId of hostIds)this.#notify({hostId,reason:'inventory'});
  }
  snapshot(targets = [], accessible = () => true, policyRevision = null, commandContext = () => '') {
    if (!Array.isArray(targets)) throw new TypeError('Expected inventory targets');
    return this.#tx(() => {
      this.#expire();
      const chats = this.#db.prepare('SELECT id,label FROM chats ORDER BY label,id').all().map(x=>({...x}));
      const modes = Object.fromEntries(this.#db.prepare('SELECT host,mode FROM modes').all().map(row=>[row.host,row.mode]));
      const rights = this.#db.prepare('SELECT chat,host,login,username,signature,blocked FROM rights').all();
      const rightKey = (chat,host,login) => JSON.stringify([chat,host,login]);
      const scopes = new Map(this.#db.prepare('SELECT * FROM task_scopes').all().map(row=>[rightKey(row.chat,row.host,row.login),row]));
      const approvedCounts = new Map();
      for (const row of this.#db.prepare('SELECT chat,host,login,username,signature,command_context,COUNT(*) AS count FROM approved_commands GROUP BY chat,host,login,username,signature,command_context').all()) {
        approvedCounts.set(JSON.stringify([row.chat,row.host,row.login,row.username,row.signature,row.command_context]), Number(row.count));
      }
      const byTarget = new Map(rights.map(row=>[rightKey(row.chat,row.host,row.login),row]));
      const grants = [];
      for (const raw of targets) {
        const t = targetOf(raw);
        for (const chat of chats) {
          if(!accessible(chat.id,t.hostId))continue;
          const right = byTarget.get(rightKey(chat.id,t.hostId,t.identityId));
          if (right?.blocked || modes[t.hostId] === 'deny') continue;
          const via = right?.signature === t.signature && right.username === t.user ? 'explicit' : modes[t.hostId]==='all' && t.isDefault ? 'all' : null;
          if (via){
            const scope=scopes.get(rightKey(chat.id,t.hostId,t.identityId));
            const taskScope=scope?.signature===t.signature && scope.username===t.user && scope.policy_revision===policyRevision
              ?{kind:scopeKind,includeRoot:scope.root_revision!==null,rootRevision:scope.root_revision}:null;
            const approvedCommands=approvedCounts.get(JSON.stringify([chat.id,t.hostId,t.identityId,t.user,t.signature,commandContext(chat.id,raw)]))||0;
            grants.push({chatId:chat.id,hostId:t.hostId,identityId:t.identityId,user:t.user,via,taskScope,approvedCommands});
          }
        }
      }
      const exceptions = rights.filter(row=>row.blocked && accessible(row.chat,row.host)).map(row=>({chatId:row.chat,hostId:row.host,identityId:row.login,user:row.username}));
      const pending = this.#db.prepare("SELECT * FROM requests WHERE state='pending' ORDER BY created").all().filter(row=>accessible(row.chat,row.host)).map(receipt);
      return {chats,modes,grants,exceptions,pending};
    });
  }

  close() { this.#db.close(); }
}
