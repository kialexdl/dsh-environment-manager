import {spawn} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';
import {TextRun} from './text-run.mjs';
import {prepareSwitchedStartup} from './switched-shell.mjs';
import {createInterface} from 'node:readline';
import {fileURLToPath} from 'node:url';
import {SharedShell} from './shared-shell.mjs';
import {VrpShell} from './vrp-shell.mjs';
import {requireBash,requireVrpQuery} from './vrp-policy.mjs';
import {NodeSshWorker} from './node-ssh-worker.mjs';
import {ManagedObservations} from './observations.mjs';
import {HumanFileChannel} from './human-files.mjs';
import {parseRunAsLauncher,managedRootInvocation,supportsManagedRoot,persistentBashSpec} from './run-as-launcher.mjs';

const workerFile = fileURLToPath(new URL('./ssh_worker.py', import.meta.url));
const fileBytes = 8 * 1024 * 1024;
const inputBytes = 128 * 1024;
const historyBytes = 2 * 1024 * 1024;
const recentCommandLimit = 20;
const byteSlice = 128 * 1024;
const setupErrorCodes=new Set(['SSH_PYTHON','SSH_NATIVE_LIBRARY','SSH_ADDRESS','SSH_CONNECT','SSH_HANDSHAKE','SSH_PTY','SSH_UNSUPPORTED']);

function workerError(message, code) {
  return Object.assign(new Error(message),{code});
}

function validBase64(value, limit) {
  if (typeof value !== 'string' || value.length > 4 * Math.ceil(limit / 3) ||
      value.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value) ||
      Buffer.byteLength(value, 'base64') > limit) throw new Error('数据须为大小符合限制的 Base64 字节串');
}
function dimensions(cols = 100, rows = 30) {
  if (!Number.isInteger(cols) || cols < 2 || cols > 1000 ||
      !Number.isInteger(rows) || rows < 1 || rows > 500) throw new Error('无效的终端尺寸');
  return {cols, rows};
}
function checkTarget(target) {
  if(!['bash','vrp'].includes(target?.terminalType??'bash'))throw new Error('未知终端类型，未连接主机');
  if (!target || !target.id || !target.identity?.id || !target.identity.user ||
      !target.address || !Number.isInteger(target.port) || target.port < 1 || target.port > 65535 ||
      typeof target.hostKey !== 'string' || !target.hostKey ||
      !target.credential?.id || target.credential.id !== target.identity.credentialId)
    throw new Error('主机、账号、凭据或服务器指纹配置不完整');
  if (!['key','password'].includes(target.credential.type)) throw new Error('未知登录凭据类型');
}
function pinVersion(target) {
  return JSON.stringify([target.id,target.address,target.port,target.hostKey,target.identity.id,
    target.identity.user,target.credential.id,target.credential.revision,...(target.terminalType==='vrp'?['vrp']:[])]);
}
function transferBody(op, payload = {}, absolute = false) {
  if (!['list','read','write'].includes(op)) throw new Error('未知文件操作');
  const path = payload.path ?? '.';
  if (typeof path !== 'string' || path.length > 2048 || (!absolute && path.startsWith('/')) ||
      path.includes('\\') || path.split('/').includes('..') || /[\u0000-\u001f\u007f]/.test(path))
    throw new Error(absolute?'文件路径无效':'需要目标主目录内的相对路径');
  if (op === 'write') validBase64(payload.data, fileBytes);
  return {action:op, payload:op === 'write' ? {path,data:payload.data} : {path}};
}

/** A bounded byte-offset journal. The UI can reconnect and resume from its acknowledged cursor. */
class OutputJournal {
  constructor() { this.parts=[]; this.start=0; this.end=0; this.live=new Map(); this.liveCursor=null; }
  detach() { for(const entry of this.live.values())entry.forget();this.liveCursor=null; }
  append(bytes, privateOutput=false) {
    if(privateOutput){
      // Only the live owner view can consume private output. It is never kept
      // in scrollback. Slow or detached views resume with a gap.
      const offset=this.end, live=Buffer.from(bytes);
      const forget=()=>{live.fill(0);this.live.delete(offset);};
      this.live.set(offset,{bytes:live,forget});
      setTimeout(forget,1800).unref?.();
      bytes=Buffer.alloc(bytes.length);
    }
    this.parts.push(bytes); this.end += bytes.length;
    while (this.end - this.start > historyBytes && this.parts.length)
      this.start += this.parts.shift().length;
  }
  read(cursor,allowPrivate=cursor===this.liveCursor,trackCursor=true) {
    if (!Number.isSafeInteger(cursor) || cursor < 0) throw new Error('无效的终端输出游标');
    const truncated = cursor < this.start || cursor > this.end;
    const first = truncated ? this.start : cursor;
    const end = Math.min(this.end, first + byteSlice);
    const chunks = [];
    let at = this.start;
    for (const part of this.parts) {
      if (at + part.length > first && at < end) {
        const live=allowPrivate?this.live.get(at):null;
        const bytes=live?.bytes || part;
        chunks.push(Buffer.from(bytes.subarray(Math.max(0,first-at),Math.min(end-at,part.length))));
        if(live && end>=at+part.length)live.forget();
      }
      at += part.length;
      if (at >= end) break;
    }
    if(trackCursor)this.liveCursor=end;
    return {data:Buffer.concat(chunks).toString('base64'),cursor:end,start:first,truncated};
  }
}

class Worker {
  constructor(python, onOutput, onClose) {
    this.process = spawn(python, ['-u', '-E', '-B', workerFile], {stdio:['pipe','pipe','pipe'],windowsHide:true});
    this.waiting = new Map();
    this.nextId = 0;
    this.closed = false;
    this.onClose = onClose;
    this.firstOperation = null;
    this.sessionEstablished = false;
    this.process.stdin.on('error', error => {
      // EPIPE can arrive before the child's stdout is drained and its exit status is available.
      if (error.code!=='EPIPE' && error.code!=='ERR_STREAM_DESTROYED') this.unexpected('通信管道中断');
    });
    this.process.on('error', error => {
      this.stop(workerError('无法启动宿主 Python 3 解释器（'+(error.code || '启动失败')+
        '）。请确认已安装 Python 3.9 或以上，或用 DSH_SSH_PYTHON 指定可执行文件','SSH_PYTHON'));
    });
    this.process.on('close', (code,signal) => {
      this.unexpected(signal?'信号 '+signal:'退出码 '+code);
    });
    // Worker stdout is a private protocol. stderr is never returned to clients or logged with secrets.
    this.process.stderr.resume();
    this.reader = createInterface({input:this.process.stdout,crlfDelay:Infinity});
    this.reader.on('line', line => {
      try {
        const msg=JSON.parse(line);
        if (msg.event==='operator-output' || msg.event==='operator-closed') {
          const terminal=this.operator;
          if (!terminal || terminal.id!==msg.terminalId) return;
          if(msg.event==='operator-output')terminal.onOutput(Buffer.from(msg.data,'base64'));
          else terminal.finish('远端人工终端已退出');
          return;
        }
        if(msg.event==='inputEcho'){this.onInputEcho?.(Buffer.from(msg.data,'base64'));return;}
        if (msg.event === 'output' || msg.event === 'diagnostic-stdout') {onOutput(Buffer.from(msg.data,'base64'),msg.event);return;}
        if (msg.event === 'error') {
          this.stop(setupErrorCodes.has(msg.code)?workerError(msg.error,msg.code):new Error(msg.error));
          return;
        }
        const pending=this.waiting.get(msg.id);
        if (!pending) return;
        if (msg.event==='reviewed-ready') {
          if (!pending.controls || pending.answered) return;
          pending.answered=true;
          try {
            pending.controls.verify();
            this.process.stdin.write(JSON.stringify({op:'reviewed.allow',id:msg.id})+'\n');
          } catch(error) {
            pending.blocked=error;
            pending.cancel();
          }
          return;
        }
        clearTimeout(pending.timer);
        this.waiting.delete(msg.id);
        if(pending.blocked)pending.reject(pending.blocked);
        else if (msg.error) {
          const error=new Error(msg.error);
          if (msg.code==='HOST_KEY_MISMATCH') {
            error.code=msg.code;
            error.algorithm=msg.algorithm;
            error.fingerprint=msg.fingerprint;
          } else if (setupErrorCodes.has(msg.code)) error.code=msg.code;
          pending.reject(error);
        } else {
          if (this.firstOperation==='connect' && msg.result?.connected) this.sessionEstablished=true;
          pending.resolve(msg.result);
        }
      } catch { this.stop('SSH 工作进程响应无效'); }
    });
  }
  call(op, body={}, timeout=40000, controls) {
    if (this.closed) return Promise.reject(this.closedError);
    if (!this.firstOperation) this.firstOperation=op;
    const id=++this.nextId;
    const cancel=()=>{
      if(!this.closed)this.process.stdin.write(JSON.stringify({op:'reviewed.cancel',id})+'\n');
    };
    return new Promise((resolve,reject) => {
      const timer=setTimeout(() => {
        const message=op==='probe'?'读取主机指纹超时，请检查宿主到目标 SSH 端口的连通性。未发送登录凭据':
          op==='connect'?'等待 SSH 登录完成超时，请检查目标端口、网络和认证服务':'SSH 操作超时，已发送请求的结果未知';
        if(op.startsWith('operator.')){
          this.waiting.delete(id);reject(workerError(message,'SSH_TIMEOUT'));
        }else this.stop(workerError(message,'SSH_TIMEOUT'));
      },timeout);
      timer.unref?.();
      this.waiting.set(id,{resolve,reject,timer,controls,cancel});
      this.process.stdin.write(JSON.stringify({id,op,...body})+'\n');
      controls?.signal?.addEventListener('abort',cancel,{once:true});
      if(controls?.signal?.aborted)cancel();
    }).finally(()=>controls?.signal?.removeEventListener('abort',cancel));
  }
  unexpected(status) {
    const detail='宿主 SSH 工作进程提前结束（'+status+'）';
    let message=detail+'，已发送请求的结果未知';
    if (!this.sessionEstablished) {
      const phase=this.firstOperation==='probe'?'核对主机指纹失败，未发送登录凭据':'SSH 登录未完成';
      message=phase+'。'+detail+'，请检查 DSH 使用的 Python 解释器和 libssh2 运行库';
    }
    this.stop(workerError(message,'SSH_WORKER_EXIT'));
  }
  stop(reason) {
    if (this.closed) return;
    this.closed=true;
    reason??=this.firstOperation==='probe'?'主机指纹核验已取消，未发送登录凭据':'SSH 连接已断开，已发送请求的结果未知';
    this.closedError=reason instanceof Error?reason:new Error(reason);
    this.process.kill('SIGKILL');
    for (const p of this.waiting.values()) { clearTimeout(p.timer); p.reject(this.closedError); }
    this.waiting.clear();
    this.onClose(this.closedError.message);
  }
}

/** Per-owner service. Callers authorize every action and resolve targets using the trusted inventory. */
export class SSHTransport {
  constructor({backend=process.env.DSH_SSH_BACKEND || (process.platform==='win32'?'node':'native'),
    python=process.env.DSH_SSH_PYTHON || 'python3',maxSessions=32,aiIdleMs=30*60*1000}={}) {
    if (!['node','native'].includes(backend)) throw new Error('DSH_SSH_BACKEND 仅支持 node 或 native');
    this.backend=backend;
    this.createWorker=backend==='node'
      ? (onOutput,onClose)=>new NodeSshWorker(onOutput,onClose)
      : (onOutput,onClose)=>new Worker(python,onOutput,onClose);
    this.maxSessions=maxSessions; this.aiIdleMs=aiIdleMs;
    this.observations=new ManagedObservations();
    this.humans=new Map(); this.ai=new Map(); this.probes=new Set(); this.closed=false;
    this.sweeper=setInterval(() => {
      const cutoff=Date.now()-this.aiIdleMs;
      for (const [key,row] of this.ai) {
        if(row.state!=='open')continue;
        if(row.terminalType==='vrp'){
          // A silent prompt or stalled command must not occupy a VTY forever.
          // Polls aren't activity. Give pending work longer than a normal wait.
          const busy=row.queued || row.controlToken || row.sharedShell.devicePrompt;
          const deadline=busy?Math.max(this.aiIdleMs,180000):Math.min(this.aiIdleMs,600000);
          if(Date.now()-row.lastUsedAt>deadline)this.drop(this.ai,key);
        }else if(!row.queued && row.lastUsedAt<cutoff)this.drop(this.ai,key);
      }
    },Math.max(1000,Math.min(this.aiIdleMs,60000)));
    this.sweeper.unref?.();
  }
  checkCapacity() {
    if (this.closed) throw new Error('SSH 服务已关闭');
    const openCount=this.probes.size + [...new Set([...this.humans.values(),...this.ai.values()])].filter(s=>s.state!=='closed').length;
    if (openCount >= this.maxSessions) throw new Error('当前连接数达到限制，请先关闭空闲连接');
  }
  async probeHostKey({address,port}) {
    if (typeof address!=='string' || !address.trim() || address.length>253 ||
        !Number.isInteger(port) || port<1 || port>65535) throw new Error('主机地址或端口无效');
    this.checkCapacity();
    const worker=this.createWorker(()=>{},()=>{});
    this.probes.add(worker);
    try {
      // Keep this frame credential-free even if the caller supplied a complete host record.
      return await worker.call('probe',{address,port},30000);
    } finally {
      this.probes.delete(worker);
      worker.stop();
    }
  }
  start(target, human, size, chatId, elevation=null,nodeOnly=false) {
    checkTarget(target);
    const device=target.terminalType==='vrp';
    if(elevation)requireBash(target,'账号切换');
    this.checkCapacity();
    const row={id:randomUUID(),hostId:target.id,identityId:target.identity.id,user:target.identity.user,
      chatId,terminalType:target.terminalType??'bash',createdAt:Date.now(),lastUsedAt:Date.now(),queued:0,calls:0,cwd:device?null:'~',state:'connecting',
      version:pinVersion(target),queue:Promise.resolve(),journal:human?new OutputJournal():null};
    if (elevation) {
      row.parentId=elevation.parentId;
      row.elevationUser=elevation.profile.user;
      row.ticket=randomUUID();
      row.expiresAt=Date.now()+120000;
      row.profileRevision=elevation.profile.revision;
      row.hasPassword=elevation.profile.hasPassword;
    }
    const create=elevation || nodeOnly ? (output,close)=>new NodeSshWorker(output,close,elevation?.sharedClient) : this.createWorker;
    if(!human)this.observations.open(row,target.name || target.id);
    row.journal??=new OutputJournal();
    const Terminal=device?VrpShell:SharedShell;
    row.sharedShell=new Terminal({ordinary:human,user:row.user,
      write:(op,body)=>{
        if(device && op!=='input')throw new Error('华为 VRP 仅支持设备终端输入');
        if(device)row.lastUsedAt=Date.now();
        const change=row.switching;
        if(op==='switch.begin' && change?.waitFor)body={...body,waitFor:change.waitFor,
          passwordSource:change.passwordSource,expectedUser:change.expectedUser};
        return row.worker.call(op,body);
      },
      output:(bytes,privateOutput)=>{
        if(device && row.queued && !row.sharedShell?.devicePrompt)row.lastUsedAt=Date.now();
        row.journal.append(bytes,privateOutput || (!device && row.protectStartupInput && row.sharedShell.shellPid==null));
      },
      onState:state=>{
        row.cwd=state.cwd;
        if(device)return;
        row.lastUsedAt=Date.now();
        this.updateElevation(row,state);
        if(state.terminalState==='ready' && row.inputRun?.sent && !row.sharedShell.pending)this.closeRunInput(row,row.inputRun);
      }
    });
    row.worker=create(bytes=>row.sharedShell.consume(bytes),reason=>{
      row.sharedShell.close();
      if(row.controlToken){
        row.controlToken=null;
        row.controlEpoch++;
        row.journal.detach();
        row.textRun?.resumeFromOwner();
      }
      this.finishElevation(row,new Error('共享终端已结束，无法核验身份'));
      if(!human)this.observations.close(row.id);
      row.state='closed'; row.reason=reason;row.runAsController?.abort();
      for(const panel of row.filePanels?.values() || [])panel.close();
      if (human && !row.parentId) {
        for (const [childId,child] of this.humans)
          if (child.parentId===row.id) this.drop(this.humans,childId);
      }
    });
    row.worker.onInputEcho=bytes=>row.journal.append(bytes,row.sharedShell.private || row.sharedShell.manualControl);
    const options={address:target.address,port:target.port,hostKey:target.hostKey,user:row.user,credential:target.credential};
    row.ready=row.worker.call('connect',{target:options,human:true,...dimensions(size.cols,size.rows),elevation:elevation?.profile,
      ...(device?{terminalType:'vrp',managed:!human}:!human?{startup:row.sharedShell.startup,managed:true}:{})},30000)
      .then(async result=>{
        row.guarded=result?.guarded===true;
        if(row.worker.closed)throw new Error('连接在认证期间已失效');
        row.state='open';
        if(device && !human)row.sharedShell.initialize();
        if(!human)this.observations.ready(row.id);
      }).catch(e=>{row.worker.stop(e.message);throw e;});
    return row;
  }
  publicRow(row) {
    const {id,hostId,identityId,user,chatId,state,createdAt,lastUsedAt,calls,cwd,reason,parentId,elevationUser}=row;
    return {id,connectionId:id,hostId,identityId,user,chatId,state,online:state==='open',createdAt,lastUsedAt,calls,cwd,reason,...(parentId?{parentId,elevationUser}:{}),
      ...(row.sharedShell?this.visibleIdentity(row):{}),
      ...(row.chatId?{managedConnectionId:row.id,shared:true,rootSwitchPending:!!(row.switching?.expectedUser==='root' && row.switching.phase==='switching' && row.switching.commandSent)}:{})};
  }
  drop(map,key) {
    const row=map.get(key);
    if (!row) return false;
    map.delete(key);
    row.runAsController?.abort();
    if(map===this.ai)this.humans.delete(row.id);
    row.worker.stop();
    return true;
  }
  async openHuman(target,size={},elevation=null) {
    // Keep closed terminal output available for reattachment, within a finite lifetime budget.
    if (this.humans.size >= this.maxSessions) {
      const closed = [...this.humans.values()].find(item => item.state === 'closed');
      if (closed) this.drop(this.humans,closed.id);
    }
    const row=this.start(target,true,dimensions(size.cols,size.rows),null,elevation);
    this.humans.set(row.id,row);
    try {await row.ready;return this.publicRow(row);}
    catch(e) {this.humans.delete(row.id);throw e;}
  }
  listHuman() { return [...this.humans.values()].map(s=>this.publicRow(s)); }
  findShared(id) {
    const row=[...this.ai.values()].find(item=>item.id===id);
    if(!row || row.state==='closed')throw new Error('共享终端已断开');
    return row;
  }
  getShared(id) { return this.publicRow(this.findShared(id)); }
  async attachManaged(id) {
    const row=this.findShared(id);
    await row.ready;
    if(row.state!=='open')throw new Error('共享终端已断开');
    // Opening another view must not resize the PTY or consume private output.
    this.humans.set(id,row);
    if(row.terminalType!=='vrp')row.lastUsedAt=Date.now();
    return this.publicRow(row);
  }
  listAI() { return [...this.ai.values()].map(s=>this.publicRow(s)); }
  human(id) {
    const row=this.humans.get(id);
    if (!row) throw new Error('人工终端不存在或已关闭');
    return row;
  }
  activeHuman(id) {
    const row=this.human(id);
    if(row.state!=='open')throw new Error('终端已断开');
    row.lastUsedAt=Date.now();
    return row;
  }
  requireControl(row,token) {
    if(row.controlChanging)throw new Error('正在切换输入权，请稍候');
    if(row.chatId && (!row.controlToken || row.controlToken!==token))
      throw new Error('此窗口只读或已失去控制权，请先接管输入');
  }
  // Keep ownership stable until the transport has acknowledged the write.
  async withControl(id,token,action) {
    const row=this.activeHuman(id);
    this.requireControl(row,token);
    row.controlWrites=(row.controlWrites??0)+1;
    try{return await action(row);}
    finally{row.controlWrites--;}
  }
  takeControl(id,args) {return this.changeControl(id,true,args);}
  releaseControl(id,args) {return this.changeControl(id,false,args);}
  async changeControl(id,take,{controlEpoch,replace,controlToken}={}) {
    const row=this.activeHuman(id);
    if(!row.chatId)throw new Error('仅共享终端支持接管与交还');
    if(row.controlChanging || row.controlWrites || row.textRun?.writing || row.switching?.sendingPassword || row.pastingPassword)
      throw new Error('正在切换控制权或发送终端输入，请稍后重试');
    if(take){
      if(controlEpoch!==(row.controlEpoch??0))throw new Error('共享终端控制权已变化，请刷新后重试');
      if(row.controlToken && replace!==true)throw new Error('其他窗口正在接管输入，请确认后再接管');
    }else this.requireControl(row,controlToken);
    row.controlChanging=true;
    try{
      // An acknowledged SSH write may still have echo in the remote PTY.
      // Drain on the same ordered channel before releasing OR replacing the
      // owner. No probe or control character is typed into the foreground job.
      if(row.terminalType!=='vrp' && row.controlToken && row.ownerInputPending && row.sharedShell.state!=='ready'){
        const drained=await row.worker.call('run.input',{action:'drainOwner',runId:row.textRun?.id??''});
        if(drained==null)await delay(180); // plain SSH without a remote helper
        if(drained===false)throw new Error('尚未确认终端回显，请核对终端后再交还');
      }
      if(row.state!=='open' || row!==this.humans.get(id))throw new Error('共享终端已断开');
      if(take)row.sharedShell.takeControl();
      else row.sharedShell.releaseControl();
      row.journal.detach();
      row.controlToken=take?randomUUID():null;
      row.ownerInputPending=false;
      row.controlEpoch=(row.controlEpoch??0)+1;
      if(!take)row.textRun?.resumeFromOwner();
      return {...this.publicRow(row),...(take?{controlToken:row.controlToken,controlOffset:row.journal.end}:{})};
    }finally{row.controlChanging=false;}
  }
  async openElevation(id,target,profile,_size,options={}) {
    const row=this.humans.get(id) || this.findShared(id);
    requireBash(row,'账号切换');
    if(row.state!=='open' || row.version!==pinVersion(target) || !profile?.user || !profile?.command)
      throw new Error('请在与目标账号匹配的在线终端切换');
    if(row.switching?.phase==='switching'){
      if(options.signal || row.switching.revision!==profile.revision || row.switching.expectedUser!==profile.user)
        throw new Error('已有账号切换等待完成');
      return {terminal:this.publicRow(row),...this.elevationState(row)};
    }
    options.signal?.throwIfAborted();options.verify?.();
    const direct=options.ownerAtPrompt===true && !!profile.waitFor && !row.chatId &&
      row.sharedShell.ordinary && row.sharedShell.effectiveUser===null;
    if(!direct)await row.sharedShell.prepareOrdinarySwitch();
    if(row.switching?.phase==='switching')throw new Error('已有账号切换等待完成');
    const startedAt=Date.now();
    const change={ticket:randomUUID(),startedAt,expectedUser:profile.user,hasPassword:!!profile.hasPassword,
      parent:row.sharedShell.snapshot(),
      revision:profile.revision,passwordVersion:profile.passwordVersion,passwordSource:profile.passwordSource || 'target',
      waitFor:profile.waitFor || '',direct,phase:'switching',used:false,expiresAt:startedAt+120000,
      getPassword:profile.waitFor && profile.hasPassword?options.getPassword:null,passwordIssue:profile.passwordIssue};
    change.result=new Promise((resolve,reject)=>{change.resolve=resolve;change.reject=reject;});
    change.result.catch(()=>{});
    this.closeFilePanels(row);
    row.switching=change;
    const launcher=parseRunAsLauncher(profile.command,profile.user);
    try {
      let startup;
      if(!direct && profile.startupMode!=='literal' && supportsManagedRoot(profile.command,profile.user)){
        const wrap=await prepareSwitchedStartup(row,profile.user,change);
        startup=managedRootInvocation(profile.command,profile.user,login=>wrap(row.sharedShell.rootStartup(login)));
      }
      change.managedStartup=!!startup;
      const command=startup ?? (launcher?.kind==='wrapper'?launcher.argv.slice(0,-1).join(' '):profile.command);
      if(direct)await row.sharedShell.beginAtOwnerPrompt(command);
      else await row.sharedShell.beginSwitch(command,profile.user,{displayCommand:startup?profile.command:undefined,verify:()=>{
        options.signal?.throwIfAborted();options.verify?.();
        const shell=row.sharedShell;
        if((options.expectedUser!=null && shell.effectiveUser!==options.expectedUser) ||
           (options.inputEpoch!=null && shell.inputEpoch!==options.inputEpoch) ||
           (options.identityEpoch!=null && shell.identityEpoch!==options.identityEpoch))
          throw new Error('终端账号或前台输入已变化，请重新确认切换');
      }});
    }catch(error){
      this.finishElevation(row,error);
      if(row.switching===change)row.switching=null;
      throw error;
    }
    change.commandSent=true;
    if(change.getPassword || direct || row.chatId)this.monitorElevation(row,change,options);
    return {terminal:this.publicRow(row),...this.elevationState(row)};
  }
  closeFilePanels(row) {
    for(const panel of row.filePanels?.values() || [])panel.close();
  }
  async verifyForeground(row,state) {
    if(!Number.isSafeInteger(state.shellPid) || state.shellPid<=0)return false;
    let proof;
    try{proof=await row.worker.call('switch.identity',{shellPid:state.shellPid},7000);}
    catch{return false;}
    return proof!=null && proof.effectiveUser===state.effectiveUser && proof.effectiveUid===state.effectiveUid &&
      row.sharedShell.effectiveUser===state.effectiveUser && row.sharedShell.uid===state.effectiveUid &&
      row.sharedShell.shellPid===state.shellPid && row.sharedShell.identityEpoch===state.identityEpoch;
  }
  async verifyRootReady(id) {
    const row=this.findShared(id);
    const state=row.sharedShell.snapshot();
    return row.state==='open' && state.terminalState==='ready' && !row.sharedShell.private &&
      state.effectiveUser==='root' && state.effectiveUid===0 && await this.verifyForeground(row,state) &&
      row.state==='open' && row.sharedShell.state==='ready' && !row.sharedShell.private;
  }
  async updateElevation(row,state) {
    const change=row.switching;
    if(!change || row.sharedShell.private)return;
    const matches=state.effectiveUser===change.expectedUser &&
      Number.isInteger(state.effectiveUid) && (state.effectiveUid===0)===(change.expectedUser==='root');
    if((change.phase==='verified' && (!matches || change.shellPid!==state.shellPid)) ||
        (change.phase==='unverified' && !matches)){
      this.closeFilePanels(row);row.switching=null;
    }else if(change.phase==='switching'){
      if(matches){
        const verified=await this.verifyForeground(row,state);
        if(row.switching!==change || change.phase!=='switching')return;
        if(verified){
          change.phase='verified';change.shellPid=state.shellPid;
          this.finishElevation(row,null,{effectiveUser:state.effectiveUser,effectiveUid:state.effectiveUid});
        }else{
          change.phase='unverified';
          this.finishElevation(row,new Error('无法从远端前台进程核验切换后的实际身份，仍可在人工终端操作'));
        }
      }else{
        change.phase='mismatch';
        this.finishElevation(row,new Error(change.managedStartup
          ?'已返回原命令行，管理员身份未建立。请核对终端中的认证结果、系统是否允许带启动参数的切换以及 root 的默认 Bash。若系统要求严格匹配命令，请在登录设置选择原样执行'
          :'终端已返回，但核验到的账号与切换目标不一致'));
      }
    }
  }
  visibleIdentity(row) {
    const state=row.sharedShell.snapshot();
    if(row.chatId){
      state.controlMode=row.controlToken?'manual':'observe';
      state.controlEpoch=row.controlEpoch??0;
    }
    if(row.terminalType==='vrp')return {...state,terminalType:'vrp'};
    if(row.unverifiedChild===state.shellPid && state.shellPid!=null)
      return {...state,effectiveUser:null,effectiveUid:null,reportedUser:state.effectiveUser};
    if(row.switching?.direct && row.switching.phase==='verified')return {...state,
      effectiveUser:row.switching.expectedUser,effectiveUid:row.switching.uid,shellPid:row.switching.shellPid};
    if(row.chatId && state.shellPid==null)return {...state,awaitingInitialPrompt:true};
    if(row.switching && row.switching.phase!=='verified' && state.effectiveUser===row.switching.expectedUser){
      return {...state,effectiveUser:null,effectiveUid:null,reportedUser:state.effectiveUser};
    }
    return state;
  }
  finishElevation(row,error,result) {
    const change=row.switching;
    if(!change?.resolve)return;
    clearTimeout(change.monitorTimer);this.disarmAutoPassword(row);
    if(error)change.cancelSwitch?.();
    delete change.cancelSwitch;
    if(error)change.reject(error);else{delete change.handoffReason;change.resolve(result);}
    change.resolve=change.reject=null;
  }
  disarmAutoPassword(row) {
    if(row.switching)row.switching.getPassword=null;
  }
  switchState(row,change) {
    if(!change.probe)change.probe=row.worker.call('switch.state').then(state=>{
      change.guard=state;
      if(change.commandSent && state?.canSend)change.sawAuthenticator=true;
      return state;
    },()=>change.guard=null).finally(()=>{change.probe=null;});
    return change.probe;
  }
  // A raw personal terminal never receives a shell integration script automatically.
  // The guard can attest its foreground account independently of Bash prompt hooks.
  async refreshDirectIdentity(row,change) {
    if(change.checkingForeground)return change.checkingForeground;
    change.checkingForeground=row.worker.call('switch.foreground').then(proof=>{
      if(row.switching!==change || !proof || !Number.isSafeInteger(proof.shellPid))return;
      if(change.phase==='verified'){
        if(change.shellPid!==proof.shellPid || change.uid!==proof.effectiveUid){
          this.closeFilePanels(row);row.switching=null;
        }
        return;
      }
      if(change.phase!=='switching' || !change.resolve)return;
      if(change.sawAuthenticator && proof.effectiveUser===row.user && row.user!==change.expectedUser){
        change.phase='mismatch';row.sharedShell.resumeOrdinary();
        row.worker.call('switch.end',{}).catch(()=>{});
        this.finishElevation(row,new Error('认证已结束，当前仍为登录账号'));
        return;
      }
      if(proof.effectiveUser===change.expectedUser && Number.isInteger(proof.effectiveUid) &&
          (proof.effectiveUid===0)===(change.expectedUser==='root')){
        Object.assign(change,{phase:'verified',shellPid:proof.shellPid,uid:proof.effectiveUid});
        row.sharedShell.resumeOrdinary();
        row.worker.call('switch.end',{}).catch(()=>{});
        this.finishElevation(row,null,{effectiveUser:proof.effectiveUser,effectiveUid:proof.effectiveUid});
      }
    },()=>{}).finally(()=>{change.checkingForeground=null;});
    return change.checkingForeground;
  }
  monitorElevation(row,change,options) {
    const live=()=>row.state==='open' && row.switching===change && !!change.resolve &&
      change.phase==='switching' && Date.now()<change.expiresAt && !options.signal?.aborted;
    const poll=async()=>{
      if(!live()){if(row.switching===change)this.disarmAutoPassword(row);return;}
      if(change.getPassword){
        try{
          options.verify?.();
          const guard=await this.switchState(row,change);
          if(live() && change.getPassword && guard?.canSend && !change.used && !row.pastingPassword){
            options.verify?.();
            await this.deliverSwitchPassword(row,change,change.getPassword);
          }else if(guard && !guard.guarded){
            change.passwordIssue='此连接不能核验远端密码输入，请在当前终端认证';
            this.disarmAutoPassword(row);
          }
        }catch{
          if(row.switching===change){
            change.passwordIssue='自动发送已停止，请在当前终端核对认证状态';
            this.disarmAutoPassword(row);
          }
        }
      }
      if(live() && change.direct)await this.refreshDirectIdentity(row,change);
      if(live() && row.chatId && !change.direct){
        const state=change.getPassword?change.guard:await this.switchState(row,change);
        if(live() && state?.guarded===false){
          this.requestElevationHandoff(change,'切换命令已发送，此连接无法核验远端前台身份，请在原终端处理；不要重发');
        }else if(live() && state?.canSend && !change.used && !change.getPassword){
          this.requestElevationHandoff(change,'远端正在等待密码，本次没有可自动发送的凭据，请在原终端完成认证；不要重发切换命令');
        }
        let foreground;
        try{foreground=await row.worker.call('switch.foreground');}catch{/* Missing guard will use owner handoff. */}
        if(live() && foreground?.effectiveUser==='root' && foreground.effectiveUid===0){
          if(change.foregroundPid!==foreground.shellPid){
            change.foregroundPid=foreground.shellPid;change.foregroundSince=Date.now();
          }
          // A privileged Bash blocked in a login script, even read -e, is
          // still a Bash in the foreground. Never install hooks or send any
          // bytes from this observation. The root-owned prompt hook completes
          // its own handshake when the command reader is genuinely ready.
          if(Date.now()-change.foregroundSince>=(change.managedStartup?12000:2400) && !change.handoffReason){
            this.requestElevationHandoff(change,change.managedStartup
              ?'管理员命令行尚未完成初始化。请在原终端查看是否有登录提问或站点启动错误，无需重发切换'
              :'已核验到管理员前台进程，尚未收到命令行就绪信号。请在原终端处理登录交互或核验提示符；无需重发切换。目标启用管理员命令行集成后可自动继续');
          }
        }else{change.foregroundPid=null;}
      }
      if(live() && (change.getPassword || change.direct || (row.chatId && !change.handoffReason))){
        change.monitorTimer=setTimeout(poll,160);change.monitorTimer.unref?.();
      }
    };
    void poll();
  }
  requestElevationHandoff(change,reason) {
    if(change.handoffReason)return;
    change.handoffReason=reason;
    for(const notify of change.handoffListeners??[])notify(new Error(reason));
  }
  elevationState(row) {
    const change=row.switching;
    if(!change || row.state!=='open')return null;
    if(change.commandSent && change.phase==='switching' && !change.used && Date.now()<change.expiresAt)this.switchState(row,change);
    if(change.direct && change.phase==='verified')void this.refreshDirectIdentity(row,change);
    return {ticket:change.phase==='switching'?change.ticket:undefined,phase:change.phase,
      expectedUser:change.expectedUser,elevationUser:change.expectedUser,hasPassword:change.hasPassword,
      effectiveUser:this.visibleIdentity(row).effectiveUser,expiresAt:change.expiresAt,used:change.used,
      autoVerifying:change.phase==='switching' && !change.handoffReason && (row.chatId && change.expectedUser==='root'
        ?Date.now()<change.expiresAt:(change.direct || change.managedStartup) && Date.now()-change.startedAt<12000),
      autoWaiting:!!change.getPassword,...(change.handoffReason?{handoffReason:change.handoffReason}:{}),...(change.passwordIssue?{passwordIssue:change.passwordIssue}:{}),
      guarded:!!change.guard?.guarded,canSend:change.phase==='switching' && !!change.guard?.canSend && !change.used && Date.now()<change.expiresAt};
  }
  async deliverSwitchPassword(row,change,resolvePassword) {
    if(row.switching!==change || !change.commandSent || change.phase!=='switching' || change.used || row.pastingPassword ||
        !change.resolve || Date.now()>=change.expiresAt)throw new Error('密码提示或凭据授权已失效');
    change.used=true;change.sendingPassword=true;this.disarmAutoPassword(row);
    try{return await row.worker.call('switch.password',{password:resolvePassword()},8000);}
    finally{change.sendingPassword=false;}
  }
  async sendElevation(id,ticket,revision,resolvePassword,passwordVersion) {
    const row=this.activeHuman(id),change=row.switching;
    const valid=()=>row.switching===change && change?.commandSent && change.phase==='switching' && change.hasPassword && !change.used &&
      !row.pastingPassword && change.ticket===ticket && change.revision===revision && change.passwordVersion===passwordVersion &&
      Date.now()<change.expiresAt;
    if(!valid() || !(await this.switchState(row,change))?.canSend || !valid())
      throw new Error('密码提示或凭据授权已失效，请使用私密输入');
    return this.deliverSwitchPassword(row,change,resolvePassword);
  }
  async confirmElevation(id) {
    requireBash(this.human(id),'账号切换');
    const row=this.activeHuman(id),change=row.switching;
    if(!change || change.phase!=='switching')throw new Error('当前没有等待核验的账号切换');
    if(change.direct){
      await this.refreshDirectIdentity(row,change);
      if(change.phase!=='verified')throw new Error('尚未核验到目标账号的前台命令行，可在当前终端继续手动操作');
    }else await row.sharedShell.installAtConfirmedPrompt();
    return {verifying:true};
  }
  async elevationResult(id,{signal}={}) {
    const row=this.humans.get(id) || this.findShared(id);
    const change=row.switching;
    if(!change)throw new Error('找不到待核验的账号切换');
    signal?.throwIfAborted();
    let timer,aborted,listener;
    try{
      return await Promise.race([change.result,new Promise((_,reject)=>{
        if(change.handoffReason && change.phase==='switching'){reject(new Error(change.handoffReason));return;}
        listener=error=>reject(error);
        (change.handoffListeners??=new Set()).add(listener);
        timer=setTimeout(()=>reject(new Error('等待切换身份核验超时，请在当前终端确认实际用户')),120000);
        timer.unref?.();
        aborted=()=>reject(signal.reason || new Error('切换取消'));
        signal?.addEventListener('abort',aborted,{once:true});
      })]);
    }finally{
      clearTimeout(timer);if(aborted)signal?.removeEventListener('abort',aborted);change.handoffListeners?.delete(listener);
      if(row.switching===change && (signal?.aborted || Date.now()>=change.expiresAt))this.disarmAutoPassword(row);
    }
  }
  async cancelElevation(id,ticket) {
    requireBash(this.humans.get(id) || this.findShared(id),'账号切换');
    const row=this.activeHuman(id),change=row.switching;
    if(!change?.commandSent || change.phase!=='switching' || ticket!==change.ticket)throw new Error('账号切换已结束');
    change.used=true;change.ticket=randomUUID();
    this.finishElevation(row,new Error('操作者已取消身份切换'));
    await row.worker.call('switch.end',{});
    await row.sharedShell.owner('Aw==');
    if(change.direct && row.switching===change){row.sharedShell.resumeOrdinary();row.switching=null;}
    return {cancelled:true};
  }
  invalidateElevation(hostId) {
    for(const row of new Set([...this.humans.values(),...this.ai.values()])){
      if(row.hostId!==hostId)continue;
      this.closeFilePanels(row);
      if(row.switching){
        this.finishElevation(row,new Error('主机切换配置已变化'));
        row.switching=null;
        row.worker.stop('主机账号切换配置已变化，请重新连接');
      }
    }
  }
  async pastePassword(id,target,resolvePassword) {
    const row=this.activeHuman(id);
    requireBash(row,'粘贴已存密码');
    if(row.version!==pinVersion(target))throw new Error('节点或登录账号已变更，请重新连接');
    const change=row.switching;
    if(row.pastingPassword || change?.sendingPassword)throw new Error('正在发送密码，请稍候');
    const password=resolvePassword();
    if(typeof password!=='string' || !password || Buffer.byteLength(password)>4095 ||
        !password.isWellFormed() || /[\p{Cc}\u2028\u2029]/u.test(password))
      throw new Error('所选密码无法作为单行终端输入');
    this.disarmAutoPassword(row);
    row.sharedShell.claimOwnerInput();
    row.ownerInputPending=true;
    row.pastingPassword=true;
    try{
      const result=await row.worker.call('terminal.pastePassword',{password},8000);
      if(result?.sent!==true)throw new Error();
      if(change && row.switching===change)change.used=true;
      return {sent:true};
    }catch{
      throw new Error('未确认密码粘贴。请确认当前终端正在等待 su 或 sudo 认证，并已关闭密码回显');
    }finally{row.pastingPassword=false;}
  }
  read(id,cursor=0,controlToken,lastCommandId) {
    const row=this.human(id);
    if(row.terminalType!=='vrp')row.lastUsedAt=Date.now();
    const latest=row.recentCommands?.at(-1);
    const run=latest && latest.id===row.textRun?.id ? row.textRun : null;
    const page=row.chatId
      ?row.journal.read(cursor,!!row.controlToken && controlToken===row.controlToken,false)
      :row.journal.read(cursor);
    // A command can finish without writing a single byte. Its cursor is
    // independent of terminal offsets and of the other attached viewers.
    if(latest && latest.id!==lastCommandId)
      page.recentCommands=row.recentCommands.map(entry=>({...entry}));
    return {...page,state:row.state,reason:row.reason,elevation:this.elevationState(row),
      task:run?{mode:run.mode,dispatch:run.dispatch,activity:run.activity,canInput:run.canReply && run.replyEcho!==false,canKeyboard:!!run.keyboard && !run.inputDisabled,interruptOnly:!!run.keyboard?.interruptOnly,command:run.owner.command}:null,
      ...this.visibleIdentity(row)};
  }
  input(id,data,controlToken) {
    validBase64(data,inputBytes);
    return this.withControl(id,controlToken,row=>this.writeOwner(row,data));
  }
  writeOwner(row,data) {
    const id=row.id;
    if(data==='Aw==' && row.switching?.direct && row.switching.phase==='switching')
      return this.cancelElevation(id,row.switching.ticket);
    if(data && row.switching?.sendingPassword)throw new Error('已存密码正在发送，请稍候');
    if(data){
      this.disarmAutoPassword(row);
      if(row.controlToken)row.ownerInputPending=true;
    }
    if(row.terminalType==='vrp')return row.sharedShell.owner(data);
    if(row.chatId && row.sharedShell.shellPid==null && data)row.protectStartupInput=true;
    // An operator takes over the exact input stream of the active task. A
    // terminal interrupt still belongs to the controlling foreground group.
    const run=row.inputRun;
    if(data && data!=='Aw==' && run?.inputPath && run.started && !row.sharedShell.atReadline){
      row.sharedShell.claimOwnerInput();
      return row.worker.call('run.input',{action:'owner',runId:run.id,data}).then(sent=>{
        if(sent!==true)throw new Error('未能确认本次键入全部送达，请在共享终端核对当前输入');
        return {sent:true};
      });
    }
    return row.sharedShell.owner(data);
  }
  resize(id,cols,rows,controlToken) {
    return this.withControl(id,controlToken,row=>row.worker.call('resize',dimensions(cols,rows)));
  }
  closeHuman(id) {
    if(this.humans.get(id)?.controlToken)return false;
    if(this.humans.get(id)?.chatId){this.humans.get(id).journal.detach();return this.humans.delete(id);}
    for (const [key,row] of this.humans) if (row.parentId===id) this.drop(this.humans,key);
    return this.drop(this.humans,id);
  }
  async openHumanFiles(id,profile,resolvePassword) {
    const row=this.activeHuman(id);
    requireBash(row,'文件交换');
    const change=row.switching;
    if(change?.direct && change.phase==='verified')await this.checkDirectFileIdentity(row,change);
    if(row.state!=='open' || change?.phase!=='verified' || !profile || change.revision!==profile.revision ||
      this.visibleIdentity(row).effectiveUser!==profile.user)throw new Error('需要先在此终端核验目标用户');
    if(!row.worker.client)throw new Error('此后端的文件面板以登录账号工作，请选择登录账号访问');
    row.filePanels??=new Map();
    if(row.filePanels.size>=3)throw new Error('此切换终端已有三个文件面板，请先关闭一个');
    const handle=randomUUID();
    const panel=new HumanFileChannel(row.user,profile,()=>row.filePanels.delete(handle));
    row.filePanels.set(handle,panel);
    try{
      const identity=await panel.open(row.worker.client,resolvePassword);
      return {...identity,handle};
    }catch(error){panel.close();throw error;}
  }
  async checkDirectFileIdentity(row,change) {
    const proof=await row.worker.call('switch.foreground');
    if(row.switching!==change || change.phase!=='verified' || proof?.shellPid!==change.shellPid ||
       proof.effectiveUid!==change.uid || proof.effectiveUser!==change.expectedUser)
      throw new Error('请在原终端返回已核验账号的提示符后使用文件面板');
  }
  closeHumanFiles(id,handle) {
    const panel=this.human(id).filePanels?.get(handle);
    panel?.close();
    return {closed:!!panel};
  }
  files(id,op,payload,handle) {
    const row=this.activeHuman(id);
    requireBash(row,'文件交换');
    if(handle){
      const panel=row.filePanels?.get(handle);
      if(!panel || row.switching?.phase!=='verified' || this.visibleIdentity(row).effectiveUser!==panel.user)
        throw new Error('文件面板身份已变化或已关闭');
      const body=transferBody(op,payload,true);
      if(row.switching.direct)return this.checkDirectFileIdentity(row,row.switching).then(()=>panel.run(op,body.payload));
      return panel.run(op,body.payload);
    }
    return row.worker.call('files',transferBody(op,payload),60000)
      .then(result=>({...result,effectiveUser:row.user}));
  }
  async sharedTerminal(target,chatId,verify,{inspectExisting=false}={}) {
    checkTarget(target);
    if(typeof chatId!=='string' || !chatId || typeof verify!=='function')throw new Error('缺少可信对话或节点授权');
    verify();
    const key=JSON.stringify([chatId,target.id,target.identity.id]);
    let row=this.ai.get(key);
    if(row && (row.version!==pinVersion(target) || row.state==='closed' || row.worker.closed)){this.drop(this.ai,key);row=null;}
    // Repeated connect is an observation. A login or account transition can
    // still be waiting for input, so don't ask the shell for a fresh prompt.
    if(inspectExisting && row?.state==='open'){
      if(row.terminalType!=='vrp')row.lastUsedAt=Date.now();
      return {...this.publicRow(row),alreadyConnected:true};
    }
    if(!row){row=this.start(target,false,{},chatId);this.ai.set(key,row);}
    try{await row.ready;}
    catch(error){
      if(this.ai.get(key)===row)this.drop(this.ai,key);
      // The child shell can exit so early that the authenticated worker is
      // still completing its open-channel call. No command has been issued.
      if(row.worker.established && row.worker.closed && !error.code)
        throw workerError('已完成认证，但远端交互终端在就绪前已关闭，本次命令未发送','SSH_PTY');
      throw error;
    }
    // SSH authentication and shell readiness finish independently. An owner
    // may have to answer an interactive .bashrc before the first prompt.
    // A live PTY remains available to attach even if one tool call times out.
    try{await row.sharedShell.waitReady();}
    catch(error){
      if(row.terminalType==='vrp'){
        if(this.ai.get(key)===row)this.drop(this.ai,key);
        throw error;
      }
      if(row.worker.closed || row.state==='closed'){
        if(this.ai.get(key)===row)this.drop(this.ai,key);
        throw workerError('远端终端在首次提示符就绪前已关闭，本次命令未发送','SSH_PTY');
      }
      throw error;
    }
    verify();
    if(this.ai.get(key)!==row || row.state!=='open'){
      if(this.ai.get(key)===row)this.drop(this.ai,key);
      throw workerError('共享终端已失效，本次命令未发送','SSH_DISCONNECTED');
    }
    if(row.terminalType!=='vrp' || !row.hasConnected)row.lastUsedAt=Date.now();
    row.hasConnected=true;
    return this.publicRow(row);
  }
  textTerminal(chatId,hostId,identityId){
    return this.ai.get(JSON.stringify([chatId,hostId,identityId]));
  }
  closeRunInput(row,run){
    if(row.inputRun!==run)return;
    row.inputRun=null;
    if(run.inputPath && !row.worker.closed)row.worker.call('run.input',{action:'close',runId:run.id}).catch(()=>{});
  }
  startTextRun(id,command,options,owner){
    const row=this.findShared(id);
    const device=row.terminalType==='vrp';
    if(device){
      requireVrpQuery(command,row.sharedShell.view);
      if(owner.mode==='isolated' || owner.command!==command || owner.planId)
        throw new Error('华为 VRP 仅接受单条、未经改写的设备查询');
      owner={...owner,terminalType:'vrp'};
    }
    if(row.sharedShell.manualControl)throw new Error('人工接管中，请先交还 AI，命令尚未发送');
    if(row.textRun && ['running','starting'].includes(row.textRun.state))throw new Error('上一项前台任务仍在运行，请查看该任务状态');
    if(owner.mode!==undefined && !['native','isolated'].includes(owner.mode))throw new Error('未知执行模式，命令未发送');
    const run=new TextRun(owner);
    row.textRun=run;
    const execute=async()=>{
      // Only explicit isolated runs allocate a reply PTY. Never change modes
      // after submission or send a model reply to the shared keyboard.
      // The active guard must own the input PTY as the verified shell user.
      const shell=row.sharedShell;
      const userShell=device?null:persistentBashSpec(owner.command);
      if(userShell && command!==owner.command)
        throw new Error('当前免审规则要求隔离执行，无法持续切换账号。请使用主机登录账号直接连接或按原文审批');
      if(userShell){
        run.dispatch='managed-user';
        if(run.mode==='isolated')throw new Error('持续切换账号请单独用原生模式提交，命令未发送');
        const wrap=await prepareSwitchedStartup(row,userShell.user,userShell);
        userShell.startup=wrap(shell.userStartup());
      }
      else if(command!==owner.command)run.dispatch='policy-'+run.mode;
      const canOpen=run.mode==='isolated' && !userShell;
      const path=canOpen?await row.worker.call('run.input',{action:'open',runId:run.id,
        data:{uid:shell.uid,shellPid:shell.shellPid}}):null;
      if(typeof path==='string' && /^\/dev\/pts\/[0-9]+$/.test(path)){
        run.inputPath=path;row.inputRun=run;
      }
      if(run.mode==='isolated' && !run.inputPath)
        throw new Error('当前账号或节点无法创建隔离输入通道，命令未发送。可用原生模式并人工接管');
      const opts={...options,userShell,textRun:run,displayCommand:options.displayCommand??owner.command,
        onCommandWritten:()=>{
          // Only an accepted env_run write contributes its approved source.
          // Never reconstruct commands from keystrokes or terminal contents.
          const recent=row.recentCommands??=[];
          recent.push({id:run.id,user:owner.expectedUser,command:owner.command});
          if(recent.length>recentCommandLimit)recent.shift();
          if(device && !row.worker.closed)this.observations.begin(row.id,{text:owner.command,runAs:row.user,
            rawConfiguration:run.configMetadata?.rawConfiguration});
        }};
      let result;
      try{
        result=await this.runShared(id,command,opts);
        return result;
      }finally{
        if(device)this.observations.finish(row.id,result,!result);
        if(!result?.shellReady)userShell?.cancelSwitch?.();
        this.closeRunInput(row,run);
      }
    };
    const finished=execute().then(result=>{run.finish(result);return result;},error=>{run.finish(null,error);throw error;});
    finished.catch(()=>{});
    return {run,finished};
  }
  async sendTextReply(row,run,token,answer,nextDraft){
    run.checkInput(token);
    if(row.textRun!==run || row.inputRun!==run || row.sharedShell.pending?.options.textRun!==run || row.sharedShell.private)
      throw new Error('当前前台任务已变化，本次输入未发送');
    run.rotate();run.writing=true;
    try{
      const sent=await row.worker.call('run.input',{action:'reply',runId:run.id,data:Buffer.from(answer.bytes).toString('base64')});
      if(sent!==true)throw new Error('输入未获远端确认，可能已退出或关闭回显。请查询状态，勿重发');
      run.draft=answer.enter?'':nextDraft;
    }catch(error){
      run.inputDisabled=true;
      throw error;
    }finally{run.writing=false;run.notify();}
  }
  async runShared(id,command,options={}) {
    const row=this.findShared(id);
    const reused=row.calls>0;
    row.queued++;
    try {
      const state=row.sharedShell.snapshot();
      if(row.terminalType==='vrp'){
        requireVrpQuery(command,state.view);
        if(!options.textRun || options.textRun!==row.textRun || options.userShell)
          throw new Error('华为 VRP 只允许当前受管查询任务执行命令');
        const result=await row.sharedShell.run(command,options);
        row.calls++;
        return {...result,connectionId:id,reused};
      }
      if((row.unverifiedChild!=null && state.shellPid===row.unverifiedChild) ||
          row.switching?.phase==='unverified' || row.switching?.phase==='switching')
        throw new Error('当前终端身份尚未核验，请在终端确认用户');
      let verifiedOptions=options;
      if(options.userShell || row.userShell || state.effectiveUser!==row.user || row.switching?.phase==='verified'){
        if(!await this.verifyForeground(row,state))throw new Error('无法从前台进程核验执行身份，命令未发送');
        verifiedOptions={...options,verify:()=>{
          options.verify();
          if(row.sharedShell.shellPid!==state.shellPid || row.sharedShell.identityEpoch!==state.identityEpoch)
            throw new Error('前台账号已变化，命令未发送');
        }};
      }
      // A literal exit is the one operation whose intended result is a
      // different process. Its receipt cannot be emitted from the exited
      // shell. Bind completion to the original parent, then attest it.
      const nested=row.userShell;
      const elevation=row.switching;
      const parent=command.trim()!=='exit'?null:
        nested?.pid===state.shellPid?nested.parent:
        state.effectiveUid===0 && elevation?.phase==='verified'?elevation.parent:null;
      if(parent?.shellPid)verifiedOptions={...verifiedOptions,returnTo:parent};
      const result=await row.sharedShell.run(command,verifiedOptions);
      if(options.userShell){
        const child=row.sharedShell.snapshot();
        if(child.shellPid===state.shellPid){
          // cd or su failed and the original shell returned. Preserve diagnostics.
          if(!result.exitCode)throw new Error('切换未进入目标命令行，已回到原账号，请核对终端');
        }else{
          // Do not expose a new prompt as a verified identity while the guard
          // is checking the foreground process, including for same-name shells.
          row.unverifiedChild=child.shellPid;
          if(child.effectiveUser!==options.userShell.user || !(child.effectiveUid>0) ||
              !await this.verifyForeground(row,child) || row.sharedShell.state!=='ready')
            throw new Error('未核实目标账号的前台 Bash，请在共享终端核对身份，勿重发');
          row.unverifiedChild=null;
          row.userShell={pid:child.shellPid,parent:state,previous:nested,elevation};
          // The child prompt is the handoff, not the eventual exit of su.
          result.exitCode=null;
          result.shellReady=true;
        }
      }
      if(parent?.shellPid && !await this.verifyForeground(row,{...parent,identityEpoch:row.sharedShell.identityEpoch}))
        throw new Error('已提交退出，但未能核验原登录命令行，请勿重发');
      if(parent && nested?.pid===state.shellPid){
        row.userShell=nested.previous;
        if(nested.elevation?.phase==='verified' && nested.elevation.shellPid===parent.shellPid)
          row.switching=nested.elevation;
      }
      // A short env_run may have returned before the new prompt arrived.
      // Only the attested transition may be acknowledged by a later state read.
      if(options.textRun && (result.shellReady || parent?.shellPid))
        options.textRun.verifiedShellEpoch=row.sharedShell.identityEpoch;
      row.calls++;
      return {...result,connectionId:id,reused};
    }finally{row.queued--;row.lastUsedAt=Date.now();}
  }
  async managed(target,chatId,verify,operation) {
    const terminal=await this.sharedTerminal(target,chatId,verify);
    const row=this.findShared(terminal.id);
    if(row.queued>=8)throw new Error('此节点的等待操作已达上限');
    row.queued++;
    const run=row.queue.then(async()=>{
      verify();
      if(this.findShared(row.id)!==row || row.state!=='open')throw new Error('共享终端已失效');
      const result=await operation(row.worker,row);
      return {...result,connectionId:row.id,reused:row.calls++>0};
    });
    row.queue=run.catch(()=>{});
    try{return await run;}finally{row.queued--;row.lastUsedAt=Date.now();}
  }
  filesForTarget(target,chatId,op,payload,verify,operator=false) {
    requireBash(target,'文件交换');
    const body=transferBody(op,payload);
    return this.managed(target,chatId,verify,w=>w.call('files',{...body,exchange:true},60000),{text:(operator?'操作者发布文件':'files.'+op)+' '+body.payload.path});
  }
  publishForTarget(target,chatId,{name,data},verify) {
    return this.filesForTarget(target,chatId,'write',{path:name,data},verify,true);
  }
  release(chatId,hostId,identityId) {
    const primary=this.drop(this.ai,JSON.stringify([chatId,hostId,identityId]));
    const elevated=this.drop(this.ai,JSON.stringify([chatId,hostId,identityId,'managed-run-as']));
    return primary || elevated;
  }
  invalidate(hostId,identityId) {
    for (const map of [this.ai,this.humans])
      for (const [key,row] of map)
        if (row.hostId===hostId && (!identityId || row.identityId===identityId)) this.drop(map,key);
  }
  shutdown() {
    this.closed=true;clearInterval(this.sweeper);
    for (const worker of this.probes) worker.stop();
    this.probes.clear();
    for (const map of [this.ai,this.humans]) for (const key of map.keys()) this.drop(map,key);
    this.observations.clear();
  }
}
