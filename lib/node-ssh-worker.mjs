import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {NodeSftpFiles} from './node-sftp.mjs';
import {GuardedTerminal} from './guarded-terminal.mjs';

const require=createRequire(import.meta.url);

function failure(code,message) { return Object.assign(new Error(message),{code}); }
const deviceOpenFailure=()=>failure('SSH_PTY','SSH 认证成功，但无法打开网络设备终端。请检查设备端登录会话数量和交互通道状态');

function describeKey(blob) {
  if (!Buffer.isBuffer(blob) || blob.length<5) throw new Error('服务器提供的主机公钥无效');
  const length=blob.readUInt32BE(0);
  if (length<1 || length>128 || length+4>blob.length) throw new Error('服务器提供的主机公钥格式无效');
  const algorithm=blob.subarray(4,4+length).toString('latin1');
  if (!/^[a-zA-Z0-9@._+-]+$/.test(algorithm)) throw new Error('服务器提供的主机公钥算法无效');
  return {algorithm,fingerprint:'SHA256:'+createHash('sha256').update(blob).digest('base64').replace(/=+$/,'')};
}

function matchesPin(pin,blob,observed) {
  if (pin.startsWith('SHA256:')) return pin.replace(/=+$/,'')===observed.fingerprint;
  // Preserve raw OpenSSH public-key pins accepted by the transport's existing direct callers.
  const encoded=pin.trim().split(/\s+/)[1];
  return !!encoded && encoded===blob.toString('base64');
}

// Keep local secrets and arbitrary peer-provided banner/error strings out of UI and audit data.
function connectionError(error,established) {
  if (['ENOTFOUND','EAI_AGAIN'].includes(error.code) || error.level==='client-dns')
    return failure('SSH_ADDRESS','宿主无法解析 SSH 主机名，请核对地址与 DNS 设置');
  if (['ECONNREFUSED','EHOSTUNREACH','ENETUNREACH','ETIMEDOUT','EACCES','EADDRNOTAVAIL'].includes(error.code))
    return failure('SSH_CONNECT','宿主无法连接目标 SSH 端口，请核对地址、端口与网络（'+error.code+'）');
  if (error.level==='client-authentication') return failure('SSH_AUTH','SSH 身份认证失败，请检查账号、凭据及远端允许的登录方式');
  if (error.level==='client-timeout') return failure('SSH_TIMEOUT','等待 SSH 服务器响应超时，请核对服务和网络');
  if (established) return failure('SSH_DISCONNECTED','SSH 连接已断开，已发送请求的结果未知');
  return failure('SSH_HANDSHAKE','SSH 握手未完成，请确认目标提供 SSH 服务，并检查服务器支持的算法与日志');
}

/** A connection in the DSH Node.js host. The transport owns the lifetime of this object. */
export class NodeSshWorker {
  constructor(onOutput,onClose) {
    this.client=null;
    this.onOutput=onOutput;
    this.onClose=onClose;
    this.pending=new Set();
    this.closed=false;
    this.established=false;
  }

  call(op,body={},timeout=40000) {
    if (this.closed) return Promise.reject(this.closedError);
    return new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>{
        const message=op==='probe'?'核对主机指纹超时，未发送登录凭据':op==='connect'?'SSH 登录超时':'SSH 操作超时，已发送请求的结果未知';
        this.stop(failure('SSH_TIMEOUT',message));
      },timeout);
      timer.unref?.();
      const abort=error=>finish(reject,error);
      const finish=(settle,value)=>{
        if (!this.pending.delete(abort)) return;
        clearTimeout(timer);
        settle(value);
      };
      this.pending.add(abort);
      // dispatch() starts the connection synchronously so immediate revoke/shutdown also cancels dialing.
      this.dispatch(op,body).then(result=>finish(resolve,result),error=>finish(reject,error));
    });
  }

  async dispatch(op,body) {
    if(this.deviceShell){
      if(op==='run.input' && body.action==='drainOwner')return null; // No helper at handback.
      if(op!=='input' && op!=='resize')throw failure('SSH_UNSUPPORTED','网络设备终端不支持此操作');
    }
    switch(op) {
      case 'probe': return this.connect(body,null);
      case 'connect': {
        const type=body.terminalType??body.target.terminalType??'bash';
        if(!['bash','vrp'].includes(type) || (body.target.terminalType && body.target.terminalType!==type))
          throw failure('SSH_CONFIG','终端类型无效或与目标不一致');
        this.deviceShell=type==='vrp';
        await this.connect(body.target,body.target);
        if(this.closed)throw this.closedError;
        if(body.human)await this.openShell(body);
        return {connected:true,guarded:!!this.guard};
      }
      case 'run.input': return this.guard?this.guard.request('runInput',[body.action,body.runId,body.data??null]):null;
      case 'switch.foreground': return this.guard?this.guard.identity(null):null;
      case 'switch.identity': return this.guard?this.guard.identity(body.shellPid):null;
      case 'switch.state': return {guarded:!!this.guard,canSend:!!this.guard?.canSend};
      case 'switch.password': case 'terminal.pastePassword': {
        if(!this.guard)throw new Error('当前终端需要私密输入密码');
        return this.guard.send(body.password,op==='terminal.pastePassword');
      }
      case 'switch.end': {
        if(!this.guard)return {};
        this.guard.canSend=false;
        return this.guard.frame('end',null);
      }
      case 'input': case 'switch.begin': {
        if(this.guard){
          this.guard.canSend=false;
          if(op==='input')return this.guard.frame('input',body.data);
          return this.guard.frame('begin',[body.data,body.waitFor || '',body.passwordSource || '',body.expectedUser || '']);
        }
        if (!this.shell) throw new Error('当前连接没有交互终端');
        await new Promise((ok,bad)=>this.shell.write(Buffer.from(body.data,'base64'),err=>err?bad(new Error('终端输入未能送达')):ok()));
        return {};
      }
      case 'resize': {
        if(this.guard)return this.guard.frame('resize',[body.cols,body.rows]);
        if (!this.shell) throw new Error('当前连接没有交互终端');
        this.shell.setWindow(body.rows,body.cols,0,0);
        return {};
      }
      case 'files': {
        if (!this.established) throw new Error('SSH 连接尚未建立');
        this.files??=new NodeSftpFiles(this.client);
        return this.files.run(body.action,body.payload,body.exchange===true);
      }
      default: throw new Error('当前连接不支持该操作');
    }
  }

  connect(endpoint,target) {
    if (this.client) throw new Error('此 SSH 连接已被使用');
    // Linux's native path does not load the Windows driver or its optional optimizations.
    let Client;
    try {({Client}=require('../vendor/ssh2.cjs'));}
    catch {throw failure('SSH_NODE_BACKEND','内置 SSH 组件无法加载，请使用完整安装包并检查宿主 Node.js 版本');}
    const client=this.client=new Client();
    const probe=!target;
    return new Promise((resolve,reject)=>{
      let observation,verificationError;
      const fail=error=>{reject(error);this.stop(error);};
      const hostVerifier=blob=>{
        if (this.closed) return false;
        try {
          observation=describeKey(blob);
          if (!probe && !matchesPin(target.hostKey,blob,observation)) {
            verificationError=Object.assign(failure('HOST_KEY_MISMATCH','服务器主机公钥与已保存的指纹不一致，未发送登录凭据'),observation);
            return false;
          }
          return true;
        } catch {
          verificationError=failure('SSH_HANDSHAKE','无法核对服务器返回的主机公钥');
          return false;
        }
      };
      const transportFailed=error=>{
        if(verificationError)return fail(verificationError);
        if(!this.openingShell)return fail(connectionError(error,this.established));
        fail(this.deviceShell?deviceOpenFailure():failure('SSH_PTY','已经认证，分配终端时连接中断，请检查远端账号的交互终端权限'));
      };
      client.on('error',transportFailed);
      client.once('close',()=>transportFailed({}));
      const config={host:endpoint.address,port:endpoint.port,readyTimeout:20000,hostVerifier,
        keepaliveInterval:25000,keepaliveCountMax:3};
      if (probe) {
        // ssh2 requires a local username. No auth method, including "none", may send it on the wire.
        config.username='host-key-probe';
        config.authHandler=()=>false;
        client.once('handshake',()=>{
          if (observation) resolve(observation); // KEX signature verified; no user authentication was started.
          else fail(failure('SSH_HANDSHAKE','SSH 握手没有返回服务器公钥'));
        });
      } else {
        config.username=target.user;
        if (target.credential.type==='password') {
          config.password=target.credential.password;
          config.authHandler=['password'];
        } else {
          config.privateKey=target.credential.privateKey;
          config.passphrase=target.credential.passphrase || undefined;
          config.authHandler=['publickey'];
        }
        client.once('ready',()=>{this.established=true;resolve();});
      }
      try {client.connect(config);}
      catch {fail(failure('SSH_CONFIG','无法初始化 SSH 连接，请检查登录账号、私钥格式或私钥口令'));}
    });
  }

  async openShell({cols,rows,startup}) {
    this.openingShell=true;
    // A VRP peer can disconnect the entire SSH session on the first exec.
    // Never attempt the remote helper or forward a Bash startup command.
    if(this.deviceShell){
      try{return await this.openChannel(cols,rows);}
      catch{
        this.stop(deviceOpenFailure());
        throw this.closedError;
      }
    }
    const candidate=new GuardedTerminal(this);
    this.guardCandidate=candidate;
    const supported=await candidate.open({cols,rows,startup});
    this.guardCandidate=null;
    if(this.closed){candidate.close();throw this.closedError;}
    if(supported){this.guard=candidate;this.openingShell=false;return;}
    candidate.close();
    return this.openChannel(cols,rows,startup);
  }

  openChannel(cols,rows,startup) {
    return new Promise((resolve,reject)=>{
      const pty={term:'xterm-256color',cols,rows,width:0,height:0};
      const callback=(error,stream)=>{
        this.openingShell=false;
        if (error) {reject(new Error('分配终端失败，请检查远端账号的交互终端权限'));return;}
        if (this.closed) {stream.close();reject(this.closedError);return;}
        this.shell=stream;
        stream.on('data',data=>this.onOutput(data));
        stream.stderr.on('data',data=>this.onOutput(data));
        stream.on('error',()=>this.stop(new Error('远端终端通道出现错误')));
        stream.once('close',()=>this.stop(new Error('远端终端已关闭')));
        resolve();
      };
      if(!this.deviceShell && startup)this.client.exec(startup,{pty},callback);
      else this.client.shell(pty,callback);
    });
  }

  stop(reason) {
    if (this.closed) return;
    this.closed=true;
    this.closedError=reason instanceof Error?reason:new Error(reason||'SSH 连接已关闭');
    for (const abort of this.pending) abort(this.closedError);
    this.guardCandidate?.close();
    this.guard?.close();
    this.files?.close();
    this.client?.destroy();
    // Closed human sessions keep only their scrollback, not the client config and login secret.
    this.client=null;
    this.shell=null;
    this.files=null;
    this.onClose(this.closedError.message);
  }
}
