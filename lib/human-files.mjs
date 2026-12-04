import {createHash,randomBytes} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {parseRunAsLauncher} from './run-as-launcher.mjs';


const program=readFileSync(new URL('./human_files.py',import.meta.url),'utf8');
const fileLimit=8*1024*1024, replyLimit=4*Math.ceil(fileLimit/3)+65536;
const guard=readFileSync(new URL('./elevation_guard.py',import.meta.url),'utf8');
const quote=s=>"'"+s.replaceAll("'","'\"'\"'")+"'";
const shellLine=argv=>argv.map(quote).join(' ');
// Some SSH servers cap the exec request long before the Linux argv limit.
// The first stdin block contains the pinned guard and its arguments. No password
// or execution approval is sent until the guard acknowledges startup.
const bootstrap=[
  'import hashlib,json,sys',
  'n=int(sys.argv[1])',
  'if not 0<n<=131072: sys.exit(1)',
  'b=sys.stdin.buffer.read(n)',
  'if len(b)!=n or hashlib.sha256(b).hexdigest()!=sys.argv[2]: sys.exit(1)',
  'guard,cmd,launcher=json.loads(b)',
  'scope={"__name__":"dsh_guard"}',
  'exec(compile(guard,"<dsh-guard>","exec"),scope)',
  'scope["main"](cmd,120,32,launcher)'
].join('\n');

export function guardedProgram(execArgs,trustedLauncher='') {
  const payload=Buffer.from(JSON.stringify([guard,'exec '+shellLine(execArgs),trustedLauncher]));
  if(payload.length>131072)throw new Error('远端组件启动数据超过限制');
  const digest=createHash('sha256').update(payload).digest('hex');
  const start='exec '+shellLine(['/usr/bin/python3','-I','-S','-u','-c',bootstrap,String(payload.length),digest]);
  return {payload,start};
}


const protocolError=()=>new Error('远端文件通道返回了无法核对的身份或数据，已停止');
const closedError=()=>new Error('该文件面板的授权已结束，请重新打开');
const passwordNeeded=message=>Object.assign(new Error(message),{code:'FILE_PASSWORD_REQUIRED'});
const errors={
  IDENTITY:'实际文件进程的身份与目标用户不符，文件通道已停止',
  PATH:'请输入有效路径，不可使用上级路径或控制字符', DATA:'文件数据无效或超过 8 MiB',
  ENTRIES:'此目录超过 4096 个条目，请选择子目录', REGULAR:'只能下载 8 MiB 以内的普通文件',
  ATOMIC:'当前文件系统不支持在此目录安全新建文件', EXISTS:'目标文件已存在',
  MISSING:'远端文件或目录不存在', PERMISSION:'该用户没有访问权限', LINK:'不允许跟随符号链接',
  DIRECTORY:'路径中包含链接或无效目录', READ_ONLY:'文件系统只读', IO:'远端文件操作失败'
};

function launch(login,profile,nonce) {
  const user=profile.user;
  if(typeof user!=='string'||!/^[A-Za-z_][A-Za-z0-9_.-]{0,63}\$?$/.test(user))throw new Error('指定的文件账号无效');
  const argv=['/usr/bin/python3','-I','-S','-u','-c',program,user,nonce];
  if(login===user)return guardedProgram(argv);
  const words=profile.command.trim().split(/ +/);
  // Bind an explicitly named non-root account to exactly that account.
  const normalized=user==='root'?profile.command:words.includes(user)?words.map(w=>w===user?'root':w).join(' '):'';
  const launcher=parseRunAsLauncher(normalized,'root');
  if(!launcher || (user!=='root' && launcher.kind==='wrapper'))
    throw new Error('该自定义切换命令不能启动经核验的文件通道，请使用 su、sudo 或带 {command} 的管理员站点程序');
  if(launcher.kind==='su' || launcher.kind==='sudo-su')return guardedProgram([...launcher.argv,'-s','/bin/sh','-c','exec '+argv.map(quote).join(' '),user]);
  const prefix=launcher.kind==='sudo'?launcher.argv.map(w=>w==='root'?user:w):launcher.argv;
  return guardedProgram([...prefix,...argv],launcher.kind==='wrapper'?prefix[0]:'');
}

function validIdentity(value,user) {
  return value?.effectiveUser===user && Number.isSafeInteger(value.effectiveUid) &&
    value.effectiveUid>=0 && value.effectiveUid<0xffffffff && (value.effectiveUid===0)===(user==='root') &&
    typeof value.home==='string' && value.home.startsWith('/') && value.home.length<=2048 && !/[\x00-\x1f\x7f]/.test(value.home);
}

/** One operator panel owns one private exec channel on the switch terminal's pinned SSH connection. */
export class HumanFileChannel {
  constructor(login,profile,onClose) {
    this.user=profile.user;
    this.onClose=onClose;
    const nonce=randomBytes(16).toString('hex');
    this.launch=launch(login,profile,nonce);
    this.prefix='DSH_FILES_'+nonce+' ';
    this.parts=[];this.length=0;this.buffer='';
  }
  async open(client,resolvePassword) {
    this.resolvePassword=resolvePassword;
    const result=this.wait(40000);
    try {
      client.exec(this.launch.start,(error,stream)=>{
        if(this.closed){stream?.close();return;}
        if(error){this.close(new Error('远端无法打开独立文件通道'));return;}
        this.stream=stream;
        stream.stderr.resume();
        stream.setEncoding('utf8');
        stream.on('error',()=>this.close(closedError()));
        stream.once('close',()=>this.close(this.submitted&&!this.identity
          ?passwordNeeded('文件身份认证未完成，请核对密码后重试')
          :new Error('文件通道已结束，请核对目标主机的身份认证与 /usr/bin/python3')));
        stream.on('data',part=>{
          if(this.closed)return;
          try{
            this.buffer+=part;let at;
            while((at=this.buffer.indexOf('\n'))>=0){
              if(at>65536)throw protocolError();
              const frame=JSON.parse(this.buffer.slice(0,at));this.buffer=this.buffer.slice(at+1);
              if(!Array.isArray(frame)||frame.length!==2)throw protocolError();
              this.control(...frame);
            }
            if(this.buffer.length>65536)throw protocolError();
          }catch(error){this.close(error instanceof SyntaxError?protocolError():error);}
        });
        stream.write(this.launch.payload,error=>{if(error)this.close(closedError());});
      });
    }catch{this.close(closedError());}
    return result;
  }
  wait(ms) {
    clearTimeout(this.timer);
    this.timer=setTimeout(()=>this.close(this.submitted&&!this.identity
      ?passwordNeeded('等待文件身份认证超时，请核对密码后重试')
      :new Error(this.identity?'文件操作等待超时，已提交的新文件请重新查看后确认':'未能核验文件身份，请检查远端认证方式与 /usr/bin/python3')),ms);
    this.timer.unref?.();
    return new Promise((resolve,reject)=>{this.pending={resolve,reject};});
  }
  frame(op,data) {
    return new Promise((resolve,reject)=>this.stream.write(JSON.stringify([op,data])+'\n',
      error=>error?reject(closedError()):resolve()));
  }
  control(op,value) {
    if(op==='ready' && value===true && !this.guardReady){this.guardReady=true;return;}
    if(!this.guardReady)throw protocolError();
    if(op==='canSend' && typeof value==='boolean'){
      if(!value)return;
      if(this.identity || this.submitted)throw protocolError();
      this.submitted=true;
      const secret=this.resolvePassword?.();
      this.resolvePassword=null;
      if(!secret)throw passwordNeeded('文件认证需要密码');
      if(typeof secret!=='string' || Buffer.byteLength(secret)>1024 || /[\p{Cc}\u2028\u2029]/u.test(secret))
        throw new Error('文件认证密码格式无效');
      this.frame('password',Buffer.from(secret).toString('base64')).catch(error=>this.close(error));
      return;
    }
    if(op==='receipt' && value===true && this.submitted && !this.receipt){this.receipt=true;return;}
    if(op!=='out' || typeof value!=='string' || value.length>44000)throw protocolError();
    const part=Buffer.from(value,'base64').toString('latin1').split('\n');
    for(let i=0;i<part.length;i++){
      this.length+=part[i].length;this.parts.push(part[i]);
      if(this.length>(this.identity?replyLimit:65536))throw protocolError();
      if(i+1<part.length){
        const line=this.parts.join('').replace(/\r$/,'');this.parts=[];this.length=0;
        if(line.startsWith(this.prefix))this.response(JSON.parse(line.slice(this.prefix.length)));
        else if(this.identity && line)throw protocolError();
      }
    }
  }
  response(value) {
    if(!this.pending)throw protocolError();
    if(value.error==='IDENTITY')throw new Error(errors.IDENTITY);
    if(!this.identity){
      if(!value.ready || !validIdentity(value,this.user) || (this.submitted && !this.receipt))throw protocolError();
      this.identity={effectiveUser:value.effectiveUser,effectiveUid:value.effectiveUid,home:value.home};
      this.resolvePassword=null;
      this.settle(null,{...this.identity,path:value.home});return;
    }
    if(value.error){
      this.settle(new Error(errors[value.error] || '远端文件操作失败'));return;
    }
    if(!validIdentity(value,this.user) || value.effectiveUid!==this.identity.effectiveUid || value.home!==this.identity.home ||
       typeof value.path!=='string' || !value.path.startsWith('/'))throw protocolError();
    this.settle(null,value);
  }
  settle(error,value) {
    const pending=this.pending;this.pending=null;
    clearTimeout(this.timer);
    this.timer=setTimeout(()=>this.close(closedError()),15*60*1000);this.timer.unref?.();
    if(error)pending.reject(error);else pending.resolve(value);
  }
  async run(op,payload) {
    if(this.closed||!this.identity)throw closedError();
    if(this.pending)throw new Error('该面板正在传输文件，请等待完成');
    if(!['list','read','write'].includes(op))throw new Error('未知文件操作');
    const line=Buffer.from(JSON.stringify({op,path:payload.path,...(op==='write'?{data:payload.data}:{})})+'\n');
    const response=this.wait(60000);
    response.catch(()=>{});
    try{
      for(let p=0;p<line.length;p+=24576){
        if(this.closed)throw closedError();
        await this.frame('input',line.subarray(p,p+24576).toString('base64'));
      }
    }catch(error){this.close(error);}
    return response;
  }
  close(error=closedError()) {
    if(this.closed)return;
    this.closed=true;
    clearTimeout(this.timer);this.stream?.close();
    this.pending?.reject(error);this.pending=null;this.resolvePassword=null;
    this.parts=[];this.buffer='';this.onClose();
  }
}
