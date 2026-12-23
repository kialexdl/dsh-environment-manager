import {VrpParser,vrpPrompt,vrpQuestion,diagnostic} from './vrp-parser.mjs';
import {requireVrpQuery} from './vrp-policy.mjs';
import {VrpConfigLines,VrpConfigRedactor} from './vrp-config.mjs';

const setup='screen-length 0 temporary';
const fault=(code,message)=>Object.assign(new Error(message),{code});
const resultLimit=256*1024;

// VRP has no process receipts. A stable, learned prompt delimits an exchange,
// never a successful exit. Only the owner can answer a question or edit a line.
export class VrpShell {
  shellPid=null;uid=null;cwd=null;
  identityEpoch=0;inputEpoch=0;
  effectiveUser=null;pending=null;view=null;devicePrompt=null;
  manualControl=false;private=false;editing=false;
  initialized=false;setupSent=false;settingUp=false;
  readyWaiters=new Set();
  constructor({write,output,ordinary=false,onState=()=>{},user,settleMs=120,
    maxPages=100,maxPageBytes=1024*1024,maxPageMs=120000}){
    this.write=write;this.output=output;this.ordinary=ordinary;this.onState=onState;this.user=user;
    this.settleMs=settleMs;
    this.limits={maxPages,maxPageBytes,maxPageMs};
    this.state=ordinary?'untracked':'starting';
    this.parser=new VrpParser((line,clipped)=>this.line(line,clipped));
  }
  snapshot(){
    const missingPrompt=this.state==='untracked' && this.effectiveUser && !this.ordinary;
    const issue=this.promptIssue || (missingPrompt?'设备尚未恢复完整提示符，请在共享终端接管并核实。':null);
    return {terminalType:'vrp',terminalState:this.state,effectiveUser:this.effectiveUser,
      effectiveUid:null,shellPid:null,cwd:null,identityEpoch:this.identityEpoch,inputEpoch:this.inputEpoch,
      view:this.view,pendingConfiguration:!!this.view?.startsWith('[*'),devicePrompt:this.devicePrompt,
      ...(issue?{promptIssue:issue}:{}),
      ...(this.initializationWarning?{initializationWarning:this.initializationWarning}:{})};
  }
  change(state){
    this.state=state;
    this.onState(this.snapshot());
    if(this.effectiveUser || this.devicePrompt || this.promptIssue)this.wake();
  }
  wake(error){for(const finish of this.readyWaiters)finish(error);}
  waitReady(ms=12000){
    if(this.state==='closed')return Promise.reject(fault('SSH_DISCONNECTED','设备终端已断开'));
    if(this.initError)return Promise.reject(this.initError);
    if(this.ordinary || this.effectiveUser || this.devicePrompt || this.promptIssue)return Promise.resolve();
    return new Promise((resolve,reject)=>{
      const finish=error=>{
        clearTimeout(timer);this.readyWaiters.delete(finish);
        if(error)reject(error);else resolve();
      };
      const timer=setTimeout(()=>finish(fault('SSH_PROMPT_TIMEOUT','未收到稳定的华为设备提示符，请核对终端类型和登录提示，未发送业务命令')),ms);
      this.readyWaiters.add(finish);
    });
  }
  // The first SSH data event can precede the worker's connect result.
  initialize(){
    this.initialized=true;
    if(this.state==='ready')this.maybeSetup();
  }
  maybeSetup(){
    if(!this.initialized || this.ordinary || this.manualControl || this.setupSent ||
       !this.view?.startsWith('<'))return false;
    this.settingUp=true;this.setupSent=true;
    this.parser.reset();
    this.change('starting');
    this.send(setup+'\r').catch(()=>{
      if(!this.settingUp || this.state==='closed')return;
      this.settingUp=false;
      this.initError=fault('SSH_VRP_INIT','设备终端初始化发送失败，请重新连接');
      this.wake(this.initError);this.change('untracked');
    });
    return true;
  }
  async send(text){
    return this.write('input',{data:Buffer.from(text).toString('base64')});
  }
  setQuestion(kind){
    this.devicePrompt=kind;
    const run=this.pending?.options.textRun;
    if(run && run.devicePrompt!==kind){run.devicePrompt=kind;run.notify();}
  }
  consume(bytes){
    if(this.state==='closed' || !bytes.length)return;
    // Private journal entries can still reach the active owner's window.
    // Parse a password response locally, never forward its raw echo there.
    // For both approved raw and masked configuration, publish only parsed
    // complete lines. SSH packets may also contain echoes and control codes.
    if(!this.private && !this.pending?.config && !this.configQuarantine)this.output(bytes,this.manualControl);
    clearTimeout(this.stableTimer);
    // An asynchronous log message can interrupt an idle prompt and an
    // approval. Require a redraw and a fresh authorization in that case.
    if(this.state==='ready'){
      this.inputEpoch++;
      this.change('busy');
    }
    if(this.pending){
      this.pending.bytes+=bytes.length;
      if(this.manualControl || this.private)this.hideManualOutput();
    }
    this.parser.feed(bytes);
    this.stableTimer=setTimeout(()=>this.settled(),this.settleMs);
  }
  line(text,clipped){
    if(this.settingUp && diagnostic.test(text))
      this.initializationWarning='设备未确认关闭分页，将按实际分页提示继续。';
    if(this.pending && clipped)this.pending.truncated=true;
    this.publish(text,true,clipped);
  }
  publish(text,ended,clipped=false){
    const task=this.pending;
    if(!task || this.manualControl || this.private)return;
    if(task.config && (!ended || this.devicePrompt==='incomplete_output'))return;
    if(task.first){
      if(!text.trim() || text===task.command || text===this.view+task.command){
        if(task.config && text.trim())this.output(Buffer.from(task.command+'\r\n'),false);
        if(ended && text.trim())task.first=false;
        return;
      }
      if(!ended && (task.command.startsWith(text) || (this.view+task.command).startsWith(text)))return;
      task.first=false;
    }
    if(task.config){
      text=task.config.line(text,clipped);
      this.output(Buffer.from(text+'\r\n'),false);
    }
    // A partial final line may already have been exposed to a polling caller.
    const rest=text.startsWith(task.partial)?text.slice(task.partial.length):'\n'+text;
    task.partial=ended?'':text;
    if(ended && diagnostic.test(text) && task.errorHints.length<8)task.errorHints.push(text.slice(0,256));
    if(!ended && !rest)return;
    const bytes=Buffer.from(rest+(ended?'\n':''));
    task.options.textRun?.output(bytes);
    const room=resultLimit-task.size;
    // A configuration result must end on a complete line, even at the cap.
    if(room>0 && (!task.config || bytes.length<=room))task.parts.push(bytes.subarray(0,room));
    task.size+=bytes.length;
    if(task.size>resultLimit)task.truncated=true;
  }
  settled(rechecked=false){
    if(this.state==='closed' || this.editing)return;
    const line=this.parser.complete?this.parser.active:'';
    const config=this.pending?.config;
    const prompt=vrpPrompt(line,this.host);
    if(prompt){
      // A configuration dump cannot enter another view. A banner, key or
      // certificate may contain a prompt-shaped line, even across packets.
      if(config && !this.pending.manual){
        if(prompt.view!==this.view)return;
        if(config.block){
          // Remote filtering may have removed the closing delimiter. Never
          // treat a prompt inside private text as permission to send a command.
          if(this.pending.command.includes('|') && !this.devicePrompt){
            if(!rechecked){
              this.stableTimer=setTimeout(()=>this.settled(true),3*this.settleMs);
              return;
            }
            this.promptIssue='过滤后的敏感内容缺少结束标记，已隐藏后续输出。请人工接管并核实提示符，或断开重连。';
            this.output(Buffer.from('\r\n['+this.promptIssue+']\r\n'),false);
            this.setQuestion('incomplete_output');
            this.change('untracked');
          }
          return;
        }
      }
      // A redraw while a question is pending is not a reply, even when a
      // syslog message happens to end in the learned prompt.
      if(!this.ordinary && (this.devicePrompt || this.promptIssue))return;
      // Empty, non-echoing replies can look exactly like a stray redraw.
      // Wait longer for trailing data and disclose the weaker evidence.
      if(this.pending?.first && !this.pending.manual && !rechecked){
        this.stableTimer=setTimeout(()=>this.settled(true),3*this.settleMs);
        return;
      }
      this.prompt(prompt);
      return;
    }
    const kind=vrpQuestion(line);
    if(config && kind!=='pager'){
      if(config.block)return;
      // "local-user ... password" may be a paused fragment of a config line.
      if(kind==='password' && !/^\s*(?:(?:please|enter|input|new|old|current|confirm)\s+)*(?:password|passphrase|verification code|one-time code|密码|口令|验证码)\s*[:：?？]\s*$/iu.test(line))return;
    }
    if(!kind && !this.pending && this.effectiveUser && !this.ordinary &&
       !this.manualControl && !this.devicePrompt && this.state==='busy'){
      this.change('untracked');
      return;
    }
    if(!line)return;
    if(kind==='pager' && this.page())return;
    if(!this.host && !kind && /^\[[*~]?[\p{L}\p{N}_.:/()-]{1,512}\]\s*$/u.test(line)){
      // Never learn an arbitrary [section] as the device name or run setup there.
      this.view=line.trimEnd();
      this.promptIssue='请人工接管并返回 <设备名> 用户视图，再交还终端。';
      this.change('untracked');
      return;
    }
    // Hold fragments of a prompt or pager even if a slow link crosses
    // the settling interval. A later newline still emits an ordinary row.
    if(!kind && /^\s*(?:[<\[]|-)/.test(line))return;
    this.publish(line,false);
    if(kind){
      if(config && !this.devicePrompt){
        const note=kind==='pager'?'分页已暂停':kind==='password'?'等待私密输入':'设备等待确认';
        this.output(Buffer.from('\r\n['+note+'，原提示已隐藏，请人工核实]\r\n'),this.manualControl);
      }
      if(this.private && !this.devicePrompt){
        const note=kind==='password'?'设备再次请求密码或验证码，回显已隐藏。':
          '私密输入后的交互内容已隐藏，请核实设备状态后再操作。';
        this.output(Buffer.from('\r\n['+note+'] '),this.manualControl);
      }
      this.setQuestion(kind);
      if(kind==='password')this.private=true;
      this.change(this.private?'private':'busy');
    }
  }
  page(){
    const task=this.pending;
    if(!task || this.ordinary || this.manualControl || this.private || this.devicePrompt ||
       task.paginationStopped || task.manual || task.first)return false;
    const {signal,textRun,verifyPage}=task.options;
    if(signal?.aborted || textRun?.inputDisabled)return false;
    try{verifyPage?.();}catch{
      // Revocation can close the connection synchronously.
      return this.pending!==task;
    }
    if(this.pending!==task)return true;
    if(this.manualControl || textRun?.inputDisabled || signal?.aborted)return false;
    const {maxPages,maxPageBytes,maxPageMs}=this.limits;
    const limit=task.pagesAdvanced>=maxPages || task.bytes>=maxPageBytes || performance.now()-task.start>=maxPageMs;
    if(limit){task.paginationStopped=true;task.truncated=true;}
    else task.pagesAdvanced++;
    this.parser.reset();
    this.send(limit?'q':' ').catch(()=>this.uncertain(task));
    return true;
  }
  prompt({host,view}){
    if(this.private || this.pending?.config || this.configQuarantine)this.output(Buffer.from('\r\n'+view),this.manualControl);
    this.configQuarantine=false;
    if(this.view!==view)this.identityEpoch++;
    this.host=host;this.view=view;this.promptIssue=null;
    this.private=false;
    this.setQuestion(null);
    if(this.settingUp)this.settingUp=false;
    if(this.maybeSetup())return;
    if(this.setupSent || this.ordinary)this.effectiveUser=this.user;
    const task=this.pending;
    this.pending=null;
    this.change('ready');
    if(!task)return;
    task.resolve({
      completion:'prompt',exitCode:null,view,effectiveUser:this.effectiveUser,cwd:null,
      ...task.config?.metadata,
      stdout:Buffer.concat(task.parts).toString('utf8'),truncated:task.truncated,
      errorHints:task.errorHints,pagesAdvanced:task.pagesAdvanced,paginationStopped:task.paginationStopped,
      ...(task.first && !task.manual?{warning:'仅观察到设备提示符，未收到命令回显或输出，无法判断执行结果。'}:{}),
      ...(this.initializationWarning?{initializationWarning:this.initializationWarning}:{})
    });
  }
  run(command,options={}){
    const {textRun,expectedUser,identityEpoch,inputEpoch,signal,verify}=options;
    const policy=requireVrpQuery(command,this.view);
    if(typeof verify!=='function')throw new Error('缺少设备命令授权');
    signal?.throwIfAborted();
    verify();
    if(this.ordinary || !this.effectiveUser || this.state!=='ready' || this.manualControl || this.private ||
       this.editing || this.devicePrompt || this.pending || this.initError ||
       (expectedUser!=null && expectedUser!==this.effectiveUser) ||
       (identityEpoch!=null && identityEpoch!==this.identityEpoch) ||
       (inputEpoch!=null && inputEpoch!==this.inputEpoch))
      throw new Error('设备视图、输入或控制权已变化，或设备未就绪，命令未发送');
    return new Promise((resolve,reject)=>{
      const task={command,options,resolve,reject,parts:[],first:true,partial:'',size:0,bytes:0,
        start:performance.now(),truncated:false,errorHints:[],pagesAdvanced:0,paginationStopped:false};
      // Derive this from what will actually be written, never from tool flags.
      if(policy.rawConfiguration || policy.redacted){
        task.config=policy.rawConfiguration?new VrpConfigLines():new VrpConfigRedactor();
        if(textRun)textRun.configMetadata=task.config.metadata;
      }
      this.pending=task;
      this.inputEpoch++;
      this.parser.reset();
      this.change('busy');
      if(textRun){textRun.started=true;textRun.submitted();}
      this.send(command+'\r').then(options.onCommandWritten,()=>this.uncertain(task));
    });
  }
  uncertain(task){
    if(!task || task!==this.pending)return;
    if(task.config)this.configQuarantine=true;
    this.setQuestion(null);
    this.pending=null;
    task.reject(new Error('设备命令可能已发送，执行结果未知，请核对原终端，勿自动重发'));
    this.change('untracked');
  }
  hideManualOutput(){
    const task=this.pending;
    if(!task)return;
    task.manual=true;
    if(task.options.textRun)task.options.textRun.manualOutputHidden=true;
  }
  takeControl(){
    if(this.state==='closed')throw new Error('设备终端已断开');
    if(this.manualControl)return;
    this.manualControl=true;this.inputEpoch++;
    this.pending?.options.textRun?.pauseForOwner();
  }
  releaseControl(){
    if(this.editing || this.state!=='ready' || this.private || this.devicePrompt)
      throw new Error('请先处理未完成的输入，等设备显示完整提示符后再交还');
    this.manualControl=false;this.inputEpoch++;
    this.maybeSetup();
  }
  owner(data){
    if(this.state==='closed')throw new Error('设备终端已断开');
    if(!this.ordinary && !this.manualControl)throw new Error('共享设备终端只读，请先接管');
    const bytes=Buffer.from(data,'base64');
    if(!bytes.length)return;
    clearTimeout(this.stableTimer);
    this.inputEpoch++;this.identityEpoch++;
    if(this.pending?.options.textRun)this.pending.options.textRun.ownerTyped=true;
    this.hideManualOutput();
    this.promptIssue=null;
    if(vrpQuestion(this.parser.active)==='password')this.private=true;
    const pageKey=this.devicePrompt==='pager' && bytes.length===1 && [32,81,113].includes(bytes[0]);
    this.setQuestion(null);
    this.parser.reset();
    this.editing=!pageKey && ![3,10,13].includes(bytes.at(-1));
    this.change(this.private?'private':this.editing?'editing':'busy');
    return this.write('input',{data});
  }
  close(){
    if(this.state==='closed')return;
    clearTimeout(this.stableTimer);
    this.wake(fault('SSH_DISCONNECTED','设备终端已断开'));
    this.uncertain(this.pending);
    this.state='closed';this.parser.reset();
  }
}
