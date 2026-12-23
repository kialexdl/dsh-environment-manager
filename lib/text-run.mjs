import {randomBytes} from 'node:crypto';
import {StringDecoder} from 'node:string_decoder';

const historyLimit=64*1024;
const pageLimit=12*1024;
const quietMs=1000;
const forbidden=/[\p{Cc}\p{Cf}\p{Cs}\u2028\u2029]/u;
const question=/[:：?？]\s*$|(?:\[[^\]\n]{1,32}\]|\([ynYN]\/[ynYN]\))\s*$/u;
const privatePrompt=/(?:pass(?:word|phrase)(?:\s+for\s+[^:：\n]{1,120})?|passwort|mot de passe|contraseña|one[- ]time (?:code|password)|verification code|密[码碼]|口令|验证码)\s*[:：?？]?\s*$/iu;

export function waitSettings(args, defaultSeconds=30) {
  const timeout=args.timeout===undefined?defaultSeconds:args.timeout;
  if(typeof timeout!=='number' || !Number.isFinite(timeout) || timeout<0 || timeout>120)
    throw new Error('timeout 是 0 至 120 之间的秒数');
  const expect=args.expect_end_str;
  if(expect!==undefined && (typeof expect!=='string' || !expect.trim() || expect.length>512 || forbidden.test(expect)))
    throw new Error('expect_end_str 需要 1 至 512 个可见字符');
  if(args.cursor!==undefined && (!Number.isSafeInteger(args.cursor) || args.cursor<0))throw new Error('输出游标无效');
  return {ms:timeout*1000,expect,cursor:args.cursor};
}

export function answerFrom(args) {
  if((args.text===undefined)===(args.key===undefined))throw new Error('请选择 text 或 key 其中一种输入');
  if(args.key!==undefined) {
    const keys={Enter:'\r',Space:' ',Backspace:'\x7f'};
    if(args.enter!==undefined || !Object.hasOwn(keys,args.key))throw new Error('基础文本按键支持 Enter、Space 和 Backspace');
    return {bytes:keys[args.key],label:args.key,enter:args.key==='Enter',key:args.key};
  }
  if(typeof args.text!=='string' || !args.text.length || forbidden.test(args.text) || Buffer.byteLength(args.text)>1023 ||
     (args.enter!==undefined && typeof args.enter!=='boolean'))throw new Error('text 须为最多 1023 字节的单行可见文字，enter 为布尔值。多行脚本请在目标命令行就绪后使用 env_run，不要逐行投递到交互任务');
  return {bytes:args.text+(args.enter?'\r':''),label:JSON.stringify(args.text)+(args.enter?' + 回车':''),enter:!!args.enter,text:args.text};
}

// Strip display controls incrementally. UTF-8, CSI and OSC may each cross SSH packets.
class TextDecoderStream {
  decoder=new StringDecoder('utf8');
  escape=''; cr=false;
  feed(bytes) {
    let out='';
    for(const c of this.decoder.write(bytes)){
      if(this.escape==='esc'){
        this.escape=c==='['?'csi':']P_^X'.includes(c)?'string':'';
      }else if(this.escape==='csi'){
        if(c>='@' && c<='~')this.escape='';
      }else if(this.escape==='string'){
        if(c==='\x07')this.escape='';
        else if(c==='\x1b')this.escape='end';
      }else if(this.escape==='end'){
        this.escape=c==='\\'?'':'string';
      }else if(c==='\x1b')this.escape='esc';
      else if(c==='\x9b')this.escape='csi';
      else if(c==='\r'){out+='\n';this.cr=true;}
      else if(c==='\n'){if(!this.cr)out+='\n';this.cr=false;}
      else if(c==='\t' || (c>=' ' && !(c>='\x7f' && c<='\x9f'))){out+=c;this.cr=false;}
    }
    return out;
  }
}

export class TextRun {
  id=randomBytes(16).toString('hex');
  token=randomBytes(16).toString('hex');
  state='starting'; text=''; offset=0; lastData=0; sent=false; started=false;
  decoder=new TextDecoderStream(); listeners=new Set();
  draft=''; writing=false; inputPath=null; inputVersion=0;
  constructor(owner){
    this.owner=owner;
    this.mode=owner.mode??'native';
    this.dispatch=owner.terminalType==='vrp'?'vrp':this.mode;
  }
  get end(){return this.offset+this.text.length;}
  get lastLine(){
    const lines=this.text.slice(Math.max(0,(this.promptStart??0)-this.offset)).replace(/[\r\n]+$/u,'');
    return lines.slice(lines.lastIndexOf('\n')+1);
  }
  notify(){for(const wake of [...this.listeners])wake();}
  rotate(redraw=false){
    this.token=randomBytes(16).toString('hex');
    // Keep a live display interrupt valid through repaints.
    if(!redraw)this.inputVersion++;
    if(!redraw || !this.keyboard?.allowRedraw || privatePrompt.test(this.lastLine))this.keyboard=null;
  }
  submitted(){if(this.state!=='starting')return;this.sent=true;this.state='running';this.notify();}
  output(bytes){
    if(!this.started || this.state!=='running')return;
    const value=this.decoder.feed(bytes);
    if(!value)return;
    this.text+=value;
    if(this.text.length>historyLimit){
      let discard=this.text.length-historyLimit;
      if(this.configMetadata && this.text[discard-1]!=='\n'){
        const boundary=this.text.indexOf('\n',discard);
        if(boundary>=0)discard=boundary+1;
      }
      if(this.text.charCodeAt(discard)>=0xdc00 && this.text.charCodeAt(discard)<=0xdfff)discard++;
      this.text=this.text.slice(discard);this.offset+=discard;
    }
    this.lastData=Date.now();this.rotate(true);this.notify();
  }
  finish(result,error){
    // A human owns the keyboard, not the lifetime of the foreground job.
    // Keep its real outcome until handback, even if it exited in the meantime.
    if(this.state==='taken_over'){this.heldOutcome={result,error};return;}
    if(error){this.error=error;this.state=this.sent?'unknown':'not_sent';}
    else {this.final=result;this.state='completed';}
    this.rotate();this.notify();
  }
  pauseForOwner(){
    if(this.state!=='running')return;
    this.ownerTyped=false;
    this.state='taken_over';
    this.rotate();this.notify();
  }
  resumeFromOwner(){
    if(this.state!=='taken_over')return;
    this.state='running';
    if(this.ownerTyped){
      this.draft='';
      this.promptStart=this.end;
    }
    if(this.heldOutcome){
      const {result,error}=this.heldOutcome;
      this.heldOutcome=null;
      this.finish(result,error);
      return;
    }
    // Never combine the old reply, decoder or UI prompt with human input.
    this.roundStart=this.end;
    this.decoder=new TextDecoderStream();this.replyEcho=undefined;
    this.rotate();this.notify();
  }
  get activity(){
    if(this.state==='taken_over')return 'human_control';
    if(this.state==='not_sent' || this.state==='unknown')return 'unknown';
    if(this.state==='completed')return this.final?.shellReady?'shell_changed':'completed';
    if(this.exiting || !this.started)return 'running';
    if(this.dispatch==='vrp')return this.devicePrompt==='password'?'authentication_prompt':this.devicePrompt?'possible_input':'running';
    if(privatePrompt.test(this.lastLine))return 'authentication_prompt';
    if(question.test(this.lastLine))return 'possible_input';
    return 'running';
  }
  get canReply(){
    return this.mode==='isolated' && this.state==='running' && this.started && !this.exiting && !!this.inputPath && !this.inputDisabled && !this.writing && !privatePrompt.test(this.lastLine);
  }
  get inputUnavailableReason(){
    if(this.state==='taken_over')return '人工接管中。交还后用原 runId 查询 env_terminal_state，按新状态继续，勿重发命令';
    if(this.state!=='running' || !this.started || this.exiting)return undefined;
    if(this.dispatch==='vrp')return '华为 VRP 只允许操作者在共享终端接管输入。';
    if(privatePrompt.test(this.lastLine))return '请在共享终端完成私密输入';
    if(this.mode==='native')return '原生任务不支持逐行应答。仅在 canKeyboard 为真时使用 inputs，否则请在共享终端接手。';
    if(!this.inputPath)return '当前身份的远端辅助输入通道不可用，仅支持查看输出';
    if(this.inputDisabled)return '本次任务已停止接收模型输入，请查看共享终端';
  }
  checkInput(token){
    if(!this.canReply || typeof token!=='string' || token!==this.token)
      throw new Error('任务、提示或输入权限已变化。请读取当前任务状态，本次输入未发送');
  }
  nextDraft(answer){
    if(answer.key==='Backspace')return [...this.draft].slice(0,-1).join('');
    const next=this.draft+(answer.text??(answer.key==='Space'?' ':''));
    if(Buffer.byteLength(next)>1023)throw new Error('单行输入累计超过 1023 字节');
    return next;
  }
  isFormAnswer(line,answer){
    // Numeric fields, a displayed yes/no choice, or an explicitly displayed
    // default are ordinary form data. Free-form instruction text is shown to the owner.
    if(/^[0-9]{1,12}$/.test(line))return true;
    // Ordinary bounded word choices explicitly printed in [red/blue] form.
    // A lone command-like line does not create an open-ended input permission.
    for(const match of this.lastLine.matchAll(/\[([\p{L}\p{N}_-]{1,24}(?:[|/][\p{L}\p{N}_-]{1,24}){1,7})\]/gu)){
      if(match[1].split(/[|/]/).includes(line))return true;
    }
    if(!question.test(this.lastLine))return false;
    if(/^(?:y|n|yes|no)$/i.test(line) && /(?:y(?:es)?\s*\/\s*n(?:o)?|n(?:o)?\s*\/\s*y(?:es)?)/i.test(this.lastLine))return true;
    return !line && answer.enter && /\[[^\]\n]{1,32}\]\s*[:：?？]?\s*$/u.test(this.lastLine);
  }
  snapshot(reason,cursor,pageOnly=false){
    if(this.state==='not_sent')throw this.error || new Error('命令未发送');
    const from=cursor??Math.max(this.offset,this.end-pageLimit);
    if(from>this.end)throw new Error('输出游标超出本任务范围');
    let start=Math.max(from,this.offset);
    // Managed configuration is emitted in complete lines shorter than a page.
    // Align the default tail and resumable pages to the same row boundaries.
    if(this.configMetadata && start>this.offset && this.text[start-this.offset-1]!=='\n'){
      const boundary=this.text.indexOf('\n',start-this.offset);
      if(boundary>=0)start=this.offset+boundary+1;
    }
    const lowSurrogateAt=i=>i<this.end && this.text.charCodeAt(i-this.offset)>=0xdc00 && this.text.charCodeAt(i-this.offset)<=0xdfff;
    if(lowSurrogateAt(start))start--;
    let end=Math.min(this.end,start+pageLimit);
    if(this.configMetadata && end<this.end){
      const boundary=this.text.lastIndexOf('\n',end-this.offset-1);
      if(boundary>=start-this.offset)end=this.offset+boundary+1;
    }
    if(lowSurrogateAt(end))end--;
    const output=this.text.slice(start-this.offset,end-this.offset);
    return {...(this.final||{}),...(pageOnly && this.final?{stdout:output}:{}),
      mode:this.mode,dispatch:this.dispatch,activity:this.activity,lastOutputAt:this.lastData||null,
      ...this.configMetadata,
      ...(this.dispatch==='vrp'?{terminalType:'vrp',devicePrompt:this.devicePrompt??null,canKeyboard:false,commandExited:null}:
        {commandExited:this.state==='completed'?(this.final?.shellReady?false:true):this.state==='running'?false:null}),
      runId:this.id,status:this.state,reason,cursor:end,hasMore:end<this.end,output,lastLine:this.lastLine.slice(-2048),
      outputTruncated:from<start || (cursor===undefined && start>0) || (this.dispatch==='vrp' && !!this.final?.truncated),
      ...(this.manualOutputHidden?{manualOutputHidden:true,outputNotice:'已省略人工接管期间的输出，请勿沿用接管前的提示。'}:{}),
      exitCode:this.final?.exitCode??null,canInput:this.canReply,...(this.canReply?{inputToken:this.token}:{inputUnavailableReason:this.inputUnavailableReason}),
      ...(this.error&&this.sent?{message:this.error.message}:{})};
  }
  wait(settings,{from=0,query=false,signal}={}){
    const {ms,expect,cursor}=settings;
    if(cursor!==undefined && cursor>this.end)return Promise.reject(new Error('输出游标超出本任务范围'));
    // A caller may wait before dispatch. The response deadline starts only once
    // the command has passed the remote empty-line check and has been sent.
    return new Promise((resolve,reject)=>{
      let timer,deadline,scheduled=false,settled=false;
      const cleanup=()=>{settled=true;clearTimeout(timer);this.listeners.delete(wake);signal?.removeEventListener('abort',abort);};
      const abort=()=>{cleanup();reject(signal.reason || new Error('已取消本次等待'));};
      const finish=reason=>{cleanup();try{resolve(this.snapshot(reason,cursor,query || cursor!==undefined));}catch(e){reject(e);}};
      const check=()=>{
        if(settled)return;scheduled=false;clearTimeout(timer);
        if(signal?.aborted)return abort();
        if(!['starting','running'].includes(this.state))return finish(this.state);
        if(!this.sent)return;
        if(this.dispatch==='vrp' && this.devicePrompt)return finish('operator_required');
        const now=Date.now();
        deadline??=now+ms;
        const changed=this.end>from;
        const newText=changed?this.text.slice(Math.max(from-this.offset,0)):'';
        if(expect && !this.exiting && newText.includes(expect))return finish('expected_text');
        if(!expect && query && (changed || !ms))return finish('state');
        const quietLeft=this.lastData+quietMs-now;
        const quietCheck=this.dispatch!=='vrp' && !expect && !query && !this.exiting && !!newText.trim() && question.test(this.lastLine);
        if(quietCheck && quietLeft<=0)return finish('possible_prompt');
        if(now>=deadline)return finish('timeout');
        timer=setTimeout(check,Math.max(1,Math.min(deadline-now,quietCheck?quietLeft:Infinity)));
      };
      // Let exit markers in the same packet take priority over a string match.
      const wake=()=>{if(!scheduled){scheduled=true;queueMicrotask(check);}};
      this.listeners.add(wake);signal?.addEventListener('abort',abort,{once:true});check();
    });
  }
}
