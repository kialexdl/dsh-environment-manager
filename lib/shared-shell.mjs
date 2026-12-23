import {randomBytes,randomInt} from 'node:crypto';
import {stripVTControlCharacters} from 'node:util';

const quoteShell = value => "'"+value.replaceAll("'", "'\\''")+"'";
const promptError = (code,message) => Object.assign(new Error(message),{code});
const outputLimit = 256 * 1024;
// Older Bash versions cannot resolve long bind -x sequences. Negotiate at
// each primary prompt so an existing administrator hook can keep its key.
const checkKey = '\x18\x1d'; // Ctrl+X Ctrl+]
const legacyCheckKey = '\x1b[137;9~';
export const MAX_SHARED_COMMAND_BYTES = 16 * 1024;
const bracketedPasteOff=Buffer.from('\x1b[?2004l\r');
const controls = /[\x00-\x09\x0b-\x1f\x7f-\x9f\u2028\u2029]/u;
function printableSource(source) {
  if (typeof source !== 'string' || !source.length || source.length > 4096 ||
      controls.test(source) || /[\p{Cf}\p{Cs}]/u.test(source)) return null;
  // A terminal needs a carriage return as well as a line feed to start column one.
  return source.replaceAll('\n','\r\n');
}
function checked(command) {
  if (typeof command !== 'string' || !command.trim() || Buffer.byteLength(command)>MAX_SHARED_COMMAND_BYTES || controls.test(command))
    throw new Error('命令包含终端控制字符或超过长度限制');
  return command;
}
function lineFor(command) {
  checked(command);
  // Multiple lines are one submitted readline entry, including comments and heredocs.
  // Sending multiple Returns can feed the rest into an editor or password prompt.
  if (!command.includes('\n')) return command;
  return "builtin eval $'" + command.replaceAll('\\','\\\\').replaceAll("'","\\'").replaceAll('\n','\\n') + "'";
}

// The remote Bash emits a private OSC at a primary prompt only. No guessing from
// '#', '$', echoed text, quiet periods, secondary prompts, editors or password output.
export class SharedShell {
  constructor({write, output, ordinary=false, onState=()=>{}}) {
    this.write=write;
    this.output=output;
    this.onState=onState;
    this.token=randomBytes(20).toString('hex');
    this.prefix=Buffer.from('\x1b]633;DSH;'+this.token+';');
    this.tail=Buffer.alloc(0);
    this.state=ordinary?'untracked':'starting';
    this.ordinary=ordinary;
    this.effectiveUser=null;
    this.uid=null;this.shellPid=null;
    this.calibrationStatus=randomInt(32,120);
    this.calibratingStatus=false;
    this.calibratedShells=new Set();
    this.needsReceipt=false;
    this.cwd=null;
    this.pending=null;
    this.inputEpoch=0;
    this.identityEpoch=0;
    this.private=false;
    this.manualControl=false;
    this.ownerEditing=false;this.atReadline=false;
    this.awaitRedraw=false;this.interruptTimer=null;this.frame=null;
    this.handoffPending=false;
    this.muteSetup=false;
    this.readyWaiters=new Set();
    this.handshakeStage='连接已建立，尚未收到命令行初始化标记';
    this.setupIssue=null;
    this.checkKey=checkKey;
  }
  get install() {
    const osc = text => "builtin printf '\\033]633;DSH;"+this.token+";"+text+"\\007' >&2";
    const emit=osc('%s%d;%s;%s;%s;%s')+' "${2-}" "$__dsh_s" "$EUID" "$(command -p id -un | command -p tr -d \'\\n\' | command -p base64 | command -p tr -d \'\\n\')" "$(builtin printf \'%s\' "$PWD" | command -p base64 | command -p tr -d \'\\n\')" "$$"';
    // Readline may discard even nonprinting PS1 bytes when it horizontally
    // scrolls a long prompt. Emit the marker on the terminal from the final
    // expansion instead, after the site's own prompt expansions have run.
    const suffix="\\[$(__dsh_shared_mark)\\]";
    // Bash restores the foreground command status after running its prompt
    // commands. Capture it at the very first expansion, before evaluating any
    // of the site's own PS1 substitutions. Write frames to the PTY, outside
    // Readline's display string, so even a clipped prompt works.
    const statusPrefix='\\[$(__dsh_shared_prompt "$?" "site;" >&2)\\]';
    const redraw="[[ ${PS1-} == *'"+suffix+"'* ]] || PS1+='"+suffix+"'";
    // The scalar uses real line breaks. Joining site hooks with ";" produces
    // invalid ";;" or hides the final hook after a trailing shell comment.
    const scalar="PROMPT_COMMAND=$'__dsh_shared_prompt\\n'\"${PROMPT_COMMAND-}\"$'\\n__dsh_shared_redraw'";
    const arrays='[[ ${BASH_VERSINFO[0]} -gt 5 || ( ${BASH_VERSINFO[0]} -eq 5 && ${BASH_VERSINFO[1]} -ge 1 ) ]] && [[ $(builtin declare -p PROMPT_COMMAND 2>/dev/null) =~ ^declare\\ -[^[:space:]]*a ]]';
    const readonly='__dsh_ro() { local attr; attr=$(builtin declare -p "$1" 2>/dev/null) || return 1; attr=${attr#declare -}; [[ ${attr%% *} == *r* ]]; }';
    // Readline key bindings may change at any prompt. Check paste capability
    // together with the empty buffer before sending a multiline block.
    const check="__dsh_shared_check() { local empty=0; if [[ ${READLINE_LINE+x} && -z ${READLINE_LINE-} ]]; then "+
      "empty=1; builtin set +H; if [[ $(builtin bind -v 2>/dev/null; builtin bind -p 2>/dev/null) == *'set enable-bracketed-paste on'*'\"\\e[200~\": bracketed-paste-begin'* ]]; then empty=2; fi; fi; "+
      osc('check;%d')+' "$empty"; }';
    // A site hook may switch between Emacs and vi after .bashrc. Only the
    // insertion maps may authorize text. In vi command mode an empty buffer
    // does not mean that the next characters would be inserted.
    const bind='__dsh_bind_check() { [[ -o emacs || -o vi ]] && '+
      ['emacs-standard','vi-insert'].map(map=>"builtin bind -m "+map+" -x '\"\\C-x\\C-]\":__dsh_shared_check'").join(' && ')+'; }';
    const before="if ! __dsh_ro PS0; then __dsh_pre=$'\\e]633;DSH;"+this.token+";start\\a'; [[ ${PS0-} == *\"$__dsh_pre\"* ]] || PS0=\"${PS0-}$__dsh_pre\"; unset __dsh_pre; fi";
    // A site hook may replace PS1 at every prompt. A read-only PS1 can
    // instead be followed by a marker from the last PROMPT_COMMAND hook.
    // If the site owns PROMPT_COMMAND, use Bash's separate PS1 expansion
    // without changing the site's hook, shell history, or submitted command.
    const setup=[
      osc('setup;install'), readonly, check, bind,
      '__dsh_shared_prompt() { local __dsh_s=${1-$?}; '+emit+'; return "$__dsh_s"; }',
      '__dsh_shared_mark() { if [[ -o emacs || -o vi ]]; then '+osc('readline;short')+'; else '+osc('readline;disabled')+'; fi; }',
      '__dsh_shared_receipt() { '+osc('result;%s;%d')+' "$1" "$2"; return "$2"; }',
      '__dsh_shared_redraw() { local __dsh_s=$?; __dsh_bind_check || :; if __dsh_ro PS1 || ! builtin shopt -q promptvars; then __dsh_shared_mark; else '+redraw+'; fi; return "$__dsh_s"; }',
      '__dsh_setup() { if [[ $- != *i* ]]; then '+osc('fail;not-interactive')+'; return 1; fi; '+
        'if ! __dsh_bind_check; then '+osc('fail;no-readline')+'; return 1; fi; '+
        'if ! command -p -v id >/dev/null || ! command -p -v tr >/dev/null || ! command -p -v base64 >/dev/null; then '+osc('fail;utilities')+'; return 1; fi; '+
        before+'; if __dsh_ro PROMPT_COMMAND; then '+
        'if __dsh_ro PS1 || ! builtin shopt -q promptvars; then '+osc('fail;no-prompt-hook')+'; return 1; fi; '+
        '[[ ${PS1-} == *\''+statusPrefix+'\'* ]] || PS1=\''+statusPrefix+'\'"${PS1-}"; '+redraw+'; '+osc('setup;site-hook')+'; '+
        'if [[ $- == *e* ]]; then return 0; fi; return '+this.calibrationStatus+'; '+
        'elif [[ ${PROMPT_COMMAND[*]-} != *"__dsh_shared_prompt"* ]]; then '+
        'if '+arrays+'; then PROMPT_COMMAND=(__dsh_shared_prompt "${PROMPT_COMMAND[@]}" __dsh_shared_redraw); else '+scalar+'; fi; fi; '+osc('setup;installed')+'; }',
      // Bash can check errexit even in an interactive login. An AND list
      // retains the nonzero calibration status without aborting the shell.
      '__dsh_setup && :'
    ].join('; ');
    return setup;
  }
  // Check the shell chosen by su before starting any additional helper.
  startupGuard(root) {
    const ids=root?'$UID == 0 && $EUID == 0':'$UID == "$EUID" && $EUID != 0';
    return '[[ ${BASH_VERSION-} && '+ids+' && /proc/$$/exe -ef /bin/bash ]] && ! builtin shopt -q restricted_shell || exit 125';
  }
  userStartup() {
    const init='exec 3<&-; if [[ -r ~/.bashrc ]]; then builtin source ~/.bashrc; fi; '+this.install;
    return this.startupGuard(false)+'; exec /bin/bash --rcfile /dev/fd/3 -i 3<<<'+quoteShell(init);
  }
  rootStartup(login) {
    // su selected the account's shell and enforced its own PAM policy. Only
    // a real, unrestricted system Bash with both root IDs may continue here.
    const requireRoot=this.startupGuard(true);
    if(!login){
      // Bash still runs its compiled-in system bashrc. Replace just the
      // user rcfile, source the real file, then instrument the same shell.
      const init='exec 3<&-; if [[ -r ~/.bashrc ]]; then builtin source ~/.bashrc; fi; '+this.install;
      return requireRoot+'; exec /bin/bash --rcfile /dev/fd/3 -i 3<<<'+quoteShell(init);
    }
    // --rcfile is ignored in login mode. Run Bash's normal login files, in
    // order, in a real interactive login Bash, before its first command read.
    const profiles='if [[ -r /etc/profile ]]; then builtin source /etc/profile; fi; '+
      'if [[ -r ~/.bash_profile ]]; then builtin source ~/.bash_profile; elif [[ -r ~/.bash_login ]]; then builtin source ~/.bash_login; elif [[ -r ~/.profile ]]; then builtin source ~/.profile; fi';
    const firstPrompt='for __dsh_first_hook in "${PROMPT_COMMAND[@]}"; do builtin eval -- "$__dsh_first_hook"; done; builtin unset -v __dsh_first_hook';
    const init='exec 3<&-; '+profiles+'; '+this.install+'; '+firstPrompt;
    // FD 3 is created by the authorized root process (not inherited from
    // sudo/the login user) and is closed as soon as the startup file opens.
    return requireRoot+"; PROMPT_COMMAND='unset PROMPT_COMMAND; builtin source /dev/fd/3' exec /bin/bash --noprofile --norc --login -i 3<<<"+quoteShell(init);
  }
  get startup() {
    const rc='DSH_'+this.token;
    const stage="builtin printf '\\033]633;DSH;"+this.token+";setup;profile\\007'";
    const init=stage+'\nif [[ -r ~/.bashrc ]]; then source ~/.bashrc; fi\n'+this.install;
    // Test the actual inherited fd, not just whether the directory exists.
    // In a chroot /dev/fd can be absent. Execute the startup script once from
    // the first Bash prompt in that case, with no persistent remote file.
    return ': DSH_MANAGED_PROMPT_V1='+this.token+'; __dsh_boot='+quoteShell(init)+"; __dsh_bash=bash; command -v bash >/dev/null 2>&1 || __dsh_bash=/bin/bash; "+
      'if [ -r /dev/fd/3 ]; then exec "$__dsh_bash" --rcfile /dev/fd/3 -i; '+
      'else PROMPT_COMMAND="unset PROMPT_COMMAND; $__dsh_boot && { if ! __dsh_ro PROMPT_COMMAND; then __dsh_shared_prompt; __dsh_shared_redraw; fi; }" exec "$__dsh_bash" --norc -i; fi 3<<'+rc+'\n$__dsh_boot\n'+rc;
  }
  snapshot() {
    return {terminalState:this.state,effectiveUser:this.effectiveUser,effectiveUid:this.uid,shellPid:this.shellPid,
      ...(this.setupIssue?{promptIssue:this.setupIssue.message}:{}),
      cwd:this.cwd,identityEpoch:this.identityEpoch,inputEpoch:this.inputEpoch};
  }
  send(op,bytes) { return this.write(op,{data:Buffer.from(bytes).toString('base64')}); }
  consume(bytes) {
    let data=this.tail.length?Buffer.concat([this.tail,bytes]):bytes;
    this.tail=Buffer.alloc(0);
    while(data.length){
      const start=data.indexOf(this.prefix);
      if(start<0){
        let keep=Math.min(this.prefix.length-1,data.length);
        while(keep && !this.prefix.subarray(0,keep).equals(data.subarray(-keep)))keep--;
        this.visible(data.subarray(0,data.length-keep));
        if(keep)this.tail=Buffer.from(data.subarray(-keep));
        return;
      }
      this.visible(data.subarray(0,start));
      const end=data.indexOf(7,start+this.prefix.length);
      if(end<0 && data.length-start<24000){this.tail=Buffer.from(data.subarray(start));return;}
      if(end<0 || end-start>24000){this.visible(data.subarray(start,start+1));data=data.subarray(start+1);continue;}
      const fields=data.subarray(start+this.prefix.length,end).toString('ascii').split(';');
      const site=fields.length===6 && fields[0]==='site';
      if(site)fields.shift();
      if(fields.length===2 && fields[0]==='setup'){
        const stages={profile:'已进入 Bash，正在等待登录初始化脚本返回',install:'已进入提示符初始化',installed:'已安装提示符标记，正在等待第一个有效提示符','site-hook':'已保留只读站点钩子，尚未收到 PS1 展开标记；登录配置可能在每次显示前重写了主提示符'};
        if(Object.hasOwn(stages,fields[1]))this.handshakeStage=stages[fields[1]];
        if(fields[1]==='site-hook')this.calibratingStatus=true;
      }else if(fields.length===3 && fields[0]==='result'){
        const pending=this.pending;
        if(pending?.phase==='sent' && pending.receipt===fields[1] && /^\d{1,3}$/.test(fields[2]) && Number(fields[2])<=255){
          pending.exitCode=Number(fields[2]);
          if(pending.options.textRun)pending.options.textRun.exiting=true;
        }
      }else if(fields.length===2 && fields[0]==='fail'){
        const reasons={'not-bash':'当前命令行不是 Bash，请在本窗口进入交互式 Bash 后重试',
          'not-interactive':'当前 Bash 未启用交互模式','no-readline':'Bash 未启用交互式行编辑，无法核对当前输入行',
          'utilities':'远端系统命令路径中缺少 id、tr 或 base64',
          'no-prompt-hook':'登录配置锁定了 PROMPT_COMMAND，同时禁止修改或展开 PS1，无法自动核验当前命令行'};
        if(Object.hasOwn(reasons,fields[1])){
          this.setupIssue=promptError('SSH_PROMPT_UNSUPPORTED',reasons[fields[1]]);
          this.signalReady(this.setupIssue);
        }
      }else if(fields[0]==='readline' && (fields.length===1 ||
          (fields.length===2 && ['short','disabled'].includes(fields[1])))){
        this.readlineRedraw(fields[1]);
      }else if(fields.length===2 && fields[0]==='text' && this.pending?.phase==='sent' &&
          this.pending.options.textRun?.id===fields[1]){
        const req=this.pending;
        req.options.textRun.started=true;
        req.started=true;req.parts=[];req.size=0;
        this.flushCommandEcho(req,true);
      }else if(fields.length===1 && fields[0]==='switch-line'){
        this.finishSwitchEcho(true);
      }else if(fields.length===1 && fields[0]==='start'){
        this.finishSwitchEcho(true);
        this.atReadline=false;
        // Bash 4.4+ emits PS0 after Readline echo/redraw and before execution.
        // The shared UI retains the echo; command results contain program output.
        if(this.pending?.phase==='sent' && !this.pending.started){
          this.flushCommandEcho(this.pending,true);
          this.showMissingNativeEcho(this.pending);
          this.pending.parts=[];this.pending.size=0;this.pending.started=true;
          const run=this.pending.options.textRun;
          if(run?.mode==='native' && !this.pending.options.userShell)run.started=true;
        }
      }else if(fields.length===2 && fields[0]==='check' && ['0','1','2'].includes(fields[1])){
        this.checkedBuffer(fields[1]!=='0',fields[1]==='2');
      }else if(fields.length===5 && /^\d{1,12}$/.test(fields[4]) && /^\d{1,3}$/.test(fields[0]) && /^\d{1,12}$/.test(fields[1]) &&
          fields.slice(2,4).every(x=>/^[A-Za-z0-9+/]*={0,2}$/.test(x))){
        const [status,uid,user,dir]=fields;
        const name=Buffer.from(user,'base64').toString('utf8');
        const cwd=Buffer.from(dir,'base64').toString('utf8');
        if(name && !/[\x00-\x1f\x7f]/u.test(name) && cwd.startsWith('/'))this.frame=[Number(status),Number(uid),name,cwd,Number(fields[4]),site];
      }
      data=data.subarray(end+1);
    }
  }
  readlineRedraw(mode) {
    if(this.state==='closed')return;
    if(this.frame){
      const frame=this.frame;
      this.frame=null;
      this.checkKey=mode?checkKey:legacyCheckKey;
      this.prompt(...frame,mode==='disabled');
    }
  }
  checkCancelledEdit(epoch,attempt=0) {
    // During Ctrl+C a terminal driver can flush input before Readline even
    // sees it, with no fresh prompt printed. Only query the previously
    // confirmed line editor, and only while the owner has provided no input.
    const delays=[35,125,350,900];
    clearTimeout(this.interruptTimer);
    if(attempt>=delays.length)return;
    this.interruptTimer=setTimeout(()=>{
      if(!this.awaitRedraw || this.inputEpoch!==epoch || this.private || this.state==='closed')return;
      this.send('input',this.checkKey).catch(()=>{});
      this.checkCancelledEdit(epoch,attempt+1);
    },delays[attempt]);
    this.interruptTimer.unref?.();
  }

  visible(bytes) {
    if(!bytes.length)return;
    if(this.switchEcho){
      this.switchEcho.parts.push(bytes);
      this.switchEcho.size+=bytes.length;
      if(this.switchEcho.size>65536)this.finishSwitchEcho(false);
      return;
    }
    if(this.muteSetup){
      // Keep the hidden submission's line break. Erasing the row instead
      // would also erase any legitimate output preceding the old prompt.
      if(this.setupLineBreakPending && bytes.includes(10)){
        this.setupLineBreakPending=false;
        this.output(Buffer.from('\r\n'),false);
      }
      return;
    }
    const pending=this.pending;
    if(pending?.phase==='checking'){
      // Bash writes this diagnostic when Readline dispatched a binding but
      // could not resolve its callback. Never treat diagnostic text as a
      // successful check, and do not send a second key into an unknown line.
      const prefix='bash_execute_unix_command:';
      const text=(pending.checkTail??'')+bytes.toString('latin1');
      if(text.includes(prefix)){
        this.failCheck(pending,'SSH_READLINE_KEYMAP','远端 Bash 无法找到输入行检查的按键映射，命令未发送。请在共享终端核对行编辑设置。若使用旧版就绪脚本，请更新脚本后重新连接。');
      }else pending.checkTail=text.slice(1-prefix.length);
    }
    if(pending?.echo && !this.private){
      const echo=pending.echo;
      echo.parts.push(bytes);echo.size+=bytes.length;
      if(echo.size>(pending.options.userShell?65536:Buffer.byteLength(pending.line)+1024))this.flushCommandEcho(pending);
    }else this.output(bytes,this.private || this.manualControl);
    if(pending?.phase!=='sent' || pending.exitCode!=null || this.private || this.frame)return;
    if(this.manualControl){
      if(pending.options.textRun)pending.options.textRun.manualOutputHidden=true;
      return;
    }
    pending.options.textRun?.output(bytes);
    const room=outputLimit-pending.size;
    if(room>0)pending.parts.push(Buffer.from(bytes.subarray(0,room)));
    pending.size+=bytes.length;
  }
  finishSwitchEcho(knownBoundary) {
    const echo=this.switchEcho;
    if(!echo)return;
    this.switchEcho=null;clearTimeout(echo.timer);
    const raw=Buffer.concat(echo.parts,echo.size);
    if(!knownBoundary){this.output(raw,true);return;}
    const start=raw.indexOf(echo.prefix);
    if(start>0)this.output(raw.subarray(0,start),true);
    this.output(Buffer.from(echo.label+'\r\n'),false);
    // Preserve terminal mode changes and any pre-execution diagnostics.
    // Authentication and remote startup both happen after switch-line.
    const mode=raw.lastIndexOf(bracketedPasteOff);
    if(mode>=0)this.output(raw.subarray(mode),true);
  }
  showMissingNativeEcho(request) {
    const {nativeLine,displayCommand}=request.options;
    if(!nativeLine || this.private || this.manualControl || displayCommand!==request.line)return;
    const label=printableSource(displayCommand);
    if(!label)return;
    // Native input streams straight to the viewer. At the start marker we can
    // check the already-collected echo without delaying it or matching output.
    const echo=stripVTControlCharacters(Buffer.concat(request.parts).toString()).replaceAll('\r','');
    if(echo.includes(displayCommand) || echo.includes(displayCommand.replaceAll('\n','^J')))return;
    const newline=echo.endsWith('\n')?'':'\r\n';
    this.output(Buffer.from(newline+'[对话命令] '+label+'\r\n'),false);
  }
  flushCommandEcho(request,beforeExecution=false) {
    const echo=request?.echo;
    if(!echo)return;
    request.echo=null;
    clearTimeout(echo.timer);
    const raw=Buffer.concat(echo.parts,echo.size);
    if(beforeExecution && request.options.userShell){
      // The generated startup line can span dozens of Readline redraws.
      this.output(Buffer.from(echo.label+'\r\n'),false);
      return;
    }
    if(beforeExecution){
      // PS0 has just arrived, so none of these bytes are the foreground
      // program's output. Only rewrite our complete, literal submission.
      const end=raw.subarray(-bracketedPasteOff.length).equals(bracketedPasteOff)
        ?raw.length-bracketedPasteOff.length:raw.length;
      const line=Buffer.from(request.line+'\r\n');
      const start=end-line.length;
      if(start>=0 && raw.subarray(start,end).equals(line)){
        this.output(Buffer.concat([raw.subarray(0,start),Buffer.from(echo.label+'\r\n'),raw.subarray(end)]),false);
        return;
      }
      // Readline may have wrapped or horizontally clipped its echo. Keep
      // everything the terminal displayed, then label the source separately.
      if(raw.length)this.output(raw,false);
      this.output(Buffer.from('\r\n[对话命令] '+echo.label+'\r\n'),false);
    }else if(raw.length)this.output(raw,false);
  }
  prompt(status,uid,user,cwd,pid,site,disabled=false) {
    if(this.state==='closed')return;
    if(site && this.calibratingStatus){
      if(status===this.calibrationStatus)this.calibratedShells.add(pid);
      else this.calibratedShells.delete(pid);
    }
    this.calibratingStatus=false;
    this.needsReceipt=site && !this.calibratedShells.has(pid);
    if(user!==this.effectiveUser || uid!==this.uid || this.shellPid!==pid)this.identityEpoch++;
    this.effectiveUser=user;this.uid=uid;this.cwd=cwd;this.shellPid=pid;
    this.muteSetup=false;clearTimeout(this.unmute);
    this.ownerEditing=false;this.atReadline=true;this.state=this.awaitRedraw?'busy':'ready';
    if(this.private){
      this.private=false;
      this.write('switch.end',{}).catch(()=>{});
    }
    const pending=this.pending;
    this.flushCommandEcho(pending);
    if(pending?.phase==='checking'){
      if(pending.identity!==this.identityEpoch || pending.cwd!==cwd)this.orphan(new Error('终端提示符已变化，命令未发送'),pending);
      else this.state='busy'; // A redraw may precede the queued Readline reply.
    }
    if(pending?.phase==='sent'){
      this.pending=null;
      if(pending.options.textRun)pending.options.textRun.exiting=true;
      let stdout=stripVTControlCharacters(Buffer.concat(pending.parts).toString('utf8').replaceAll('\x1b[?2004l\r','')).replaceAll('\r\n','\n');
      // Return the foreground program's output, excluding its terminal echo.
      const newline=stdout.indexOf('\n');
      if(!pending.started && newline>=0 && stdout.slice(0,newline).trimEnd().endsWith(pending.line.trimEnd()))stdout=stdout.slice(newline+1);
      if(pending.returnTo && (pid!==pending.returnTo.shellPid || user!==pending.returnTo.effectiveUser || uid!==pending.returnTo.effectiveUid)){
        pending.finish(new Error('退出已经提交，尚未回到原登录命令行；不要重发'));
      }else if(pending.receipt && (pending.exitCode==null || pending.identity!==this.identityEpoch)){
        pending.finish(new Error('命令已提交，未收到该命令的退出状态，请在当前终端查看结果；不要自动重试'));
      }else{
        const run=pending.options.textRun;
        if(run && !run.started && pending.options.nativeLine){
          // Bash without PS0 can only provide a final result, not a trustworthy
          // streaming boundary. Never match a prompt against the input echo.
          run.started=true;
          run.output(Buffer.from(stdout));
        }
        pending.finish(null,{stdout,stderr:'',exitCode:pending.unverifiedStatus?null:(pending.exitCode??status),
          ...(pending.unverifiedStatus?{warning:'站点提示符无法可靠提供退出码，请核对实际输出'}:{}),
          effectiveUser:user,cwd,truncated:pending.size>outputLimit});
      }
    }
    this.setupIssue=disabled?promptError('SSH_PROMPT_UNSUPPORTED','当前 Bash 已关闭行编辑，无法核对输入行，命令未发送。请在共享终端恢复行编辑或重新连接。'):null;
    if(disabled){
      this.state='untracked';this.atReadline=false;
      if(pending?.phase==='checking')this.orphan(this.setupIssue,pending);
    }
    this.signalReady(this.setupIssue);
    this.onState(this.snapshot());
  }
  signalReady(error) {
    for(const finish of this.readyWaiters)finish(error);
  }
  async waitReady(ms=12000) {
    if(this.state==='closed')throw promptError('SSH_DISCONNECTED','终端已断开，请重新登录');
    if(this.setupIssue)throw this.setupIssue;
    if(this.effectiveUser!==null)return;
    return new Promise((resolve,reject)=>{
      const finish=error=>{
        clearTimeout(timer);this.readyWaiters.delete(finish);
        if(error)reject(error);else resolve();
      };
      const timer=setTimeout(()=>{
        const phase=this.frame?'已收到远端身份信息，尚未收到主提示符显示标记':this.handshakeStage;
        const next=this.ordinary?'请查看当前终端，返回空闲的 Bash 提示符后可以重试':'请在会话管理打开此共享终端查看登录提示';
        finish(promptError('SSH_PROMPT_TIMEOUT',phase+'。'+next));
      },ms);
      this.readyWaiters.add(finish);
    });
  }
  assertReady({verify,signal,expectedUser,identityEpoch,inputEpoch}={}) {
    signal?.throwIfAborted();
    if(this.setupIssue)throw this.setupIssue;
    if(typeof verify!=='function')throw new Error('缺少命令授权');
    verify();
    if(this.state!=='ready'||this.private||this.pending)throw new Error('共享终端正由操作者或前台程序使用，命令尚未发送');
    if(expectedUser!=null&&expectedUser!==this.effectiveUser || identityEpoch!=null&&identityEpoch!==this.identityEpoch ||
        inputEpoch!=null&&inputEpoch!==this.inputEpoch)throw new Error('共享终端账号或输入已经变化，需要重新确认命令');
  }
  run(command,options={}) {
    if(this.manualControl)throw new Error('人工接管中，请先交还 AI，命令尚未发送');
    const run=options.textRun;
    if(run?.mode==='native' && !options.userShell){
      checked(command);
      return this.dispatchLine(command,{...options,nativeLine:true,paste:command.includes('\n')},false);
    }
    let line=lineFor(command);
    if(run){
      // Emit the boundary during redirection expansion, after readline echo.
      // eval runs in this Bash, preserving cd, variables and shell builtins.
      const mark="builtin printf '\\033]633;DSH;"+this.token+";text;"+run.id+"\\007' >&2";
      if(options.userShell){
        const {prefix,launcher,user}=options.userShell;
        // -- terminates su options. Bash receives -c; su itself must not
        // detach into a new session. Emit the run boundary before the prefix.
        line=mark+'; '+prefix+launcher+'-- '+user+' --noprofile --norc -pc '+quoteShell(options.userShell.startup??this.userStartup());
        return this.dispatchLine(checked(line),options,false);
      }
      const redirection=run.inputPath
        ? '<"$('+mark+'; builtin printf %s '+quoteShell(run.inputPath)+')"'
        : '1>&"$('+mark+'; builtin printf 1)"';
      // Programs opening $SSH_TTY must address the same terminal they see on
      // stdin. The assignment is scoped to eval and never changes the login.
      const taskTty=run.inputPath?'SSH_TTY='+quoteShell(run.inputPath)+' ':'';
      line=taskTty+'builtin eval -- '+quoteShell(command)+' '+redirection;
    }
    return this.dispatchLine(line,options,false);
  }
  dispatchLine(line,options,switching) {
    this.assertReady(options);
    this.state='busy';
    return new Promise((resolve,reject)=>{
      const {signal}=options;
      const request={line,options,switching,phase:'checking',probes:0,size:0,parts:[],epoch:this.inputEpoch,identity:this.identityEpoch,cwd:this.cwd};
      if(options.returnTo){request.returnTo=options.returnTo;}
      if(this.needsReceipt && options.nativeLine && !request.returnTo)request.unverifiedStatus=true;
      if(this.needsReceipt && !options.nativeLine && !switching && !request.returnTo && !options.userShell){
        // This Bash could not demonstrate that its prompt preserves a known
        // nonzero status. Report the approved operation's own result in the
        // same shell before the site hook runs; never substitute prompt zero.
        request.receipt=randomBytes(12).toString('hex');
        request.line='builtin eval '+quoteShell(line)+'; __dsh_shared_receipt '+request.receipt+' "$?"';
      }
      const abort=()=>this.orphan(request.phase==='checking'
        ?new Error('操作已取消，命令未发送')
        :new Error('已取消等待，命令可能已经发送，请勿自动重试'),request);
      const timer=setTimeout(()=>{
        if(request.phase==='checking')
          this.failCheck(request,'SSH_READLINE_TIMEOUT','远端 Bash 未回应输入行检查，命令未发送。请在共享终端检查行编辑设置和未提交的输入，恢复主提示符后再试。');
        else this.orphan(new Error('尚未返回共享终端提示符，命令可能仍在运行，请勿自动重试'),request);
      },options.timeoutMs??30000);
      timer.unref?.();
      request.detachWait=()=>{clearTimeout(timer);signal?.removeEventListener('abort',abort);};
      request.finish=(error,result)=>{
        request.detachWait();
        if(error)reject(error);else resolve(result);
      };
      this.pending=request;
      signal?.addEventListener('abort',abort,{once:true});
      try{
        signal?.throwIfAborted();options.verify();
        // Readline answers only at a primary, integrated prompt. A partial
        // input line already buffered on the remote side must remain untouched.
        this.probeLine(request);
      }catch(error){this.orphan(error,request);}
    });
  }
  failCheck(request,code,message) {
    if(request!==this.pending || request.phase!=='checking')return;
    // Replies have no request ID. A late answer cannot authorize the next
    // command. Wait for a fresh integrated prompt, leaving the line intact.
    this.setupIssue=promptError(code,message);
    this.state='untracked';this.atReadline=false;
    this.orphan(this.setupIssue,request);
    this.onState(this.snapshot());
  }
  probeLine(request) {
    request.probes++;
    Promise.resolve(this.send('input',this.checkKey)).catch(error=>this.orphan(error,request));
  }
  checkedBuffer(empty,pasteSupported=false) {
    if(this.awaitRedraw && !this.pending && !this.private && this.state!=='closed'){
      clearTimeout(this.interruptTimer);this.awaitRedraw=false;
      this.ownerEditing=!empty;this.atReadline=true;this.state=empty?'ready':'editing';
      this.onState(this.snapshot());
      return;
    }
    const request=this.pending;
    if(request?.phase!=='checking')return;
    const {options}=request;
    if(!empty){this.state='editing';this.orphan(new Error('操作者有尚未提交的输入，命令未发送'),request);return;}
    try{
      options.signal?.throwIfAborted();options.verify();
      if(this.inputEpoch!==request.epoch || this.private || this.state!=='busy' ||
          options.expectedUser!=null && options.expectedUser!==this.effectiveUser ||
          options.identityEpoch!=null && options.identityEpoch!==this.identityEpoch)
        throw new Error('共享终端状态已变化，命令未发送');
      if(options.paste && !pasteSupported)
        throw new Error('当前 Readline 未启用括号粘贴，未发送多行脚本。请启用括号粘贴或显式使用 isolated 模式');
      this.inputEpoch++;
      request.phase='sent';this.atReadline=false;
      if(request.switching){
        this.private=true;this.state='private';this.ownerEditing=false;this.handoffPending=false;
        this.pending=null;
        if(options.displayCommand){
          const timer=setTimeout(()=>this.finishSwitchEcho(false),2000);timer.unref?.();
          this.switchEcho={label:options.displayCommand,prefix:Buffer.from(request.line.slice(0,32)),parts:[],size:0,timer};
        }
        Promise.resolve(this.send('switch.begin',request.line+'\r')).then(()=>request.finish(null,{}),error=>request.finish(error));
      }else{
        const label=options.displayCommand!==request.line ? printableSource(options.displayCommand) : null;
        if(label){
          // A site may disable PS0. Limit both buffering and display latency.
          const timer=setTimeout(()=>this.flushCommandEcho(request),options.userShell?2000:100);
          timer.unref?.();
          request.echo={label,parts:[],size:0,timer};
        }
        if(options.textRun)request.detachWait();
        const payload=options.paste?'\x1b[200~'+request.line+'\x1b[201~':request.line;
        const sent=this.send('input',payload+'\r');
        options.textRun?.submitted();
        Promise.resolve(sent).then(options.onCommandWritten,error=>this.orphan(error,request));
      }
    }catch(error){this.orphan(error,request);}
  }
  orphan(error,request=this.pending) {
    if(!request || request!==this.pending)return;
    this.flushCommandEcho(request);
    this.pending=null;
    if(request.phase==='checking' && this.state==='busy')this.state='ready';
    request.finish(error);
  }
  takeControl() {
    if(this.manualControl)return;
    this.manualControl=true;
    this.inputEpoch++;
    if(this.pending?.phase==='checking')this.orphan(new Error('人工接管中，命令未发送'));
    // Keep the completion boundary, even if the operator interrupts the job.
    this.flushCommandEcho(this.pending);
    this.pending?.options.textRun?.pauseForOwner();
  }
  releaseControl() {
    if(this.state==='editing' || this.awaitRedraw)
      throw new Error('命令行还有未提交的输入。请先处理该行，或按 Ctrl+C 取消输入，等提示符恢复后再交还 AI');
    this.manualControl=false;
    this.inputEpoch++;
  }
  claimOwnerInput(interrupt=false) {
    clearTimeout(this.interruptTimer);this.awaitRedraw=false;
    this.inputEpoch++;
    if(this.pending?.phase==='checking')this.orphan(new Error('操作者正在输入，命令未发送'));
    if(this.manualControl){
      const run=this.pending?.options.textRun;
      if(run)run.ownerTyped=true;
      return;
    }
    if(this.pending && !interrupt) {
      this.private=true;
      this.orphan(new Error('操作者已接管前台输入，本次命令结果请查看终端'));
    }
  }
  owner(data) {
    if(this.state==='closed')throw new Error('终端已断开');
    const bytes=Buffer.from(data,'base64');
    if(!bytes.length)return {};
    const interrupt=bytes.length===1 && bytes[0]===3;
    this.claimOwnerInput(interrupt);
    if(!this.private && this.ordinary && this.effectiveUser===null){
      this.ownerEditing=!interrupt && ![10,13].includes(bytes.at(-1));
      this.state=this.ownerEditing?'editing':'untracked';
    }else if(!this.private && !this.pending) {
      // Readline may redraw after Ctrl+C without running PROMPT_COMMAND. The
      // empty-buffer RPC is still required before any subsequent command.
      if(interrupt && this.ownerEditing && this.atReadline)this.awaitRedraw=true;
      if(bytes.includes(10) || bytes.includes(13))this.atReadline=false;
      this.ownerEditing=(this.atReadline || !this.manualControl) && !interrupt && ![10,13].includes(bytes.at(-1));
      this.state=this.ownerEditing?'editing':'busy';
    }
    const epoch=this.inputEpoch;
    const written=this.write('input',{data});
    if(this.awaitRedraw)Promise.resolve(written).then(()=>{
      if(this.awaitRedraw && epoch===this.inputEpoch)this.checkCancelledEdit(epoch);
    },()=>{});
    return written;
  }
  async prepareOrdinarySwitch(timeoutMs) {
    if(!this.ordinary || this.effectiveUser!==null)return;
    if(this.state!=='untracked' || this.ownerEditing)throw new Error('请先返回普通登录账号的空闲提示符');
    this.private=true;this.state='starting';this.inputEpoch++;
    try{
      await this.installAtConfirmedPrompt();
      await this.waitReady(timeoutMs);
    }catch(error){
      if(this.state!=='closed' && this.effectiveUser===null){
        // Startup sent only the integration bootstrap. Never resend a switch.
        // Let the owner read and use the existing login even on unsupported shells.
        this.state='untracked';this.private=false;this.muteSetup=false;clearTimeout(this.unmute);
        this.frame=null;this.tail=Buffer.alloc(0);this.ownerEditing=false;
        this.onState(this.snapshot());
      }
      throw error;
    }
  }
  // Only a human may affirm that this ordinary terminal is at an empty prompt.
  // Keep this path raw: the site's prompt variables and login shell are untouched.
  beginAtOwnerPrompt(command) {
    checked(command);
    if(!this.ordinary || this.effectiveUser!==null || this.state!=='untracked' ||
        this.ownerEditing || this.private || command.includes('\n'))throw new Error('请在原终端返回空闲提示符后重新确认');
    this.private=true;this.state='private';this.inputEpoch++;
    return this.send('switch.begin',command+'\r');
  }
  resumeOrdinary() {
    if(!this.ordinary || this.effectiveUser!==null)return;
    this.private=false;this.state='untracked';this.ownerEditing=false;
  }
  beginSwitch(command,expectedUser,{verify=()=>{},displayCommand}={}) {
    checked(command);
    if(command.includes('\n'))throw new Error('切换命令必须为一行');
    // This substitution prints only to the terminal, immediately after
    // Bash accepted the generated line and before su/sudo starts. The
    // authenticated program argument stays byte-identical, even without PS0.
    const boundary=displayCommand?"$(builtin printf '\\033]633;DSH;"+this.token+";switch-line\\007' >&2)":'';
    return this.dispatchLine(command+boundary,{verify,displayCommand},true);
  }
  installAtConfirmedPrompt() {
    if(!this.private || this.handoffPending)throw new Error('当前没有待核验的账号切换');
    this.handoffPending=true;this.muteSetup=true;
    this.setupLineBreakPending=true;
    clearTimeout(this.unmute);
    this.unmute=setTimeout(()=>{this.muteSetup=false;},1800);this.unmute.unref?.();
    this.setupIssue=null;this.frame=null;
    this.handshakeStage='安装请求已发送，尚未收到远端 Bash 的响应';
    const unsupported="command printf '\\033]633;DSH;"+this.token+";fail;not-bash\\007'";
    const line='if [ -n "${BASH_VERSION-}" ]; then eval '+quoteShell(this.install)+' && :; else '+unsupported+'; fi';
    const verify=this.send('input',line+'\r');
    return Promise.resolve(verify).finally(()=>{this.handoffPending=false;});
  }
  close() {
    this.state='closed';this.finishSwitchEcho(false);clearTimeout(this.unmute);clearTimeout(this.interruptTimer);
    this.orphan(new Error('共享终端已断开，已发送命令结果未知，请勿自动重试'));
    this.signalReady(promptError('SSH_DISCONNECTED','终端在完成命令行初始化前断开，请重新登录'));
    this.tail=Buffer.alloc(0);
  }
}
