import {randomBytes} from 'node:crypto';
import {keyboardAnswer} from './keyboard.mjs';

export const keyboardNotice='键盘输入可修改文件或在程序中执行命令，命令黑白名单无法逐条检查。允许或禁止本连接仅对本对话当前节点和账号生效，断开连接或切换账号后失效。';

// Keyboard decisions live only on a verified connection, never in node grants.
export function keyboardAccess(row){
  const grant=row?.keyboardGrant;
  if(!grant || row.state!=='open' || row.sharedShell.identityEpoch!==grant.epoch ||
     row.sharedShell.effectiveUser!==grant.user)return 'ask';
  return grant.access;
}

export function resetKeyboard(row){
  if(!row)return;
  row.keyboardGrant=null;
  row.keyboardRevision=(row.keyboardRevision??0)+1;
  if(row.textRun){
    row.textRun.rotate();
    row.textRun.notify();
  }
}

function eligible(row,run){
  const shell=row.sharedShell;
  return row.state==='open' && row.textRun===run && run.state==='running' && run.started &&
    !run.exiting && !run.inputDisabled && !run.writing && run.activity!=='authentication_prompt' &&
    shell?.pending?.options.textRun===run && !shell.private && !shell.manualControl && shell.shellPid && shell.state==='busy' &&
    shell.identityEpoch===run.owner.identityEpoch && shell.effectiveUser===run.owner.expectedUser &&
    run.dispatch!=='managed-user' && (run.mode==='native' || row.inputRun===run);
}

const destination=(row,run)=>({mode:run.mode,shellPid:row.sharedShell.shellPid,uid:row.sharedShell.uid});
const unavailable='当前无法核实前台任务或输入通道，请在共享终端核对。';
const changed='前台任务、输入凭据或授权已变化。请查询当前状态，本次按键未发送。';

// Match guidance to the observed capabilities. Do not infer an answer from
// the program name, repeat an operation, or copy a credential into a hint.
export function guideInteraction(result){
  const next=nextStep(result);
  return next?{...result,nextStep:next}:result;
}

function nextStep(r){
  if(r.status==='taken_over')return '等待操作者交还。之后用原 runId 调用 env_terminal_state 取最新状态和输入凭据。';
  if(r.status==='unknown')return '执行结果未知。请核对原终端，勿重发命令。';
  if(r.terminalType==='vrp'){
    if(r.devicePrompt)return '设备正在等待人工操作。请在共享终端接管，处理完毕并看到提示符后交还。勿提交密码或代答。';
    if(r.hasMore)return '用原 runId 和 cursor 调用 env_terminal_state 续读。';
    if(r.status==='running')return '用原 runId 调用 env_terminal_state 续查，勿重发。';
    if(r.status==='completed' && r.rawConfiguration)return '当前配置为未脱敏原文。核对错误提示和截断标记，只总结排障所需信息，避免在回复中复述凭据和密文。';
    if(r.status==='completed' && r.redacted)return '配置已脱敏，敏感或无法识别的行已隐藏。不能从缺失行推断设备未配置该功能。请核对错误提示和截断标记。';
    if(r.status==='completed')return '已返回设备提示符。请结合原始输出和错误提示判断结果，设备不提供退出码。';
    return;
  }
  if(r.shellReady)return '账号已切换。核对 session.effectiveUser，沿用原 hostId、identityId 调用 env_run 执行下一条命令。';
  if(r.hasMore)return '还有未读输出。用原 runId 和本次 cursor 调用 env_terminal_state 续读，确认最新提示后再操作。';
  if(r.status!=='running')return;
  if(r.activity==='authentication_prompt')return '疑似认证提示，请操作者在共享终端接管并完成认证。交还后用 env_terminal_state 查原任务，勿提交密码。';
  if(r.dispatch==='managed-user')return '正在切换账号。用 env_terminal_state 续查。确认 shellReady=true 和目标账号后再用 env_run，勿向切换任务发按键。';
  if(r.foregroundShell)return '尚未确认嵌套命令行已就绪，请操作者在共享终端核对，勿重发。以后需要持续切换普通账号时，可用 env_run 单独提交 su -s /bin/bash 用户名。';
  const wait='用原 runId、cursor 调用 env_terminal_state 续看，勿重复 env_run。';
  if(r.keyboardAccess==='denied' && !r.canInput)return '键盘权限已被禁止。请操作者在共享终端接管或调整授权。'+wait;
  if(!r.canInput && !r.canKeyboard){
    const line=r.mode==='native' && r.activity==='possible_input'?'以后若需逐行应答，在首次启动时选 mode="isolated"。':'';
    return '目前不可输入。'+wait+'若程序仍在等待输入，请操作者接管。'+line;
  }
  const input=r.canInput?'逐行应答用 text 和 enter=true'+(r.canKeyboard?'，按键用 inputs，二选一':''):
    r.interruptOnly?'仅在确需中断时单独发送 inputs=[{"key":"Ctrl+C"}]':
    '按键或文字用 inputs 数组，每项仅含 key 或 text，回车用 {"key":"Enter"} 放在末尾';
  return '需输入时用 env_interact，沿用 hostId、identityId 和最新 runId、inputToken。'+input+'。否则'+wait;
}

// A local snapshot cannot confirm echo or which process owns the PTY.
export async function inputState(row,run,result,cursor,pageOnly=false){
  result.canKeyboard=false;
  if(row.terminalType==='vrp')return result;
  if(result.status!=='running')return result;
  const access=keyboardAccess(row);
  result.keyboardAccess=access;
  const epoch=row.sharedShell.inputEpoch;
  const version=run.inputVersion;
  const active=eligible(row,run) && access!=='denied';
  const call=(action,data)=>row.worker.call('run.input',{action,runId:run.id,data}).catch(()=>null);
  const info=active?await call('keyboardState',destination(row,run)):null;
  const echo=run.canReply && (typeof info?.echo==='boolean'?info.echo:await call('state')===true);
  if(run.state!=='running')return {...run.snapshot(run.state,cursor,pageOnly),canKeyboard:false};
  result.keyboardAccess=keyboardAccess(row);
  const same=epoch===row.sharedShell.inputEpoch && version===run.inputVersion && row.textRun===run;
  const allowed=active && same && eligible(row,run) && keyboardAccess(row)!=='denied';
  if(!echo || !run.canReply || !same || result.inputToken!==run.token){
    if(result.canInput)result.inputUnavailableReason=!echo?'远端未确认输入回显，逐行应答不可用。':'提示或输入权限已变化，请重新查询。';
    result.canInput=false;
    delete result.inputToken;
  }
  if(same)run.replyEcho=echo;
  if(!allowed || typeof info?.proof!=='string' || !/^[0-9a-f]{32}$/.test(info.proof)){
    if(same && run.keyboard){run.keyboard=null;run.notify();}
    result.keyboardUnavailableReason=result.keyboardAccess==='denied'?'操作者已禁止当前连接的键盘输入。':
      run.activity==='authentication_prompt'?'私密输入请在共享终端处理。':info?.reason || unavailable;
    return result;
  }
  result.foreground={pid:info.pid,program:info.program??null};
  const previous=run.keyboard;
  if(!previous || previous.proof!==info.proof || (result.canInput && previous.token!==run.token)){
    run.keyboard={proof:info.proof,epoch,program:info.program,token:result.canInput?run.token:randomBytes(16).toString('hex'),
      interruptOnly:!!info.interruptOnly,allowRedraw:!result.canInput && (!info.canonical || info.interruptOnly)};
  }
  result.canKeyboard=true;
  result.inputToken=run.keyboard.token;
  result.interruptOnly=!!info.interruptOnly;
  if(info.interruptOnly)result.keyboardHint=info.reason || '仅允许单独发送中断键 Ctrl+C';
  return result;
}

// Both the host browser and the owner panel use this exact pending request.
export function keyboardDecision(row,id,action,decision){
  const pending=row?.keyboardPending;
  if(!action.keyboard || action.kind!=='terminal_reply' || pending?.id!==id ||
     row.textRun?.id!==action.runId || row.id!==action.terminalId ||
     !pending.ticket || row.textRun.keyboard!==pending.ticket || !eligible(row,row.textRun))
    throw new Error('键盘申请已失效');
  if(decision.keyboard==='session' && decision.allow===true && action.allowSessionKeyboard===true)return pending;
  if(decision.keyboard==='deny' && decision.allow===false)return pending;
  throw new Error('该请求不支持所选键盘授权');
}

function saveAccess(service,row,access){
  row.keyboardGrant={epoch:row.sharedShell.identityEpoch,user:row.sharedShell.effectiveUser,access};
  service.record(access==='allowed'?'允许当前连接键盘输入':'禁止当前连接键盘输入',
    {chatId:row.chatId,hostId:row.hostId,identityId:row.identityId,terminalId:row.id,user:row.sharedShell.effectiveUser});
}

async function requestKeyboard(service,context,t,row,run,ticket,answer,policy,risk){
  // Keep the pending preview in memory. Do not store raw keyboard bytes,
  // terminal text or a reusable input credential in the approval database.
  const action={kind:'terminal_reply',keyboard:true,command:run.owner.command,
    ...(ticket.program?{program:ticket.program}:{}),
    expectedUser:run.owner.expectedUser,terminalId:row.id,runId:run.id,
    allowSessionKeyboard:!policy.required && (!risk || risk.level==='low'),
    ...(policy.required?{approvalReason:policy.reason}:{}),
    ...(risk?{riskReview:risk}:{})};
  const request=service.grants.request(context.chatId,t,action);
  if(request.status!=='pending' || !request.created)throw new Error(request.reason || '当前账号已有待处理审批，未发送按键');
  const pending={id:request.id,ticket,prompt:run.lastLine.slice(-240),replyLabel:answer.label};
  row.keyboardPending=pending;
  const cancel=()=>{
    if(!service.closed && (run.keyboard!==ticket || !eligible(row,run)))service.grants.cancel(request.id,context.chatId);
  };
  run.listeners.add(cancel);
  try{
    await service.waitForDecision(context,t,action,request);
    return pending.choice;
  }catch(error){
    if(run.keyboard===ticket && eligible(row,run)){
      if(pending.choice==='deny' && !service.closed)saveAccess(service,row,'denied');
      run.rotate();
    }
    throw error;
  }finally{
    run.listeners.delete(cancel);
    if(row.keyboardPending===pending)row.keyboardPending=null;
  }
}

export function keyboardPreview(row,id,action){
  if(!action.keyboard)return action;
  const pending=row?.keyboardPending;
  if(!pending || pending.id!==id)return {...action,prompt:'',replyLabel:'原键盘申请已失效',allowSessionKeyboard:false};
  return {...action,prompt:pending.prompt,replyLabel:pending.replyLabel};
}

function keyboardPolicy(service,t,run,answer){
  // Apply command policy to the original command and explicit denials to
  // visible input. Unclassifiable key sequences require owner review when
  // a command rule applies.
  const store=service.store;
  let policy=store.approvalPolicy(t.hostId,run.owner.command);
  const visible=answer.bytes.replace(/\x1b\[[0-9;]*[A-Za-z~]|[\x00-\x1f\x7f]/g,'');
  for(const text of new Set([visible,answer.texts.join('')])){
    if(!text.trim())continue;
    const check=store.evaluate(t.hostId,text);
    if(!check.allowed && check.ruleIndex)throw new Error(check.reason);
    if(!check.allowed)policy={...policy,required:true,reason:'键盘输入无法按命令规则确认，需要单次核对'};
    if(!policy.required)policy=store.approvalPolicy(t.hostId,text);
  }
  return policy;
}

export async function sendKeyboard(service,context,t,row,run,args,verify){
  const answer=keyboardAnswer(args);
  const ticket=run.keyboard;
  const check=()=>{
    verify();
    if(!ticket || ticket!==run.keyboard || ticket.token!==args.inputToken || !eligible(row,run) ||
        ticket.epoch!==row.sharedShell.inputEpoch || keyboardAccess(row)==='denied')throw new Error(changed);
    if(ticket.interruptOnly && answer.bytes!=='\x03')throw new Error('此程序仅允许单独发送 Ctrl+C');
  };
  check();
  const policy=keyboardPolicy(service,t,run,answer);
  let risk;
  if(!policy.required && policy.aiReviewEnabled){
    risk={level:'unknown',reason:'未获得独立风险评估结果'};
    try{
      const review=await context.reviewRisk?.({command:answer.label,purpose:'向前台程序发送终端按键，原命令为 '+run.owner.command,
        expectedUser:run.owner.expectedUser,cwd:row.sharedShell.cwd??null},context.signal);
      if(['low','high','unknown'].includes(review?.level) && typeof review.reason==='string')
        risk={level:review.level,reason:review.reason.slice(0,500)};
    }catch{context.signal?.throwIfAborted();}
    check();
  }
  const needsApproval=keyboardAccess(row)!=='allowed' || policy.required || (risk!=null && risk.level!=='low');
  let choice;
  if(needsApproval)choice=await requestKeyboard(service,context,t,row,run,ticket,answer,policy,risk);
  check();
  const current=keyboardPolicy(service,t,run,answer);
  if(current.required!==policy.required || current.aiReviewEnabled!==policy.aiReviewEnabled ||
      (!needsApproval && keyboardAccess(row)!=='allowed'))throw new Error(changed);
  const from=run.end;
  const audit={hostId:t.hostId,identityId:t.identityId,chatId:context.chatId,terminalId:row.id,runId:run.id,
    user:run.owner.expectedUser,bytes:Buffer.byteLength(answer.bytes),reviewed:!!needsApproval,...(risk?{risk:risk.level}:{})};
  run.rotate();
  run.writing=true;
  const revision=row.keyboardRevision;
  let sent;
  try{
    sent=await row.worker.call('run.input',{action:'keyboardSend',runId:run.id,
      data:{...destination(row,run),proof:ticket.proof,bytes:Buffer.from(answer.bytes).toString('base64')}});
    if(sent===false){
      service.record('前台已变化，未发送按键',audit,'AI');
      throw new Error(changed);
    }
    if(sent!==true)throw new Error('终端按键送达情况未知，请核对共享终端，勿重发');
    if(choice==='session' && revision===row.keyboardRevision && row.state==='open' &&
        row.sharedShell.identityEpoch===run.owner.identityEpoch && row.sharedShell.inputEpoch===ticket.epoch)
      saveAccess(service,row,'allowed');
    run.draft='';
    service.record('已发送终端按键',audit,'AI');
    return from;
  }catch(error){
    if(sent!==false){
      run.inputDisabled=true;
      if(!service.closed)service.record('终端按键送达情况未知',audit,'AI');
    }
    throw error;
  }finally{run.writing=false;run.notify();}
}
