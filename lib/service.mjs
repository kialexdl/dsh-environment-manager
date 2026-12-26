import {InventoryExchange} from './inventory-exchange.mjs';
import { DatabaseSync } from 'node:sqlite';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { Store, prepareStoreDirectory } from './store.mjs';
import { CommandPlans, reviewedCommands } from './command-plans.mjs';
import { offersConfiguredScope } from './task-scope.mjs';
import { ExemptionsFile } from './exemptions-file.mjs';
import { Grants,accountScope } from './grants.mjs';
import { supportsManagedRoot, persistentBashSpec } from './run-as-launcher.mjs';
import {waitSettings,answerFrom} from './text-run.mjs';
import {guideInteraction,inputState,keyboardAccess,keyboardDecision,keyboardNotice,keyboardPreview,resetKeyboard,sendKeyboard} from './terminal-keyboard.mjs';
import { chatInventory,canSwitchRoot } from './chat-inventory.mjs';
import { SSHTransport } from './transport.mjs';
import {checkVrpOperation,isVrpUserView,requireBash,requireVrpQuery} from './vrp-policy.mjs';
import { HostKeyConfirmations, hostKeyError, trustBinding } from './host-keys.mjs';

const MAX_FILE = 8 * 1024 * 1024;
const sudoInvokerPassword=command=>/^(?:(?:\/usr)?\/bin\/)?sudo(?: |$)/.test(command);
const transfers = new Set(['files.list', 'files.read', 'files.write']);
const rawConfigFlags={rawConfiguration:true,redacted:false};
function deviceAutoApproval(approval){
  if(approval.required)return null;
  if(approval.autoApproveDiagnostic===true)return 'diagnostic';
  if(approval.autoApproveDisplay===true)return 'display';
  return null;
}

function required(value, label, maxLength=500) {
  if (typeof value !== 'string' || !value.trim() || value.length > maxLength || value.includes('\0')) throw new Error(label + '无效');
  return value;
}
function fileData(value) {
  if (typeof value !== 'string' || value.length > 4 * Math.ceil(MAX_FILE / 3) || value.length % 4 ||
      !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) throw new Error('文件内容编码无效或超过 8 MiB');
  const bytes = Buffer.from(value,'base64');
  if (bytes.length > MAX_FILE || bytes.toString('base64') !== value) throw new Error('文件内容无效');
  return bytes;
}
function ownerKey(hostId, identityId) { return JSON.stringify([hostId,identityId]); }
function fingerprint(parts) { return createHash('sha256').update(JSON.stringify(parts)).digest('hex'); }
function deviceApprovalContext(row) {
  if(!row || row.state!=='open' || row.controlMode==='manual' || !isVrpUserView(row.view))return null;
  return fingerprint([row.id,row.view,row.identityEpoch,row.controlEpoch]);
}
function targetsFrom(catalog) {
  const credentials = new Map(catalog.credentials.map(c => [c.id,c]));
  return catalog.hosts.flatMap(h => h.identities.map(i => {
    const revision = i.authMode==='hostPassword' ? i.credentialRevision : credentials.get(i.credentialId)?.revision;
    const hasCredential=revision!=null;
    const terminalType=h.terminalType??'bash';
    // Preserve all existing Bash grants on upgrade. Switching drivers invalidates them.
    const signature = fingerprint([h.id,h.envId,h.address,h.port,h.hostKey,i.id,i.user,i.credentialId,revision,
      ...(terminalType==='bash'?[]:[terminalType])]);
    return {hostId:h.id,identityId:i.id,user:i.user,terminalType,canSwitchRoot:terminalType==='bash' && canSwitchRoot(i.user,h.elevation),hostName:h.name,address:h.address,envId:h.envId,
      credentialType:i.authMode==='hostPassword'?'password':credentials.get(i.credentialId)?.type,
      isDefault:h.defaultIdentityId===i.id, hasCredential,hasHostKey:!!h.hostKey,ready:!!h.hostKey && hasCredential,signature};
  }));
}
function checkLoginSetup(target) {
  if (!target.hasHostKey) throw hostKeyError('HOST_KEY_UNTRUSTED','尚未信任这台主机。请在环境资产中核验服务器首次登录指纹。');
  if (!target.hasCredential) throw new Error('请先为该主机的登录账号填写密码或选择共享凭据。');
}
function connectionInfo(row,loginUser,connectionState,switching){
  const alreadyConnected=!!row.alreadyConnected || connectionState==='reused';
  if(row.terminalType==='vrp'){
    const needsOperator=row.devicePrompt || row.promptIssue || row.terminalState==='private' ||
      (row.terminalState==='ready' && !isVrpUserView(row.view));
    const status=row.controlMode==='manual'?'taken_over':needsOperator?'needs_operator':
      row.terminalState==='ready' && row.effectiveUser?'ready':'busy';
    const hint=status==='ready'?'可在用户视图执行受管查询。':status==='taken_over'?'操作者已接管。':
      status==='needs_operator'?'请在共享终端接管，处理提示并返回用户视图后交还。':'设备终端尚未空闲，请查询原任务。';
    const prefix=connectionState==='rebuilt'?'连接已重建':alreadyConnected?'已连接':'连接成功';
    return {...row,loginUser,user:loginUser,alreadyConnected,connectionState,status,
      message:prefix+'，华为 VRP 登录账号 '+loginUser+'。'+hint};
  }
  const opening=connectionState==='rebuilt'?'连接已重建，原终端的账号切换、工作目录和变量已失效。':
    alreadyConnected?'已连接，':'连接成功，';
  // The previous prompt may still identify the login shell while a new
  // account is authenticating. Never treat that as the current principal.
  const unverified=switching || row.awaitingInitialPrompt || row.promptIssue ||
    ['private','untracked','starting'].includes(row.terminalState) ||
    !row.effectiveUser || (row.effectiveUser==='root' && row.effectiveUid!==0);
  const user=unverified?null:row.effectiveUser;
  let status='ready',detail='当前用户是 '+user+'。';
  if(switching){
    status='switching';detail='正在切换账号，当前用户尚未核验。请等待原调用结束，勿重复切换。';
  }else if(unverified){
    status='unverified';detail=row.promptIssue || '当前用户尚未核验。请查看共享终端中的登录或认证提示，勿重复连接。';
  }else if(row.controlMode==='manual'){
    status='taken_over';detail='人工接管中，上次核验的命令行用户是 '+user+'。请等待交还。';
  }else if(row.terminalState==='busy' || row.terminalState==='editing'){
    status='busy';detail='上次核验的命令行用户是 '+user+'。终端正在使用，请用 env_terminal_state 查询原任务。';
  }
  return {...row,loginUser,user,effectiveUser:user,effectiveUid:user?row.effectiveUid??null:null,
    alreadyConnected,connectionState,status,message:opening+detail};
}
function readableAction(action) {
  if (!action) return '';
  if(action.kind==='connect')return '连接节点';
  if(action.kind==='elevate')return action.expectedUser+' → '+action.runAs+' · '+action.command;
  if(action.kind==='run')return action.command;
  if(action.kind==='terminal_reply')return action.command+(action.program?'\n前台程序：'+action.program:'')+'\n当前提示：'+action.prompt+'\n拟发送：'+action.replyLabel;
  if(action.kind==='command_plan')return '核对本轮 '+action.commands.length+' 条命令';
  return [action.kind,action.path].filter(Boolean).join(' ');
}


/** One owner manages assets shared with explicitly bound DSH workspaces. The caller chooses the entry point, never the model. */
export class EnvironmentService {
  constructor({directory, transport, approvalTimeoutMs = 120_000, terminalReadyTimeoutMs = 30_000}) {
    if (!Number.isSafeInteger(approvalTimeoutMs) || approvalTimeoutMs<1 || approvalTimeoutMs>86_400_000)throw new Error('授权等待时间无效');
    if(!Number.isSafeInteger(terminalReadyTimeoutMs) || terminalReadyTimeoutMs<1 || terminalReadyTimeoutMs>30_000)throw new Error('终端就绪等待时间无效');
    this.terminalReadyTimeoutMs=terminalReadyTimeoutMs;
    this.directory = directory;
    prepareStoreDirectory(directory);
    // A rejected second instance must never initialize or migrate the live catalog.
    this.leaseLock = new DatabaseSync(join(directory,'runtime-lock.sqlite'));
    try {
      this.leaseLock.exec('PRAGMA busy_timeout=0; BEGIN EXCLUSIVE; CREATE TABLE IF NOT EXISTS singleton(id INTEGER)');
    } catch {
      this.leaseLock.close();
      throw new Error('同一数据目录已有管理服务，不能同时启动第二个实例');
    }
    this.closed = false;
    this.activeCommands = new Set();
    this.rootTransitions = new Map();
    this.commandPlans = new CommandPlans();
    this.ttl = approvalTimeoutMs;
    try {
      this.store=new Store(directory);
      this.inventory=new InventoryExchange(this);
      this.grants = new Grants(directory,{ttlMs:approvalTimeoutMs,onInvalidate:scope => this.invalidateScope(scope)});
      this.exemptions = new ExemptionsFile(directory,this.grants);
      this.transport = transport || new SSHTransport();
      this.needRemovalCleanup=true;
      this.hostKeys=new HostKeyConfirmations({
        getHost:id=>this.store.getHost(id),
        probe:endpoint=>this.transport.probeHostKey(endpoint),
        save:(id,pin)=>this.saveHostKey(id,pin)
      });
      this.finishRemovals();
    } catch (error) {
      try {this.grants?.close();this.store?.close();} finally {this.leaseLock.close();}
      throw error;
    }
  }
  targets() {return targetsFrom(this.store.snapshot());}
  catalogForWorkspace(workspaceId) {
    const allowed=new Set(this.store.boundEnvironmentIds(workspaceId));
    const catalog=this.store.snapshot();
    const hosts=catalog.hosts.filter(h=>allowed.has(h.envId));
    const usedCredentials=new Set(hosts.flatMap(h=>h.identities.map(login=>login.credentialId)));
    return {environments:catalog.environments.filter(e=>allowed.has(e.id)),hosts,firstUseTrust:catalog.firstUseTrust===true,
      credentials:catalog.credentials.filter(c=>usedCredentials.has(c.id))};
  }
  targetsForWorkspace(workspaceId) {return targetsFrom(this.catalogForWorkspace(workspaceId));}

  // A DSH adapter always has an authoritative registry. The standalone owner
  // console has no model-facing entry point and does not impersonate a workspace.
  chatMayAccess(chatId,envId) {
    if(!this.workspaceAdmin)return true;
    const workspaceId=this.workspaceAdmin.workspaceForChat(chatId);
    return !!workspaceId && this.grants.chatWorkspace(chatId)===workspaceId && this.store.boundWorkspaces(envId).includes(workspaceId);
  }
  checkChatTarget(chatId,target) {
    if(!this.chatMayAccess(chatId,target.envId))throw new Error('指定的节点或登录身份不存在');
    return target;
  }
  adoptLegacyWorkspace(workspaceId) {this.grants.adoptLegacyWorkspace(workspaceId);}
  linkWorkspace(envId,workspaceId) {return this.store.linkWorkspace(envId,workspaceId);}
  unlinkWorkspace(envId,workspaceId) {
    if(!this.store.boundWorkspaces(envId).includes(workspaceId))return this.store.unlinkWorkspace(envId,workspaceId);
    const hosts=new Set(this.store.snapshot().hosts.filter(h=>h.envId===envId).map(h=>h.id));
    const members=this.grants.workspaceChats();
    // Both stores are durable. Clear grants first so a crash can never cause
    // a subsequent rebind to revive permissions from a removed relationship.
    this.grants.clearWorkspaceHosts(workspaceId,hosts);
    this.cancelActiveCommands(call=>call.workspaceId===workspaceId && hosts.has(call.hostId));
    for(const row of this.transport.listAI()){
      const chatId=row.chatId??row.chat;
      if(members.get(chatId)===workspaceId && hosts.has(row.hostId))this.transport.release(chatId,row.hostId,row.identityId);
    }
    return this.store.unlinkWorkspace(envId,workspaceId);
  }
  grantCandidates(chatId,hostId,targets=this.targets()) {
    return targets.filter(t=>t.hostId===hostId && t.ready && this.grants.check(chatId,t).status!=='denied');
  }
  grantAccounts(chatId,hostId,action,targets) {
    if(!action.accountScope)return undefined;
    const candidates=this.grantCandidates(chatId,hostId,targets);
    return accountScope(candidates)===action.accountScope?candidates.map(t=>t.identityId===t.user?t.user:t.user+' ('+t.identityId+')'):[];
  }
  automaticRoot(profile) {
    return profile && profile.startupMode!=='literal' && supportsManagedRoot(profile.command,profile.user);
  }
  startupNotice(hostId,action) {
    if(action.rawConfiguration)return '本次将当前配置原文提供给助手使用的模型和共享终端，不做脱敏。凭据、密文和网络信息可能进入对话历史。仅本次授权有效。';
    if(action.redacted)return '敏感设备查询，输出经脱敏后提供给助手和共享终端。网络地址、路由和拓扑仍可见。请核对命令是否涉及文件操作或诊断采集。仅本次授权有效。';
    if(action.terminalType==='vrp')return action.kind==='connect'?'华为 VRP 交互终端，仅临时关闭当前会话分页。普通 display 查询和单目标 ping、tracert 诊断默认免逐条审批。诊断会主动发包。黑白名单和强制审批优先。查看当前配置默认免逐条审批，未脱敏的原文会发送给模型和共享终端，其他敏感查询逐次审批并脱敏。':
      '华为 VRP 用户视图 '+action.view+'，按审批窗口显示的命令提交。确认和密码由操作者处理。';
    if(action.kind==='run' && action.mode==='isolated')return '隔离交互模式，程序通过独立输入通道接收应答。';
    if(action.kind==='run' && persistentBashSpec(action.command))
      return '为目标 Bash 附加本次提示符初始化参数，核验后在同一终端保留目标账号。';
    if(!action.scopeOffer?.rootCommand && action.kind!=='elevate')return undefined;
    const profile=this.store.getElevation(hostId);
    if(!profile)return undefined;
    const mode=this.automaticRoot(profile)?'自动核验。插件给标准切换命令附加本次 Bash 启动参数，在同一终端核验管理员身份。':'原样执行主机配置的切换命令。';
    return mode+'切换成功后尝试设置 TMOUT=0，关闭当前管理员命令行的空闲退出。';
  }
  scopeOffer(target,policy=this.exemptions.current()) {
    if(target.terminalType==='vrp')return undefined;
    if(policy.info.status!=='active' || this.store.approvalSettings().forceAllApproval)return undefined;
    const offer={kind:'configured-commands',policyRevision:policy.revision,configFile:'approval-exemptions.sudoers',
      allCommands:policy.rules?.all===true,openAll:policy.rules?.openAll===true};
    const profile=this.store.getElevation(target.hostId);
    if(profile?.user==='root' && (supportsManagedRoot(profile.command,profile.user) || profile.command==='sudo -i') &&
       this.store.evaluate(target.hostId,profile.command).allowed) {
      const {passwordVersion}=this.switching(target).profile;
      // An old approval covered the literal launcher only. Review the new managed
      // Bash startup once before reusing elevation across the conversation.
      offer.rootRevision=fingerprint([profile.revision,passwordVersion,'root-tmout-v1',...(this.automaticRoot(profile)?['bash-startup-v1']:[])]);
      offer.rootCommand=profile.command;
    }
    return offer;
  }
  decideRequest(id,decision,chatId,target,action,actor) {
    this.checkChatTarget(chatId,target);
    const allow=typeof decision==='boolean'?decision:decision?.allow;
    if(typeof allow!=='boolean')throw new Error('授权决定无效');
    if(allow && action.kind==='command_plan' && decision?.reviewedPlan!==true)
      throw new Error('请在新版界面查看完整命令组后确认');
    if(decision?.reviewedPlan!==undefined && action.kind!=='command_plan')
      throw new Error('该请求不是命令组申请');
    let choice;
    const wantsScope=typeof decision==='object' && decision!==null && (Object.hasOwn(decision,'scope') || Object.hasOwn(decision,'includeRoot'));
    const wantsRemember=typeof decision==='object' && decision!==null && Object.hasOwn(decision,'rememberCommand');
    let keyboard;
    if(decision?.keyboard!==undefined){
      if(wantsScope || wantsRemember)throw new Error('键盘授权不能与命令授权混用');
      const row=this.transport.textTerminal?.(chatId,target.hostId,target.identityId);
      keyboard=keyboardDecision(row,id,action,decision);
    }
    if(wantsScope && wantsRemember)throw new Error('不能同时选择免审范围和单命令会话复用');
    if(wantsScope){
      if(!allow || !offersConfiguredScope(action.scopeOffer,decision.scope) || typeof decision.includeRoot!=='boolean')
        throw new Error('这项申请不包含所选的执行范围');
      const current=this.scopeOffer(target);
      if(!current || current.policyRevision!==action.scopeOffer.policyRevision){
        this.grants.cancel(id,chatId);
        throw new Error('免审批配置已改变，请查看当前文件后重新授权');
      }
      if(decision.includeRoot){
        if(!action.scopeOffer.rootRevision || action.scopeOffer.rootRevision!==current.rootRevision ||
            action.scopeOffer.rootCommand!==current.rootCommand)throw new Error('管理员切换配置或策略已改变，请重新申请');
      }
      choice={scope:decision.scope,includeRoot:decision.includeRoot};
    }else if(wantsRemember){
      if(!allow || decision.rememberCommand!==true || action.kind!=='run' || action.allowSessionRemember!==true)
        throw new Error('这项申请不支持本会话允许此命令');
      const policyOptions=target.terminalType!=='vrp' && this.exemptions.current().rules?.all?{unresolvedPrograms:true}:undefined;
      if(this.store.approvalPolicy(target.hostId,action.command,null,policyOptions).required){
        this.grants.cancel(id,chatId);
        throw new Error('强制人工审批规则已生效，不能记住此命令的会话审批结论');
      }
      choice={rememberCommand:true};
    }
    const candidates=action.accountScope?this.grantCandidates(chatId,target.hostId):[];
    const result=this.grants.decide(id,allow,target,actor,candidates,choice);
    if(keyboard && result.status===(allow?'approved':'rejected'))keyboard.choice=decision.keyboard;
    return result;
  }
  target(hostId,identityId) {
    const target = this.targets().find(t => t.hostId===hostId && t.identityId===identityId);
    if (!target) throw new Error('指定的节点或登录身份不存在');
    return target;
  }
  endpoint(t) {
    checkLoginSetup(t);
    const host = this.store.getHost(t.hostId);
    const identity = host.identities.find(i => i.id===t.identityId);
    return {...host,identity,credential:this.store.getCredential(identity.credentialId)};
  }
  invalidateScope(scope) {
    this.cancelActiveCommands(call=>
      (!scope.hostId || scope.hostId===call.hostId) && (!scope.chatId || scope.chatId===call.chatId) &&
      (!scope.identityId || scope.identityId===call.identityId));
    for (const connection of this.transport.listAI()) {
      const {hostId,identityId} = connection;
      const chatId = connection.chatId ?? connection.chat;
      if ((scope.hostId && scope.hostId!==hostId) || (scope.chatId && scope.chatId!==chatId) ||
          (scope.identityId && scope.identityId!==identityId)) continue;
      let ok = false;
      try {ok = this.grants.check(chatId,this.target(hostId,identityId)).status==='allowed';} catch {}
      if (!ok || scope.reason==='session') this.transport.release(chatId,hostId,identityId);
    }
  }
  cancelActiveCommands(matches) {
    this.commandPlans.revoke(matches);
    for(const connection of this.transport.listAI()){
      const row=this.transport.textTerminal?.(connection.chatId,connection.hostId,connection.identityId);
      if(row?.textRun && matches(row.textRun.owner)){row.textRun.inputDisabled=true;row.textRun.rotate();row.textRun.notify();}
    }
    for(const call of this.activeCommands) {
      if(!matches(call))continue;
      if(call.requestId)this.grants.cancel(call.requestId,call.chatId);
      call.controller.abort(new Error('节点、账号配置或授权已变更，本次命令已取消'));
    }
  }
  finishRemovals() {
    if(!this.needRemovalCleanup)return;
    const removed=this.store.pendingRevocations();
    if(removed.length){
      for(const hostId of removed) {
        this.hostKeys.discard(hostId);
        this.workspaceAdmin?.invalidateHostIntents?.(hostId);
        this.transport.invalidate(hostId);
      }
      this.grants.invalidateRemovedHosts(removed);
      this.store.acknowledgeRevocations(removed);
    }
    this.needRemovalCleanup=false;
  }
  deleteInventory(kind,args) {
    if(args.preview===true)return this.store.previewRemoval(kind,args.id);
    const result=this.store.confirmRemoval(kind,args.id,args.ticket);
    this.needRemovalCleanup=true;
    this.finishRemovals();
    this.record(kind==='host'?'删除主机':'删除环境',{id:result.id,hostCount:result.hostCount});
    return result;
  }
  catalogChange(change) {
    const priorCatalog=this.store.snapshot();
    const prior = targetsFrom(priorCatalog);
    const result = change();
    const catalog=this.store.snapshot();
    const now = new Map(targetsFrom(catalog).map(t => [ownerKey(t.hostId,t.identityId),t]));
    const existingHosts=new Map(catalog.hosts.map(h=>[h.id,h]));
    for(const h of priorCatalog.hosts) {
      const current=existingHosts.get(h.id);
      if(trustBinding(h)!==trustBinding(current)) this.hostKeys.discard(h.id);
      if(h.elevation?.revision!==current?.elevation?.revision) {
        this.cancelActiveCommands(call=>call.hostId===h.id && call.needsRootProfile);
        this.transport.invalidateElevation?.(h.id);
      }
    }
    const changedHosts=new Set();
    for (const t of prior) {
      const next = now.get(ownerKey(t.hostId,t.identityId));
      if (next && next.isDefault!==t.isDefault) this.invalidateScope({hostId:t.hostId,identityId:t.identityId});
      if (next?.signature!==t.signature) {
        changedHosts.add(t.hostId);
        this.grants.invalidateIdentity(t.hostId,t.identityId);
        this.transport.invalidate(t.hostId,t.identityId);
      }
    }
    for (const hostId of changedHosts) {
      this.workspaceAdmin?.invalidateHostIntents?.(hostId);
      if(!existingHosts.has(hostId))this.grants.invalidateHost(hostId,{removed:true});
    }
    return result;
  }
  syncWorkspaceChats(memberships) {
    if(this.closed || !(memberships instanceof Map))return;
    const known=this.grants.workspaceChats();
    for(const [chatId,workspaceId] of memberships)if(known.get(chatId)!==workspaceId)this.grants.assignChat(chatId,chatId,workspaceId);
    for(const chatId of known.keys())if(!memberships.has(chatId))this.grants.forgetChat(chatId);
  }
  terminalPassword(op,args) {
    const session=this.transport.listHuman().find(row=>row.id===args.id && row.state==='open');
    requireBash(session,'粘贴已存密码');
    if(!session)throw new Error('请先打开在线终端');
    const catalog=this.store.snapshot();
    const host=catalog.hosts.find(h=>h.id===session.hostId);
    if(!host)throw new Error('节点已移除');
    const choices=[];
    for(const login of host.identities){
      const shared=catalog.credentials.find(c=>c.id===login.credentialId && c.type==='password');
      const revision=login.authMode==='hostPassword'?login.credentialRevision:shared?.revision;
      if(revision==null)continue;
      const sameName=host.identities.some(other=>other.id!==login.id && other.user===login.user);
      choices.push({
        id:fingerprint([session.id,host.id,'login',login.id,login.user,login.credentialId,revision]),
        label:(sameName?login.user+'（'+login.id+'）':login.user)+' · 登录密码',
        password:()=>this.store.getCredential(login.credentialId)?.password
      });
    }
    const profile=host.elevation;
    if(profile?.hasPassword)choices.push({
      id:fingerprint([session.id,host.id,'elevation',profile.revision]),
      label:profile.user+' · 切换密码',
      password:()=>this.store.getElevationPassword(host.id,profile.revision)
    });
    if(op==='terminal.passwordOptions')return choices.map(({id,label})=>({id,label}));
    const choice=choices.find(item=>item.id===args.optionId);
    if(!choice)throw new Error('此账号密码与当前终端不匹配或已更新，请重新选择');
    return this.transport.withControl(session.id,args.controlToken,()=>
      this.transport.pastePassword(session.id,this.endpoint(this.target(host.id,session.identityId)),choice.password));
  }
  forgetChat(chatId){
    if(!this.closed && this.grants.listChats().some(c=>c.id===chatId))this.grants.forgetChat(chatId);
  }
  snapshot() {
    const catalog = this.store.snapshot();
    const targets=targetsFrom(catalog).filter(t=>t.ready);
    const visibleHost=new Map(catalog.hosts.map(h=>[h.id,h.envId]));
    const memberships=this.workspaceAdmin?this.grants.workspaceChats():null;
    const visible=new Map(), checked=new Map();
    const accessible=(chatId,hostId)=>{
      if(!memberships)return true;
      const workspaceId=memberships.get(chatId);
      if(!checked.has(chatId))checked.set(chatId,!!workspaceId && this.workspaceAdmin.workspaceForChat(chatId)===workspaceId);
      if(!checked.get(chatId))return false;
      if(!visible.has(workspaceId))visible.set(workspaceId,new Set(this.store.boundEnvironmentIds(workspaceId)));
      return visible.get(workspaceId).has(visibleHost.get(hostId));
    };
    const policy=this.exemptions.current();
    const deviceContext=(chatId,target)=>{
      if(target.terminalType!=='vrp')return '';
      const row=this.transport.textTerminal?.(chatId,target.hostId,target.identityId);
      return row?deviceApprovalContext(this.transport.publicRow(row)):null;
    };
    const authorization=this.grants.snapshot(targets,accessible,policy.revision??null,deviceContext);
    const chats=new Map(authorization.chats.map(c=>[c.id,c.label]));
    const targetByKey=new Map(targets.map(t=>[ownerKey(t.hostId,t.identityId),t]));
    const annotate=row=>({...row,chat:row.chatId,chatLabel:chats.get(row.chatId) || row.chatId});
    return {...catalog,inventory:this.inventory.describe(catalog),workspaceBindings:this.workspaceAdmin?.summaries?.(catalog.environments)??{},approvalExemptions:{...policy.info},workspaceAvailable:!!this.workspaceAdmin,chats:authorization.chats,nodeModes:authorization.modes,
      grants:authorization.grants.map(row=>{
        const shown=annotate(row);
        shown.keyboardAccess=keyboardAccess(this.transport.textTerminal?.(row.chatId,row.hostId,row.identityId));
        if(row.taskScope){
          const target=targetByKey.get(ownerKey(row.hostId,row.identityId));
          shown.taskScope={kind:row.taskScope.kind,includeRoot:row.taskScope.includeRoot && !!target &&
            row.taskScope.rootRevision===this.scopeOffer(target,policy)?.rootRevision};
        }
        return shown;
      }), exceptions:authorization.exceptions.map(annotate),
      pending:authorization.pending.map(r=>{
        const action=keyboardPreview(this.transport.textTerminal?.(r.chatId,r.hostId,r.identityId),r.id,{...r.action});
        if(action.scopeOffer?.policyRevision!==policy.revision || !policy.rules)delete action.scopeOffer;
        if(this.store.approvalSettings().forceAllApproval)delete action.allowSessionRemember;
        return {...annotate(r),action,hostName:catalog.hosts.find(h=>h.id===r.hostId)?.name,scopeOffer:action.scopeOffer,
          ...(action.rawConfiguration?rawConfigFlags:action.redacted?{redacted:true}:{}),
          ...(action.allowSessionRemember?{allowSessionRemember:true}:{}),
          startupNotice:this.startupNotice(r.hostId,action),grantAccounts:this.grantAccounts(r.chatId,r.hostId,action,targets),command:readableAction(action)};
      }),connections:this.transport.listAI().map(c=>({...annotate(c),id:c.id??c.connectionId,online:c.online??(c.state==='open')})),
      terminals:this.transport.listHuman(),audit:this.grants.auditList(250)};
  }
  record(action,details,actor='操作者') {this.grants.audit(action,details,actor);}
  saveHostKey(hostId,pin,firstUseChatId) {
    const previous=this.store.getHost(hostId)?.hostKey || '';
    const host=this.catalogChange(()=>this.store.putHost({id:hostId,hostKey:pin}));
    this.record(previous?'更新主机指纹':firstUseChatId?'首次自动信任主机指纹':'首次信任主机指纹',
      {hostId,previousFingerprint:previous,fingerprint:pin,...(firstUseChatId?{chatId:firstUseChatId}:{})},
      firstUseChatId?'system':'操作者');
    return host;
  }
  async trustFirstUse(context,target){
    const {chatId,workspaceId,signal}=context;
    const host=this.store.getHost(target.hostId);
    if(!host || host.hostKey || !target.hasCredential || !this.store.firstUseTrustEnabled()){
      checkLoginSetup(target);
      return target;
    }
    const {fingerprint}=await this.transport.probeHostKey({address:host.address,port:host.port});
    signal?.throwIfAborted();
    if(typeof fingerprint!=='string' || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint))
      throw hostKeyError('HOST_KEY_UNTRUSTED','服务器未返回有效的主机指纹，请人工核验。');
    if(this.closed || (context.authorize && !context.authorize()) ||
       (this.workspaceAdmin && this.workspaceAdmin.workspaceForChat(chatId)!==workspaceId))
      throw new Error('对话已离开本工作区或结束');
    if(!this.store.firstUseTrustEnabled())throw hostKeyError('HOST_KEY_UNTRUSTED','首次自动信任已关闭，请人工核验指纹。');
    const catalog=workspaceId?this.catalogForWorkspace(workspaceId):this.store.snapshot();
    const current=catalog.hosts.find(h=>h.id===host.id);
    if(!current || trustBinding({...current,hostKey:''})!==trustBinding(host))
      throw hostKeyError('HOST_KEY_CONFIRMATION_STALE','首次获取指纹期间主机配置已变化，请重新连接。');
    const original=targetsFrom({...catalog,hosts:[{...current,hostKey:''}]}).find(t=>t.identityId===target.identityId);
    if(!original || original.signature!==target.signature || original.isDefault!==target.isDefault)
      throw new Error('登录身份或凭据已变更，请重新申请');
    this.checkChatTarget(chatId,original);
    const access=this.grants.check(chatId,original);
    if(access.status==='denied')throw new Error(access.reason);
    // Another admitted request may already have established trust for the same endpoint.
    // Never overwrite an existing pin, even during concurrent first connections.
    if(current.hostKey && current.hostKey!==fingerprint)
      throw hostKeyError('HOST_KEY_MISMATCH','服务器主机公钥与已保存的指纹不一致，未发送登录凭据');
    if(!current.hostKey)this.saveHostKey(host.id,fingerprint,chatId);
    // The regular connection path verifies this persisted pin before authentication.
    return this.checkChatTarget(chatId,this.target(target.hostId,target.identityId));
  }
  switching(target,sourceUser=target.user,{fileChannel=false}={}) {
    requireBash(target,fileChannel?'文件交换':'切换账号');
    const profile=this.store.getElevation(target.hostId);
    if(!profile)throw new Error('请先在主机登录设置中配置切换账号');
    const expect=!!profile.waitFor && !fileChannel;
    const loginPassword=expect?profile.passwordSource==='login':sudoInvokerPassword(profile.command);
    const candidates=()=>this.targets().filter(row=>row.hostId===target.hostId && row.user===profile.user &&
      row.hasCredential && row.credentialType==='password');
    let saved,ambiguous=false;
    if(loginPassword){
      if(sourceUser===target.user && target.credentialType==='password')saved=target;
    }else if(expect && !profile.hasPassword){
      const matches=candidates();
      if(matches.length===1)saved=matches[0];
      ambiguous=matches.length>1;
    }
    const dedicated=!loginPassword && profile.hasPassword;
    return {
      profile:{...profile,hasPassword:!!saved || dedicated,
        passwordVersion:saved?.signature??profile.revision,
        ...(ambiguous?{passwordIssue:'此主机有多个同名目标账号，请在密码粘贴菜单中选择'}:{})},
      getPassword:()=>{
        if(this.closed || this.store.getElevation(target.hostId)?.revision!==profile.revision)
          throw new Error('切换账号配置已变更');
        if(this.target(target.hostId,target.identityId).signature!==target.signature)throw new Error('登录凭据已变更');
        if(dedicated)return this.store.getElevationPassword(target.hostId,profile.revision);
        if(!saved)throw new Error('没有唯一的已存账号密码，请在终端中选择');
        const matches=loginPassword?[this.target(saved.hostId,saved.identityId)]:candidates();
        if(matches.length!==1 || matches[0].signature!==saved.signature)throw new Error('切换所用账号或密码已变更，请重新开始');
        return this.endpoint(matches[0]).credential.password;
      }
    };
  }
  async human(op,args={}) {
    if (this.closed) throw new Error('插件已退出');
    this.finishRemovals();
    const chat = args.chatId ?? args.chat;
    switch (op) {
      case 'snapshot': return this.snapshot();
      case 'import.targets': case 'import.collect': case 'import.preview': case 'import.commit':
      case 'import.cancel': case 'import.status': case 'import.history':
        return this.inventory.run(op.slice(7),args.source,args);
      case 'host.delete': return this.deleteInventory('host',args);
      case 'environment.delete': return this.deleteInventory('environment',args);
      case 'workspace.describe': case 'workspace.bind': case 'workspace.unbind': {
        if(!this.workspaceAdmin)throw new Error('请在已连接工作区的 DSH 实例管理环境绑定');
        const envId=required(args.envId,'环境标识');
        if(op==='workspace.describe')return this.workspaceAdmin.describe(envId);
        const workspaceId=required(args.workspaceId,'工作区标识');
        const linking=op==='workspace.bind';
        const result=linking?this.workspaceAdmin.bind(envId,workspaceId,args.expectedWorkspace)
          :this.workspaceAdmin.unbind(envId,workspaceId,args.expectedWorkspace);
        this.record(linking?'添加环境工作区绑定':'移除环境工作区绑定',{envId,workspaceId});return result;
      }
      case 'environment.put': {const r=this.store.putEnvironment(args.environment); this.record('保存环境',{id:r.id});return r;}
      case 'host.put': {const r=this.catalogChange(()=>this.store.putHost(args.host));this.record('保存节点',{hostId:r.id});return r;}
      case 'host.trust': return this.saveHostKey(args.hostId,args.hostKey);
      case 'host.key.firstUse': {
        const enabled=this.store.setFirstUseTrust(args.enabled);
        this.record('修改首次指纹信任策略',{enabled});
        return {enabled};
      }
      case 'host.key.inspect': return this.hostKeys.inspect(args.hostId);
      case 'host.key.confirm': return this.hostKeys.confirm(args.hostId,args.ticket);
      case 'credential.put': {const c=this.catalogChange(()=>this.store.putCredential(args.credential));this.record('保存登录凭据',{id:c.id});return c;}
      case 'shortcut.put': return this.store.putShortcut(args.shortcut);
      case 'policy.check': {
        const host=this.store.getHost(args.hostId);
        if(!host)throw new Error('节点不存在');
        const cmd=required(args.command,'命令',2048);
        const policy=this.store.evaluate(host.id,cmd);
        const approval=this.store.approvalPolicy(host.id,cmd);
        const settings=this.store.approvalSettings();
        if(host.terminalType==='vrp')return {...policy,terminalType:'vrp',approval,settings,
          mode:policy.allowed?'allowed':'blocked',exemption:{matched:false,canRemember:policy.allowed && !approval.required && !deviceAutoApproval(approval)}};
        const ex=this.exemptions.current();
        const exemptMatch=ex.rules?ex.rules.readCommand(cmd):null;
        return {
          ...policy,
          mode:policy.allowed?'allowed':'blocked',
          approval,
          settings:{forceAllApproval:!!settings.forceAllApproval,aiReviewEnabled:!!settings.aiReviewEnabled},
          exemption:{
            status:ex.info?.status||'missing',
            all:!!ex.info?.all,
            openAll:!!ex.info?.openAll,
            matched:!!exemptMatch,
            wholeCommand:!!exemptMatch?.whole,
            excluded:!!(ex.info?.all && !exemptMatch),
            canRemember:!!policy.allowed && !approval.required && !settings.forceAllApproval && !!ex.info?.all && !exemptMatch
          }
        };
      }
      case 'policy.set': {
        const old=this.store.snapshot().policies[args.scope]??{};
        const v=this.store.setPolicy(args.scope,args.rule);
        const approvalChanged=JSON.stringify(old.requireApproval??[])!==JSON.stringify(v.requireApproval??[]) ||
          !!old.aiReviewEnabled!==!!v.aiReviewEnabled || !!old.forceAllApproval!==!!v.forceAllApproval;
        this.cancelActiveCommands(call=>{
          if(approvalChanged && (args.scope==='global' || args.scope==='host:'+call.hostId ||
            args.scope==='env:'+this.store.getHost(call.hostId)?.envId))return true;
          const commands=call.commands||[call.command,call.switchCommand].filter(Boolean);
          return commands.some(cmd=>!this.store.evaluate(call.hostId,cmd).allowed) ||
            (transfers.has(call.kind) && !this.store.evaluateTransfer(call.hostId,call.kind).allowed);
        });
        this.record('修改命令策略',{scope:args.scope});return v;
      }
      case 'inventory.import': {const v=this.catalogChange(()=>this.store.importInventory(args.format,args.text,{preview:args.preview===true}));if(!args.preview)this.record('导入资产',{format:args.format});return v;}
      case 'inventory.export': return this.store.exportInventory(args.format);
      case 'provider.configure': {const r=this.catalogChange(()=>this.store.configureProvider(args.provider,args.expectedVersion));this.record('配置资产来源',{source:r.id,name:r.name});return r;}
      case 'provider.rename': {const r=this.store.renameProvider(args.id,args.name,args.expectedVersion);this.record('修改来源名称',{source:r.id,name:r.name});return r;}
      case 'provider.delete': {const r=this.store.removeProvider(args.id,args.expectedVersion);this.record('删除资产来源',{source:r.id,name:r.name,retainedHosts:r.retainedHosts});return r;}
      case 'access.mode':
        if (!this.store.getHost(args.hostId)) throw new Error('节点不存在');
        return this.grants.setMode(args.hostId,args.mode);
      case 'access.revoke': return this.grants.revoke(chat,this.target(args.hostId,args.identityId));
      case 'access.revokeScope': return this.grants.revokeTaskScope(chat,this.target(args.hostId,args.identityId));
      case 'access.revokeCommands': return this.grants.revokeApprovedCommands(chat,this.target(args.hostId,args.identityId));
      case 'access.restore': return this.grants.restore(chat,this.checkChatTarget(chat,this.target(args.hostId,args.identityId)));
      case 'access.revokeKeyboard': {
        const target=this.checkChatTarget(required(chat,'对话'),this.target(args.hostId,args.identityId));
        const row=this.transport.textTerminal?.(chat,target.hostId,target.identityId);
        resetKeyboard(row);
        this.record('重置键盘授权',{chatId:chat,hostId:target.hostId,identityId:target.identityId});
        return true;
      }
      case 'access.decide': {
        if(typeof args.allow!=='boolean')throw new Error('授权决定无效');
        const r=this.grants.getRequest(args.id);
        if(!r)throw new Error('授权申请已失效');
        return this.decideRequest(args.id,args,r.chatId,this.target(r.hostId,r.identityId),r.action,'操作者');
      }
      case 'connection.release': {
        this.cancelActiveCommands(call=>call.chatId===chat && call.hostId===args.hostId && call.identityId===args.identityId);
        this.transport.release(chat,args.hostId,args.identityId);this.record('断开受管连接',{chatId:chat,hostId:args.hostId,identityId:args.identityId});return true;
      }
      case 'terminal.list': return this.transport.listHuman();
      case 'terminal.passwordOptions': case 'terminal.pastePassword': return this.terminalPassword(op,args);
      case 'terminal.attachManaged': {
        const connected=await this.transport.attachManaged(required(args.connectionId,'对话连接'));
        this.record('打开共享终端',{chatId:connected.chatId,hostId:connected.hostId,id:connected.id});
        return connected;
      }
      case 'terminal.takeControl': case 'terminal.releaseControl': {
        const take=op==='terminal.takeControl';
        const view=await (take?this.transport.takeControl(args.id,args):this.transport.releaseControl(args.id,args));
        this.record(take?'接管共享终端输入':'交还共享终端输入',{chatId:view.chatId,hostId:view.hostId,id:view.id});
        return view;
      }
      case 'terminal.open': {
        const target=this.target(args.hostId,args.identityId);
        const r=await this.transport.openHuman(this.endpoint(target),{cols:args.cols,rows:args.rows});
        this.record('打开人工终端',{hostId:target.hostId,identityId:target.identityId,id:r.id});return r;
      }
      case 'terminal.elevate.begin': {
        const row=this.transport.listHuman().find(row=>row.id===args.id && row.state==='open');
        if(!row)throw new Error('请先打开在线终端');
        const target=this.target(row.hostId,row.identityId);
        const {profile,getPassword}=this.switching(target,row.effectiveUser||row.user);
        const result=await this.transport.withControl(row.id,args.controlToken,()=>
          this.transport.openElevation(row.id,this.endpoint(target),profile,{cols:args.cols,rows:args.rows},
            {getPassword,ownerAtPrompt:args.ownerAtPrompt===true}));
        this.record('终端切换账号',{hostId:row.hostId,identityId:row.identityId,id:row.id});
        return result;
      }
      case 'terminal.elevate.verify': return this.transport.withControl(args.id,args.controlToken,()=>this.transport.confirmElevation(args.id));
      case 'terminal.elevate.send': {
        const row=this.transport.listHuman().find(row=>row.id===args.id && row.state==='open');
        if(!row)throw new Error('切换终端无效');
        const {profile,getPassword}=this.switching(this.target(row.hostId,row.identityId),row.effectiveUser||row.user);
        if(!profile.hasPassword)throw new Error('当前认证方式没有可发送的已存密码');
        const send=()=>this.transport.sendElevation(row.id,args.ticket,profile.revision,getPassword,profile.passwordVersion);
        const result=await this.transport.withControl(row.id,args.controlToken,send);
        this.record('人工确认发送切换密码',{hostId:row.hostId,id:row.id});
        return result;
      }
      case 'terminal.elevate.cancel': return this.transport.withControl(args.id,args.controlToken,()=>this.transport.cancelElevation(args.id,args.ticket));
      case 'terminal.input': return this.transport.input(args.id,args.data,args.controlToken);
      case 'terminal.resize': return this.transport.resize(args.id,args.cols,args.rows,args.controlToken);
      case 'terminal.read': {
        const r=await this.transport.read(args.id,args.offset??args.cursor??0,args.controlToken,args.lastCommandId);
        return {...r,offset:r.cursor,reset:r.truncated};
      }
      case 'terminal.close': this.transport.closeHuman(args.id);this.record('关闭人工终端',{id:args.id});return true;
      case 'files.open': {
        const session=this.transport.listHuman().find(t=>t.id===args.id && t.state==='open');
        if(!session)throw new Error('请从在线的人工切换终端打开身份文件面板');
        const {profile,getPassword}=this.switching(this.target(session.hostId,session.identityId),session.user,{fileChannel:true});
        if(args.password!==undefined && (typeof args.password!=='string' || Buffer.byteLength(args.password)>1024 ||
          /[\p{Cc}\u2028\u2029]/u.test(args.password)))throw new Error('文件认证密码格式无效');
        const r=await this.transport.openHumanFiles(session.id,profile,()=>args.password ??
          (profile.hasPassword?getPassword():null));
        this.record('打开身份文件面板',{id:session.id,hostId:session.hostId,user:r.effectiveUser});
        return r;
      }
      case 'files.close': return this.transport.closeHumanFiles(args.id,args.handle);
      case 'files.list': case 'files.read': case 'files.write': {
        if (op==='files.write') fileData(args.data);
        const session=this.transport.listHuman().find(t=>t.id===args.id);
        if(!session || (args.hostId && session.hostId!==args.hostId) || (args.identityId && session.identityId!==args.identityId))throw new Error('人工终端与目标节点不匹配');
        const r=await this.transport.files(args.id,op.slice(6),{path:args.path||'.',data:args.data},args.handle);
        if (op!=='files.list') this.record('人工文件传输',{op,hostId:session.hostId,path:args.path,user:r.effectiveUser??session.user});return r;
      }
      case 'exchange.publish': {
        const t=this.target(args.hostId,args.identityId);
        requireBash(t,'文件交换');
        fileData(args.data);
        if(!this.transport.listAI().some(c=>(c.chatId??c.chat)===chat && c.hostId===t.hostId && c.identityId===t.identityId))throw new Error('请先在该对话中连接节点');
        const verify=()=>this.verify(chat,t,{kind:'files.write',path:args.name});
        verify();const r=await this.transport.publishForTarget(this.endpoint(t),chat,{name:args.name,data:args.data},verify);
        this.record('向对话发布诊断文件',{chatId:chat,hostId:t.hostId,name:args.name});return r;
      }
      default: throw new Error('未知的管理操作');
    }
  }
  provider(source,envelope,{preview=false}={}) {
    if(this.closed)throw new Error('插件已退出');
    this.finishRemovals();
    const result=this.catalogChange(()=>this.store.syncProvider(source,envelope,{preview}));
    if(!preview)this.record('同步来源资产',{source},'来源插件');
    return result;
  }
  verify(chatId,t,action) {
    if(this.closed)throw new Error('插件已退出');
    this.finishRemovals();
    const fresh=this.checkChatTarget(chatId,this.target(t.hostId,t.identityId));
    if(!fresh.ready || fresh.signature!==t.signature)throw new Error('节点身份或凭据已变更，请重新申请');
    const state=this.grants.check(chatId,fresh);
    if(state.status!=='allowed')throw new Error(state.reason || '当前对话无权接入节点');
    if(action.kind==='connect')return;
    if(action.kind==='command_plan'){
      for(const command of action.commands){
        const policy=this.store.evaluate(t.hostId,command);
        if(!policy.allowed)throw new Error(policy.reason);
      }
      return;
    }
    const policy=transfers.has(action.kind)?this.store.evaluateTransfer(t.hostId,action.kind):this.store.evaluate(t.hostId,action.command);
    if(!policy.allowed)throw new Error(policy.reason);
    if(action.switchCommand){
      const switchPolicy=this.store.evaluate(t.hostId,action.switchCommand);
      if(!switchPolicy.allowed)throw new Error(switchPolicy.reason);
    }
    if(action.rootRevision && action.rootRevision!==this.store.getElevation(t.hostId)?.revision)
      throw new Error('主机切换账号配置已变更，请重新申请');
  }
  async waitForDecision(context,t,action,req) {
    const {chatId,signal,approve}=context;
    const joined=!req.created && req.sameAction && action.kind==='connect';
    if(!req.created && !joined)throw new Error('同一账号已有待处理操作，请在原操作结束后重试');
    let live=true;
    const approvalWindow=new AbortController();
    const approvalSignal=signal?AbortSignal.any([signal,approvalWindow.signal]):approvalWindow.signal;
    if(req.created && typeof approve==='function'){
      const preview=keyboardPreview(this.transport.textTerminal?.(chatId,t.hostId,t.identityId),req.id,action);
      const details={id:req.id,expiresAt:req.expiresAt,kind:action.kind,hostId:t.hostId,identityId:t.identityId,hostName:t.hostName,address:t.address,
        env:t.envId,user:t.user,expectedUser:action.expectedUser,command:readableAction(preview),
        ...(action.rawConfiguration?rawConfigFlags:action.redacted?{redacted:true}:{}),
        ...(t.terminalType==='vrp'?{terminalType:'vrp',view:action.view??null}:{}),
        ...(action.keyboard?{keyboard:true,allowSessionKeyboard:action.allowSessionKeyboard}:{}),...(action.runAs?{runAs:action.runAs}:{}),
        ...(action.kind==='command_plan'?{commands:[...action.commands]}:{}),
        ...(action.allowSessionRemember?{allowSessionRemember:true}:{}),
        scopeOffer:action.scopeOffer,approvalReason:action.approvalReason,riskReview:action.riskReview,startupNotice:this.startupNotice(t.hostId,action),grantAccounts:this.grantAccounts(chatId,t.hostId,action),
        reason:action.keyboard?keyboardNotice:action.kind==='terminal_reply'?'仅向当前任务提交所示应答一次。':action.kind==='connect'?'同一对话后续连接这些账号会沿用此次节点授权。':action.kind==='command_plan'?'只授权本对话在当前终端按顺序分别执行所列命令，每项一次，五分钟有效。':'本次确认仅用于在当前共享终端执行所示命令。'};
      Promise.resolve().then(()=>approve(details,approvalSignal)).then(decision=>{
        if(!live || this.closed || signal?.aborted || !(typeof decision==='boolean' || typeof decision?.allow==='boolean'))return;
        this.decideRequest(req.id,decision,chatId,this.target(t.hostId,t.identityId),action,'宿主人工审批');
      }).catch(()=>{ /* Authenticated console can still answer the original request. */ });
    }
    const expires=Date.now()+this.ttl;
    try{
      while(!this.closed && Date.now()<expires){
        signal?.throwIfAborted();
        const r=this.grants.getRequest(req.id);
        if(!r || r.status!=='pending'){
          const target=this.target(t.hostId,t.identityId);
          if(joined){
            if(r && ['approved','consumed'].includes(r.status) && this.grants.check(chatId,target).status==='allowed')return {allowed:true};
            throw new Error('节点接入未获批准或授权已失效');
          }
          const result=this.grants.consume(req.id,chatId,target,action);
          if(!result.allowed)throw new Error(result.reason || '授权未获准或申请已失效');
          return result;
        }
        await sleep(150,undefined,{signal});
      }
      throw new Error('授权等待已结束，本次调用尚未发往节点');
    } finally {
      live=false;
      approvalWindow.abort();
      if(!this.closed && req.created)this.grants.cancel(req.id,chatId);
    }
  }
  async waitForIdle(initial,verify,signal) {
    const deadline=performance.now()+this.terminalReadyTimeoutMs;
    let row=initial;
    let waited=false;
    while(true){
      signal.throwIfAborted();
      if(row.controlMode==='manual')throw new Error('人工接管中，请等待操作者交还 AI，命令尚未发送');
      if(row.state!=='open' || !row.effectiveUser || row.terminalState==='private' || row.terminalState==='untracked')
        throw new Error('终端当前身份尚未核实，本次命令未发送');
      if(row.identityEpoch!==initial.identityEpoch || row.effectiveUser!==initial.effectiveUser)
        throw new Error('等待期间终端身份已改变，本次命令未发送');
      if(!row.terminalState || row.terminalState==='ready'){
        verify();
        return {row,changedDirectory:waited && row.cwd!==initial.cwd};
      }
      if(!['editing','busy'].includes(row.terminalState))throw new Error('共享终端尚未就绪，本次命令未发送');
      const remaining=deadline-performance.now();
      if(remaining<=0)throw new Error('等待操作者或前台程序归还共享终端超时，命令未发送。请用 env_terminal_state 查看原任务；若仍在子命令行，请在共享终端确认并退出该层，勿向 env_interact 投递脚本');
      waited=true;
      await sleep(Math.min(100,Math.ceil(remaining)),undefined,{signal});
      if(performance.now()>=deadline)throw new Error('等待操作者或前台程序归还共享终端超时，命令未发送。请用 env_terminal_state 查看原任务；若仍在子命令行，请在共享终端确认并退出该层，勿向 env_interact 投递脚本');
      row=this.transport.getShared(initial.id);
      if(!row)throw new Error('原共享终端已断开，本次命令未发送');
    }
  }
  async textOperation(context,t,owner,op,args){
    const write=op==='interact';
    const settings=waitSettings(args,write?30:0);
    const row=this.transport.textTerminal?.(owner.chatId,t.hostId,t.identityId);
    const verifyAccess=()=>{
      context.signal?.throwIfAborted();
      if(context.authorize && !context.authorize())throw new Error('当前工作区授权已变化');
      this.verify(owner.chatId,t,{kind:'connect'});
    };
    verifyAccess();
    const run=row?.textRun;
    const response=result=>{
      const session=row?this.transport.publicRow(row):null;
      if(session){
        session.loginUser=t.user;
        session.user=session.effectiveUser??null;
        if(result.status==='completed' && session.terminalState==='ready' && session.controlMode!=='manual' &&
           session.effectiveUser && Number.isSafeInteger(run?.verifiedShellEpoch) && run.verifiedShellEpoch===session.identityEpoch){
          this.grants.rememberTerminal(owner.chatId,t,{connectionId:session.id,effectiveUser:session.effectiveUser,identityEpoch:session.identityEpoch});
          delete run.verifiedShellEpoch;
        }
      }
      return {hostId:t.hostId,identityId:t.identityId,session,result:guideInteraction(result)};
    };
    if(!run || (args.runId!==undefined && args.runId!==run.id)){
      if(write || args.runId!==undefined)throw new Error('原任务不存在或已被替换，未发送输入');
      if(t.terminalType==='vrp'){
        const info=row?.state==='open'?connectionInfo(this.transport.publicRow(row),t.user,'reused'):null;
        return response({terminalType:'vrp',status:info?.status==='ready'?'idle':info?.status??'disconnected',
          hasRun:false,canInput:false,canKeyboard:false,exitCode:null,commandExited:null,output:'',
          devicePrompt:info?.devicePrompt??null,view:info?.view??null,message:info?.message??'设备连接已断开。'});
      }
      return response({status:row?.state!=='open'?'disconnected':row.sharedShell?.manualControl?'taken_over':'idle',
        hasRun:false,output:'',exitCode:null,canInput:false,canKeyboard:false});
    }
    const verifyRun=()=>{
      verifyAccess();
      if(row!==this.transport.textTerminal(owner.chatId,t.hostId,t.identityId) || row.textRun!==run ||
          run.owner.workspaceId!==owner.workspaceId || run.owner.signature!==t.signature)throw new Error('原任务已失效');
      this.verify(owner.chatId,t,{kind:'run',command:run.owner.command});
      const scope=run.owner.requirement;
      if(scope){
        const current=this.exemptions.current();
        if(current.revision!==scope.policyRevision || !this.grants.hasTaskScope(owner.chatId,t,scope) ||
            (scope.rootRevision && this.scopeOffer(t,current)?.rootRevision!==scope.rootRevision))throw new Error('原任务使用的免审配置或授权已变化');
        const plan=current.rules?.readCommand(run.owner.command);
        const planOptions=plan?.whole?{unresolvedPrograms:true}:undefined;
        const decision=plan && this.store.evaluate(t.hostId,run.owner.command,plan.stages,planOptions);
        if(!decision?.allowed)throw new Error(decision?.reason || '原命令的免审范围已改变');
        if(this.store.approvalPolicy(t.hostId,run.owner.command,plan.stages,planOptions).required)
          throw new Error('原命令的强制审批规则已变化');
      }
    };
    verifyRun();
    let from=settings.cursor??(settings.expect?(run.roundStart??0):run.end);
    if(write){
      if(args.runId!==run.id)throw new Error('答复需要本次任务编号 runId');
      const keyboard=Object.hasOwn(args,'inputs');
      if(!keyboard && run.mode==='native')throw new Error('原生任务仅在 canKeyboard=true 时接受 inputs 序列。请查询当前状态，不要重跑已启动的命令');
      if(!keyboard && run.mode==='isolated' && run.state==='running' && run.replyEcho===false && !args.inputToken)
        throw new Error('远端未确认输入回显，请在共享终端处理私密输入');
      const token=required(args.inputToken,'当前输入凭据');
      const verifyInput=()=>{
        verifyRun();
        if(row.state!=='open' || row.sharedShell.identityEpoch!==run.owner.identityEpoch ||
            row.sharedShell.effectiveUser!==run.owner.expectedUser ||
            (run.owner.rootProfile && this.store.getElevation(t.hostId)?.revision!==run.owner.rootProfile))
          throw new Error('账号状态已变化，未发送输入');
        if(run.owner.planId)this.commandPlans.verify(this.commandPlans.lookup(run.owner.planId,owner));
      };
      if(keyboard){
        from=await sendKeyboard(this,context,t,row,run,args,verifyInput);
      }else{
        const answer=answerFrom(args);
        const verifyReply=()=>{verifyInput();run.checkInput(token);};
        verifyReply();
        const canSend=await row.worker.call('run.input',{action:'state',runId:run.id});
        verifyReply();
        if(canSend!==true)throw new Error('远端未确认此任务处于可回显输入状态，请在共享终端处理私密输入');
        const draft=run.nextDraft(answer);
        if(!run.isFormAnswer(draft,answer)){
          const replyOptions=()=>this.exemptions.current().rules?.openAll?{unresolvedPrograms:true}:undefined;
          const recheck=()=>{
            if(!draft.trim())return;
            const policy=this.store.evaluate(t.hostId,draft,null,replyOptions());
            if(!policy.allowed)throw new Error(policy.reason);
          };
          recheck();
          // 免审批规则文件给出不限参数的 ALL 且本会话已获准配置免审（含管理员切换时须勾选含管理员）时，
          // 自由文本与单个按键应答可按免审路径处理；仍受黑白名单、强制审批规则和独立 AI 风险评估约束。
          const currentPolicy=this.exemptions.current();
          const replyOffer=this.scopeOffer(t,currentPolicy);
          const replyUser=row.sharedShell.effectiveUser;
          const replyNeedsRoot=replyUser!==t.user;
          const replyScopeRequirement=replyOffer && (!replyNeedsRoot || (replyUser==='root' && !!replyOffer.rootRevision))
            ? {kind:replyOffer.kind,policyRevision:replyOffer.policyRevision,...(replyNeedsRoot?{rootRevision:replyOffer.rootRevision}:{})}
            : null;
          const checkReplyApproval=()=>{
            if(draft.trim())return this.store.approvalPolicy(t.hostId,draft,null,replyOptions());
            const settings=this.store.approvalSettings();
            return {required:settings.forceAllApproval,reason:settings.forceAllApproval?'全量人工审批':'',aiReviewEnabled:settings.aiReviewEnabled};
          };
          const replyApproval=checkReplyApproval();
          let canExemptReply=!!replyScopeRequirement &&
            this.grants.hasTaskScope(owner.chatId,t,replyScopeRequirement) &&
            currentPolicy.rules?.coversReply?.(draft)===true &&
            !replyApproval.required;
          let replyRisk;
          if(canExemptReply && replyApproval.aiReviewEnabled){
            let risk={level:'unknown',reason:'未获得独立风险评估结果'};
            if(typeof context.reviewRisk==='function'){
              try{
                const result=await context.reviewRisk({
                  command:draft.trim()?draft:answer.label,
                  purpose:'交互式任务应答（原命令：'+run.owner.command+'）',
                  expectedUser:replyUser,
                  cwd:row.sharedShell.cwd??null
                },context.signal);
                if(['low','high','unknown'].includes(result?.level) && typeof result.reason==='string')
                  risk={level:result.level,reason:result.reason.slice(0,500)};
              }catch{context.signal?.throwIfAborted();}
            }
            verifyReply();
            recheck();
            replyRisk=risk;
            this.record('AI 命令风险评估',{chatId:owner.chatId,hostId:t.hostId,command:run.owner.command,reply:draft.slice(0,240),...risk},'AI');
            const latestPolicy=this.exemptions.current();
            const latestOffer=this.scopeOffer(t,latestPolicy);
            const latestApproval=checkReplyApproval();
            canExemptReply=risk.level==='low' &&
              latestPolicy.revision===currentPolicy.revision &&
              !!latestOffer && (!replyNeedsRoot || latestOffer.rootRevision===replyScopeRequirement.rootRevision) &&
              this.grants.hasTaskScope(owner.chatId,t,replyScopeRequirement) &&
              latestPolicy.rules?.coversReply?.(draft)===true &&
              !latestApproval.required;
          }
          if(canExemptReply){
            this.record('免审自由文本应答',{chatId:owner.chatId,hostId:t.hostId,identityId:t.identityId,
              command:run.owner.command,reply:draft.slice(0,240),expectedUser:replyUser,policyRevision:currentPolicy.revision},'AI');
          }else{
            const action={kind:'terminal_reply',command:run.owner.command,expectedUser:replyUser,
              runId:run.id,terminalId:row.id,inputToken:token,prompt:run.lastLine.slice(-240),
              replyLabel:answer.label+(run.draft?'（当前已输入 '+JSON.stringify(run.draft)+'）':''),
              ...(replyApproval.required?{approvalReason:replyApproval.reason}:{}),
              ...(replyRisk?{riskReview:replyRisk}:{})};
            const request=this.grants.request(owner.chatId,t,action);
            if(request.status!=='pending')throw new Error(request.reason || '本次自由文本应答尚未获准');
            await this.waitForDecision(context,t,action,request);
            verifyReply();
            recheck();
          }
        }
        from=run.end;
        await this.transport.sendTextReply(row,run,token,answer,draft);
      }
      run.roundStart=from;
    }
    const cursor=settings.cursor??(write?from:undefined);
    let result=await run.wait({...settings,cursor},{from,query:!write,signal:context.signal});
    verifyRun();
    // A nested Bash is evidence of a foreground shell, not evidence that it
    // is reading commands. Never inject a probe into a running application.
    if(!write && run.mode==='native' && run.state==='running' && !run.exiting && row.sharedShell?.shellPid){
      const shell=row.sharedShell,epoch=shell.inputEpoch;
      const front=await row.worker.call('switch.foreground',{},1800).catch(()=>null);
      verifyRun();
      if(run.state!=='running' || run.exiting || shell.inputEpoch!==epoch)
        return response({...run.snapshot('state',settings.cursor,true),canKeyboard:false});
      if(front && Number.isSafeInteger(front.shellPid) && front.shellPid!==shell.shellPid){
        result.foregroundShell={pid:front.shellPid,user:front.effectiveUser,ready:false};
        result.message='已发现另一层 Bash，尚未确认其可接收命令。请在共享终端核对，勿重发原命令。';
      }
    }
    result=await inputState(row,run,result,cursor,true);
    verifyRun();
    return response(result);
  }
  async ai(context,op,args={}) {
    if(this.closed)throw new Error('插件已退出');
    this.finishRemovals();
    const chatId=required(context?.chatId,'对话标识');
    context.signal?.throwIfAborted();
    if(context.authorize && !context.authorize())throw new Error('对话未获分配到此工作区');
    const workspaceId=context.workspaceId;
    if(this.workspaceAdmin){
      if(!workspaceId || this.workspaceAdmin.workspaceForChat(chatId)!==workspaceId)throw new Error('对话未获分配到此工作区');
      this.grants.assignChat(chatId,context.label||chatId,workspaceId);
    }else this.grants.registerChat(chatId,context.label||chatId);
    const catalog=workspaceId?this.catalogForWorkspace(workspaceId):this.store.snapshot();
    if(op==='inventory')return chatInventory(catalog,targetsFrom,this.grants,chatId,args);
    if(op==='targets')return targetsFrom(catalog).map(t=>({hostId:t.hostId,identityId:t.identityId,name:t.hostName,env:t.envId,user:t.user,terminalType:t.terminalType,canSwitchRoot:t.canSwitchRoot,
      ready:t.ready||(catalog.firstUseTrust===true&&t.hasCredential),hostKeyStatus:t.hasHostKey?'pinned':catalog.firstUseTrust===true?'first-use-auto':'unverified',credentialConfigured:t.hasCredential,access:this.grants.check(chatId,t).status}));
    if(op==='elevate')throw new Error('切换工具已更新，请使用 env_switch_root 切换当前终端');
    if(Object.hasOwn(args,'runAs'))throw new Error('runAs 已移除。请使用 env_switch_root 切换管理员，再用 env_run 在当前身份执行');
    if(!['policy','shortcuts','connect','approve_plan','run','terminal_state','interact','switch_root',...transfers].includes(op))throw new Error('未知的对话操作');
    let t=targetsFrom(catalog).find(row=>row.hostId===args.hostId && row.identityId===args.identityId);
    if(!t)throw new Error('指定的节点或登录身份不存在');
    let access=this.grants.check(chatId,t);
    if(access.status==='denied')throw new Error(access.reason);
    const device=t.terminalType==='vrp';
    if(device)checkVrpOperation(op,args);
    if(op==='policy'){
      const command=required(args.command,'命令',2048);
      const policy=this.store.evaluate(t.hostId,command);
      if(!device || !policy.allowed)return policy;
      return {...policy,terminalType:'vrp',approval:this.store.approvalPolicy(t.hostId,policy.command)};
    }
    if(op==='shortcuts')return this.store.listShortcuts(t.hostId).map(({name,command})=>({name,command}));
    let owner={chatId,workspaceId,hostId:t.hostId,identityId:t.identityId,signature:t.signature};
    if(op==='terminal_state' || op==='interact')return this.textOperation(context,t,owner,op,args);
    if(op==='run' && args.mode!==undefined && !['native','isolated'].includes(args.mode))
      throw new Error('mode 仅支持 native（原生）或 isolated（隔离交互），命令未发送');
    const reading=op==='run'?waitSettings(args):null;
    let approvedPlan;
    if(Object.hasOwn(args,'planId')){
      if(op!=='run')throw new Error('只有执行命令时才能使用命令组编号');
      approvedPlan=this.commandPlans.lookup(required(args.planId,'命令组编号'),owner);
    }
    if(!t.hasCredential || (!t.hasHostKey && catalog.firstUseTrust!==true))checkLoginSetup(t);
    const profile=device?null:this.store.getElevation(t.hostId);
    let action={kind:op};
    if(op==='switch_root'){
      // A root login needs no transition; the foreground UID is verified below.
      action=profile?.user==='root'?{kind:'elevate',command:profile.command,rootRevision:profile.revision,runAs:'root'}:{kind:'elevate'};
    }else if(op==='run'){
      const command=required(args.command,'命令',2048);
      if(command.trim()===profile?.command)throw new Error('主机配置的身份切换命令请通过 env_switch_root 发起，当前命令未发送');
      const policy=this.store.evaluate(t.hostId,command);
      if(!policy.allowed)throw new Error(policy.reason);
      if(args.mode==='isolated' && (persistentBashSpec(command) || command.trim()==='exit'))
        throw new Error('持续切换账号或退出命令行请使用 native 模式，命令未发送');
      action={kind:'run',command:device?policy.command:command,mode:args.mode??'native'};
      if(device && (policy.rawConfiguration || policy.redacted)){
        if(!this.transport.startTextRun)throw new Error('当前终端后端不支持受管配置查询，命令未发送');
        Object.assign(action,policy.rawConfiguration?rawConfigFlags:{redacted:true});
      }
    }else if(op==='approve_plan'){
      const commands=reviewedCommands(args.commands);
      if(profile && commands.some(command=>command.trim()===profile.command))
        throw new Error('请先单独切换管理员，再为当前账号申请命令组');
      for(const command of commands){
        const policy=this.store.evaluate(t.hostId,command);
        if(!policy.allowed)throw new Error(policy.reason);
      }
      action={kind:'command_plan',commands};
    }else if(transfers.has(op)){
      const policy=this.store.evaluateTransfer(t.hostId,op);
      if(!policy.allowed)throw new Error(policy.reason);
      const path=op==='files.list'?'.':required(args.path,'交换文件名');
      if(path!=='.' && !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}\.(txt|log|json|csv)$/i.test(path))throw new Error('交换区仅接受单层文本文件名');
      action.path=path;
      if(op==='files.write'){
        const bytes=fileData(args.data);action.size=bytes.length;action.sha256=createHash('sha256').update(bytes).digest('hex');
      }
    }
    if(!t.hasHostKey){
      t=await this.trustFirstUse(context,t);
      access=this.grants.check(chatId,t);
      if(access.status==='denied')throw new Error(access.reason);
      owner={...owner,signature:t.signature};
    }
    checkLoginSetup(t);
    const controller=new AbortController();
    const call={hostId:t.hostId,identityId:t.identityId,chatId,workspaceId,command:action.command,commands:action.commands,kind:action.kind,
      controller,needsRootProfile:action.kind==='elevate'};
    this.activeCommands.add(call);
    const signal=context.signal?AbortSignal.any([context.signal,controller.signal]):controller.signal;
    const liveContext={...context,signal};
    let commandExpires,transitionKey,planClaimed=false;
    const verifyCaller=()=>{
      signal.throwIfAborted();
      if((this.workspaceAdmin && this.workspaceAdmin.workspaceForChat(chatId)!==workspaceId) ||
         (context.authorize && !context.authorize()))throw new Error('对话已离开本工作区或结束');
    };
    const verifyAccess=operation=>{
      verifyCaller();
      this.verify(chatId,t,operation);
    };
    const verify=operation=>{
      if(commandExpires && commandExpires<=Date.now())throw new Error('本次命令确认已超时，请重新发起');
      verifyAccess(operation);
    };
    const confirm=async operation=>{
      signal.throwIfAborted();
      const request=this.grants.request(chatId,t,operation);
      if(request.status==='allowed')return;
      if(request.status!=='pending')throw new Error(request.reason || '接入被拒绝');
      if(request.created)call.requestId=request.id;
      try{
        const consent=await this.waitForDecision(liveContext,t,operation,request);
        if(consent.expiresAt)commandExpires=consent.expiresAt;
      }
      finally{delete call.requestId;}
    };
    const previous=this.grants.lastTerminal(chatId,t);
    const connect=device?{kind:'connect',terminalType:'vrp'}:{kind:'connect'};
    const initialOffer=this.scopeOffer(t);
    if(initialOffer)connect.scopeOffer=initialOffer;
    if(access.status==='ask' && this.grants.getMode(t.hostId)==='ask'){
      connect.accountScope=accountScope(this.grantCandidates(chatId,t.hostId));
    }
    try{
      let planTerminal;
      if(approvedPlan){
        // A reviewed step only uses the original terminal. Never open a replacement.
        verify(connect);
        planTerminal=this.transport.listAI().find(row=>row.id===approvedPlan.terminalId && row.state==='open');
        if(!planTerminal){
          this.commandPlans.remove(approvedPlan);throw new Error('命令组对应的连接已经结束，命令未发送');
        }
      }else await confirm(connect);
      verify(connect);
      const target=this.endpoint(t);
      if(transfers.has(op)){
        verify(action);
        const result=await this.transport.filesForTarget(target,chatId,op.slice(6),{path:action.path,data:args.data},()=>verify(action));
        verifyAccess(action);
        this.record('对话调用完成',{chatId,hostId:t.hostId,identityId:t.identityId,action:readableAction(action)},'AI');
        return {hostId:t.hostId,identityId:t.identityId,host:t.hostName,loginUser:t.user,user:t.user,result};
      }

      const linkState=(id,existing=false)=>!previous?(existing?'reused':'new'):previous.connectionId===id?'reused':'rebuilt';
      const reply=(row,result,{remember=true}={})=>{
        verifyAccess(connect);
        const session={connectionId:row.id,connectionState:linkState(row.id,row.alreadyConnected),loginUser:t.user,effectiveUser:row.effectiveUser??null,
          ...(device?{terminalType:'vrp',view:row.view??null,pendingConfiguration:!!row.pendingConfiguration,devicePrompt:row.devicePrompt??null}:{}),
          cwd:row.cwd??null,terminalState:row.terminalState??null,...(row.controlMode?{controlMode:row.controlMode}:{})};
        if(remember && row.effectiveUser && Number.isSafeInteger(row.identityEpoch))
          this.grants.rememberTerminal(chatId,t,{connectionId:row.id,effectiveUser:row.effectiveUser,identityEpoch:row.identityEpoch});
        return {hostId:t.hostId,identityId:t.identityId,host:t.hostName,loginUser:t.user,user:session.effectiveUser,session,result};
      };
      const transitionId=id=>JSON.stringify([chatId,t.hostId,t.identityId,id]);
      const transitioning=row=>row && (row.rootSwitchPending || this.rootTransitions.has(transitionId(row.id)));
      const progress=row=>reply(row,{status:'switching',commandSent:false,message:'同一终端已在处理切换，请等待原调用或查看终端，无需重复发起'},{remember:false});
      if(op==='switch_root'){
        const existing=this.transport.listAI().find(row=>row.chatId===chatId && row.hostId===t.hostId &&
          row.identityId===t.identityId && row.state==='open');
        if(transitioning(existing))return progress(existing);
      }
      const connected=planTerminal ?? await this.transport.sharedTerminal(target,chatId,()=>verify(connect),{inspectExisting:op==='connect'});
      if(op==='connect'){
        const info=connectionInfo(connected,t.user,linkState(connected.id,connected.alreadyConnected),transitioning(connected));
        return reply(info,info,{remember:info.status==='ready'});
      }
      if(op==='switch_root' && transitioning(connected))return progress(connected);
      const connectionState=linkState(connected.id);
      if(device){
        if(connected.devicePrompt || connected.controlMode==='manual' || connected.promptIssue)
          throw new Error('华为 VRP 等待操作者处理，请核对原终端，未发送新命令。');
        if(connected.terminalState!=='ready')
          throw new Error('华为 VRP 终端尚未空闲，请用 env_terminal_state 续查原任务，未发送新命令。');
        requireVrpQuery(action.command,connected.view);
      }

      // The last state shown to the conversation is durable across service restarts.
      // A request prepared against an earlier terminal or principal must not execute on its replacement.
      if(op==='run' && !approvedPlan && previous && (connectionState==='rebuilt' || (connected.effectiveUser &&
         (connected.effectiveUser!==previous.effectiveUser || connected.identityEpoch!==previous.identityEpoch)))) {
        const message=connectionState==='rebuilt'?'连接已重建，原终端的身份、工作目录和变量已失效。':'共享终端的当前身份已改变。';
        return reply(connected,{status:'context_changed',commandSent:false,message:message+'本次命令未发送，请先用 env_connect 核对当前状态。'},{remember:false});
      }

      if(op==='switch_root'){
        transitionKey=transitionId(connected.id);
        this.rootTransitions.set(transitionKey,call);
      }
      const {row:terminal,changedDirectory}=await this.waitForIdle(connected,()=>verify(connect),signal);
      if(op==='switch_root' && terminal.effectiveUser==='root'){
        if(terminal.effectiveUid!==0 || !await this.transport.verifyRootReady(terminal.id))
          throw new Error('当前前台管理员命令行尚未核验，未发送切换命令');
        verify(connect);
        const current=this.transport.getShared(terminal.id);
        if(!current || current.state!=='open' || current.effectiveUser!=='root' || current.effectiveUid!==0 ||
           current.identityEpoch!==terminal.identityEpoch || current.inputEpoch!==terminal.inputEpoch ||
           (current.terminalState && current.terminalState!=='ready'))throw new Error('核验期间终端已改变，请重新确认当前身份');
        return reply(current,{status:'ready',effectiveUid:0,effectiveUser:'root',alreadyRoot:true,
          commandSent:false,message:'已连接，当前用户是 root，无需重复切换。'});
      }
      if(op==='switch_root' && !action.command)throw new Error('该主机尚未配置切换到 root 的命令');
      const expectedUser=terminal.effectiveUser;
      const snapshot={expectedUser,identityEpoch:terminal.identityEpoch,inputEpoch:terminal.inputEpoch};
      Object.assign(action,{terminalId:terminal.id,...snapshot});
      if(device){
        requireVrpQuery(action.command,terminal.view);
        const commandContext=deviceApprovalContext(terminal);
        if(!commandContext)throw new Error('设备终端未就绪，命令未发送');
        Object.assign(action,{terminalType:'vrp',view:terminal.view,commandContext});
      }
      if(action.kind==='command_plan' && expectedUser==='root')call.needsRootProfile=true;
      const assertCurrent=()=>{
        verify(action);
        const now=this.transport.getShared(terminal.id);
        if(device && (now?.terminalType!=='vrp' || now.view!==action.view || now.devicePrompt || now.controlEpoch!==terminal.controlEpoch))
          throw new Error('华为 VRP 视图、提示或输入权已改变，命令未发送');
        if(now?.controlMode==='manual' || (now?.terminalState && now.terminalState!=='ready'))throw new Error('共享终端正由操作者或前台程序使用，命令尚未发送');
        if(!now || now.state!=='open' || now.effectiveUser!==expectedUser || now.identityEpoch!==snapshot.identityEpoch || now.inputEpoch!==snapshot.inputEpoch)
          throw new Error('共享终端的身份或输入已改变，本次命令未发送，请重新发起');
      };
      assertCurrent();
      if(op==='approve_plan'){
        await confirm(action);
        assertCurrent();
        const result=this.commandPlans.open(owner,action.commands,terminal);
        return reply(terminal,result);
      }
      if(approvedPlan){
        this.commandPlans.claim(approvedPlan,action.command,terminal);
        planClaimed=true;
      }
      const policy=this.exemptions.current();
      const plan=!device && op==='run'?policy.rules?.readCommand(action.command):null;
      const policyOptions=!device && (plan?.whole || (op==='run' && policy.rules?.all))?{unresolvedPrograms:true}:undefined;
      const offer=this.scopeOffer(t,policy);
      const needsRoot=op==='switch_root' || expectedUser!==t.user;
      const approval=this.store.approvalPolicy(t.hostId,action.command,plan?.stages,policyOptions);
      const forcedReview=approval.required || action.redacted===true ||
        (action.rawConfiguration===true && approval.autoApproveDisplay!==true);
      // No persisted grant and no dependence on Bash exemptions. A previous
      // exact approval must not skip a newly enabled independent risk review.
      const autoKind=device && op==='run' && !forcedReview?deviceAutoApproval(approval):null;
      let mustReview=forcedReview;
      if(forcedReview){
        action.approvalReason=approval.reason;
        this.record('强制人工审批规则命中',{chatId,hostId:t.hostId,command:action.command,scope:approval.scope??'global',ruleIndex:approval.ruleIndex??null,reason:approval.reason},'system');
      }
      const approvalKey={effectiveUser:expectedUser,command:action.command,commandContext:action.commandContext};
      const hasRememberedCommand=()=>op==='run' && !forcedReview && this.grants.hasApprovedCommand(chatId,t,approvalKey);
      const reusedApproval=!approvedPlan && !autoKind && !changedDirectory && hasRememberedCommand();
      if(!approvedPlan && op==='run' && !forcedReview && !reusedApproval && approval.aiReviewEnabled){
        const purpose=typeof args.purpose==='string'?args.purpose.slice(0,1000):'';
        let risk={level:'unknown',reason:'未获得独立风险评估结果'};
        if(typeof context.reviewRisk==='function'){
          try {
            const result=await context.reviewRisk({command:action.command,purpose,expectedUser,cwd:terminal.cwd,
              ...(device?{terminalType:'vrp',view:terminal.view}:{})},signal);
            if(['low','high','unknown'].includes(result?.level) && typeof result.reason==='string')
              risk={level:result.level,reason:result.reason.slice(0,500)};
          }catch(error){signal.throwIfAborted();}
        }
        assertCurrent();
        action.riskReview=risk;
        this.record('AI 命令风险评估',{chatId,hostId:t.hostId,command:action.command,...risk},'AI');
        if(risk.level!=='low')mustReview=true;
      }
      const autoApproved=!!autoKind && !mustReview && !changedDirectory;
      const autoAudit=!autoApproved?{}:autoKind==='diagnostic'?{autoApprovedDiagnostic:true}:{autoApprovedDisplay:true};
      const canOffer=!mustReview && offer && (!needsRoot || !!offer.rootRevision) &&
        (op==='switch_root'?expectedUser===t.user:!!plan && (expectedUser===t.user || expectedUser==='root'));
      const requirement=canOffer?{kind:offer.kind,policyRevision:offer.policyRevision,...(needsRoot?{rootRevision:offer.rootRevision}:{})}:null;
      const hasScope=()=>!!requirement && this.grants.hasTaskScope(chatId,t,requirement);
      const verifyPlannedCommands=()=>{
        if(!plan && !policyOptions)return;
        const decision=this.store.evaluate(t.hostId,action.command,plan?.stages,policyOptions);
        if(!decision.allowed)throw new Error(decision.reason);
      };
      if((canOffer || policyOptions) && !approvedPlan)verifyPlannedCommands();
      if(canOffer)action.scopeOffer=offer;
      if(op==='run' && !approvedPlan && !forcedReview && !autoKind && (!device || !mustReview))action.allowSessionRemember=true;
      const verifyScoped=()=>{
        verify(action);
        const latestPolicy=this.exemptions.current();
        if(latestPolicy.revision!==requirement.policyRevision || !hasScope() ||
          (needsRoot && this.scopeOffer(t,latestPolicy)?.rootRevision!==requirement.rootRevision))
          throw new Error('已批准的执行范围或切换配置已变更，本次操作未发送');
        verifyPlannedCommands();
        if(this.store.approvalPolicy(t.hostId,action.command,plan?.stages,policyOptions).required)
          throw new Error('强制审批规则已变化，本次操作未发送');
      };
      const verifyRemembered=()=>{
        verify(action);
        verifyPlannedCommands();
        if(this.store.approvalPolicy(t.hostId,action.command,plan?.stages,policyOptions).required)
          throw new Error('强制审批规则已变化，本次操作未发送');
        if(!this.grants.hasApprovedCommand(chatId,t,approvalKey))
          throw new Error('本会话对该命令的复用授权已撤销或失效，本次操作未发送');
      };
      const verifyDeviceApproval=()=>{
        const latest=this.store.approvalPolicy(t.hostId,action.command);
        if(deviceAutoApproval(latest)!==autoKind || (latest.aiReviewEnabled && action.riskReview?.level!=='low'))
          throw new Error('设备命令的免审条件已变化，已停止发送，请重新核对审批策略');
      };
      let scoped=!approvedPlan && !reusedApproval && hasScope();
      if(!approvedPlan && !reusedApproval && !scoped && !autoApproved){
        const exact=context.consumeUserCommand?.({chatId,hostId:t.hostId,identityId:t.identityId,
          user:op==='switch_root'?'root':expectedUser,command:action.command})===true;
        if(mustReview || changedDirectory || !exact)await confirm(action);
        scoped=hasScope();
      }
      assertCurrent();
      const verifyDispatch=()=>{
        if(device)assertCurrent();
        if(approvedPlan)this.commandPlans.verify(approvedPlan);
        if(autoApproved)verifyDeviceApproval();
        else if(scoped)verifyScoped();
        else if(reusedApproval)verifyRemembered();
        else {
          verify(action);
          if(policyOptions)verifyPlannedCommands();
        }
      };
      const options={...snapshot,verify:verifyDispatch,signal,
        ...(device?{verifyPage:()=>{
          if(reusedApproval)verifyRemembered();
          else verify(action);
          if(autoApproved)verifyDeviceApproval();
          const current=this.transport.getShared(terminal.id);
          if(deviceApprovalContext(current)!==action.commandContext)throw new Error('设备操作上下文已变化，已停止自动翻页');
        }}:{}),
        ...(scoped && plan?{displayCommand:action.command}:{})};
      options.verify();
      let result;
      if(op==='switch_root'){
        const switching=this.switching(t,expectedUser);
        await this.transport.openElevation(terminal.id,target,switching.profile,{},{...options,getPassword:switching.getPassword});
        result=await this.transport.elevationResult(terminal.id,{signal});
        if(result.effectiveUser!=='root' || result.effectiveUid!==0)throw new Error('无法确认当前终端已经切换到管理员');
        // Run in the newly verified interactive Bash, never in a credential prompt
        // or in a subprocess. A readonly site policy must remain intact.
        const root=this.transport.getShared(terminal.id);
        const epoch=root.identityEpoch;
        if(root.effectiveUser!=='root' || root.effectiveUid!==0)throw new Error('管理员命令行已退出，请核对当前账号');
        let disabled=false;
        try{
          const setup=await this.transport.runShared(terminal.id,
            '[[ ${TMOUT-} == 0 ]] || builtin declare TMOUT=0 || :; [[ ${TMOUT-} == 0 ]] && :',
            {expectedUser:'root',identityEpoch:epoch,inputEpoch:root.inputEpoch,verify:verifyDispatch,signal,timeoutMs:5000});
          disabled=setup.exitCode===0;
        }catch{
          signal.throwIfAborted();
        }
        const current=this.transport.getShared(terminal.id);
        if(current.identityEpoch!==epoch || current.effectiveUser!=='root' || current.effectiveUid!==0)
          throw new Error('设置空闲超时时管理员身份已变化，请核对当前终端');
        result={...result,tmoutDisabled:disabled,...(!disabled?{warning:'已切换到管理员，但未确认 TMOUT=0 生效。变量可能只读或终端忙，空闲后仍可能退回原账号。'}:{})};
        this.record('管理员终端空闲超时设置',{chatId,hostId:t.hostId,identityId:t.identityId,tmoutDisabled:disabled},'system');
      }else{
        const command=scoped?plan.shellCommand:action.command;
        if(this.transport.startTextRun){
          const runOwner={...owner,mode:action.mode,terminalId:terminal.id,command:action.command,kind:'run',expectedUser,
            identityEpoch:snapshot.identityEpoch,needsRootProfile:needsRoot,requirement:scoped?requirement:null,
            rootProfile:needsRoot?profile?.revision:null,planId:approvedPlan?.planId};
          const {run,finished}=this.transport.startTextRun(terminal.id,command,options,runOwner);
          if(device)context.trackDeviceTask?.(finished);
          if(approvedPlan){
            planClaimed=false;
            finished.then(value=>this.commandPlans.finish(approvedPlan,value,this.transport.getShared(terminal.id)))
              .catch(()=>this.commandPlans.remove(approvedPlan));
          }
          result=await run.wait(reading,{signal});
          verifyAccess(connect);
          const row=this.transport.textTerminal(chatId,t.hostId,t.identityId);
          if(!row || row.id!==terminal.id)throw new Error('原终端已结束，命令结果未知');
          result=await inputState(row,run,result,reading.cursor);
          verifyAccess(connect);
          this.record(result.status==='completed'?'对话调用完成':'对话终端任务状态',
            {chatId,hostId:t.hostId,identityId:t.identityId,command:action.command,mode:run.mode,dispatch:run.dispatch,runId:run.id,status:result.status,scoped,
              ...(device?{terminalType:'vrp',view:action.view}:{}),
              ...autoAudit,
              ...(action.rawConfiguration?rawConfigFlags:action.redacted?{redacted:true,redactedLines:result.redactedLines??0}:{}),
              ...(reusedApproval?{reusedApproval:true}:{}),
              ...(plan?.whole?{wholeCommand:true}:{}),...(plan?.unchecked?{uncheckedCommand:true}:{})},'AI');
          return reply(this.transport.publicRow(row),guideInteraction(result));
        }
        result=await this.transport.runShared(terminal.id,command,options);
      }
      const after=this.transport.getShared(terminal.id);
      if(approvedPlan){
        this.commandPlans.finish(approvedPlan,result,after);
        planClaimed=false;
      }
      const response=reply(after,result);
      this.record('对话调用完成',{chatId,hostId:t.hostId,identityId:t.identityId,action:readableAction(action),scoped,
        ...autoAudit,...(reusedApproval?{reusedApproval:true}:{}),...(scoped?{policyRevision:requirement.policyRevision}:{}),...(plan?.whole?{wholeCommand:true}:{}),...(plan?.unchecked?{uncheckedCommand:true}:{}),...(approvedPlan?{planId:approvedPlan.planId}:{})},'AI');
      return response;
    }catch(error){
      if(planClaimed)this.commandPlans.remove(approvedPlan);
      if(!this.closed)this.record('对话调用未完成',{chatId,hostId:t.hostId,identityId:t.identityId,action:readableAction(action)},'AI');
      // A delayed transport error can also contain node information (for
      // example a changed host key). Withhold it when its audience changed.
      if(this.workspaceAdmin)verifyCaller();
      throw error;
    }finally{
      if(transitionKey && this.rootTransitions.get(transitionKey)===call)this.rootTransitions.delete(transitionKey);
      this.activeCommands.delete(call);
    }
  }
  async close() {
    this.inventory?.close();
    if(this.closed)return;
    this.closed=true;
    this.cancelActiveCommands(()=>true);
    this.hostKeys.clear();
    try {await this.transport.shutdown();} finally {this.grants.close();this.store.close();this.leaseLock.close();}
  }
}
