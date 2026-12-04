// A model's reconstruction of a user request never constitutes consent.
// Match a live owner-browser submission to the identical message admitted by DSH.
const lifetime = 120_000;
const cleanLine = value => typeof value === 'string' && value.length <= 8192 &&
  !/[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]/u.test(value);

function requestFrom(text) {
  if (!cleanLine(text)) return null;
  const match = /^(?:请\s*)?在\s*(.+?)\s*(?:上)?(?:\s*以\s+([a-z_][a-z0-9_.-]*)\s*)?执行(?:命令)?[\s：:]+(.+)$/u.exec(text.trim());
  if (!match) return null;
  let command=match[3];
  if (command.startsWith('`') && command.endsWith('`') && !command.slice(1,-1).includes('`')) command=command.slice(1,-1);
  return command ? {target:match[1].trim(), account:match[2], command} : null;
}

export class ChatCommandIntents {
  constructor(service, gate, now=Date.now) {
    this.service=service;
    this.gate=gate;
    this.now=now;
    this.submitted=new Map();
    this.admitted=new Map();
  }
  resolve(chatId,request) {
    const workspaceId=this.gate.workspaceFor(chatId);
    if(!workspaceId)return null;
    const targets=this.service.targetsForWorkspace(workspaceId);
    const hosts=new Set(targets.map(t=>t.hostId));
    const active=this.service.transport.listAI().filter(row=>row.chatId===chatId && row.state==='open' && hosts.has(row.hostId));
    const implicit=['这台主机','这个节点','当前节点','该节点'].includes(request.target);
    let candidates=targets.filter(row=>implicit || [row.hostName,row.hostId,row.address].includes(request.target));
    if(implicit && active.length===1) {
      candidates=candidates.filter(row=>row.hostId===active[0].hostId && row.identityId===active[0].identityId);
    } else {
      if(implicit && active.length>1)return null;
      if(new Set(candidates.map(row=>row.hostId)).size!==1)return null;
      const live=active.filter(row=>row.hostId===candidates[0].hostId);
      if(live.length>1)return null;
      candidates=candidates.filter(row=>live.length?row.identityId===live[0].identityId:row.isDefault);
    }
    if(candidates.length!==1)return null;
    const t=candidates[0];
    const existing=active.find(row=>row.hostId===t.hostId && row.identityId===t.identityId);
    const terminal=existing && this.service.transport.getShared?.(existing.id);
    const profile=this.service.store?.getElevation(t.hostId);
    const switching=profile?.command===request.command && !request.account;
    return {chatId,workspaceId,envId:t.envId,hostId:t.hostId,identityId:t.identityId,signature:t.signature,
      user:request.account ?? (switching?profile.user:terminal?.effectiveUser ?? t.user),
      command:request.command,connectionId:existing?.id,identityEpoch:terminal?.identityEpoch,
      switchRevision:switching?profile.revision:undefined};
  }
  clearChat(chatId) {
    this.submitted.delete(chatId);
    this.admitted.delete(chatId);
  }
  clearBinding(envId,workspaceId) {
    for(const map of [this.submitted,this.admitted])for(const [key,row] of map)
      if(row.intent.envId===envId && row.intent.workspaceId===workspaceId)map.delete(key);
  }
  clearHost(hostId) {
    for(const map of [this.submitted,this.admitted])for(const [key,row] of map)
      if(row.intent.hostId===hostId)map.delete(key);
  }
  prune() {
    for(const map of [this.submitted,this.admitted])for(const [key,row] of map)
      if(row.until<=this.now() || this.gate.workspaceFor(key)!==row.intent.workspaceId)map.delete(key);
  }
  submit(chatId,text) {
    this.prune();
    this.submitted.delete(chatId);
    const request=requestFrom(text);
    if(!request || !this.gate.sessionAllowed(chatId))return false;
    const intent=this.resolve(chatId,request);
    if(!intent)return false;
    this.submitted.set(chatId,{text,intent,until:this.now()+lifetime});
    return true;
  }
  observe(session,event) {
    const id=session.id;
    if(event.type==='turn/end' || event.type==='session/disposed') {
      this.admitted.delete(id);
      return;
    }
    if(event.type!=='user/message')return;
    const m=event.data;
    // Runtime context fragments can be committed immediately following the actual user message.
    if(m?.source?.kind!=='user')return;
    this.admitted.delete(id);
    if(!this.gate.sessionAllowed(id) || m.role!=='user' || typeof m.source.rpcId!=='string' ||
        !m.source.rpcId || m.source.principal!=null || m.content?.length!==1 || m.content[0]?.type!=='text')return;
    const text=m.content[0].text;
    const request=requestFrom(text);
    const intent=request && this.resolve(id,request);
    if(intent)this.admitted.set(id,{text,intent,until:this.now()+lifetime});
  }
  consume(expected) {
    this.prune();
    const chatId=expected.chatId, receipt=this.submitted.get(chatId), current=this.admitted.get(chatId);
    if(!receipt || !current || receipt.text!==current.text)return false;
    const intent=receipt.intent;
    if(['chatId','hostId','identityId','user','command'].some(key=>expected[key]!==intent[key]))return false;
    const live=this.resolve(chatId,requestFrom(current.text));
    if(!live || current.intent.workspaceId!==intent.workspaceId || current.intent.envId!==intent.envId ||
        live.workspaceId!==intent.workspaceId || live.envId!==intent.envId || live.hostId!==intent.hostId || live.identityId!==intent.identityId ||
        live.signature!==intent.signature || live.user!==intent.user || live.switchRevision!==intent.switchRevision ||
        (intent.connectionId && (live.connectionId!==intent.connectionId || live.identityEpoch!==intent.identityEpoch)))return false;
    this.submitted.delete(chatId);
    this.admitted.delete(chatId);
    return true;
  }
}
