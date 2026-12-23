// This describes local configuration only. Existence, UID and remote permissions are checked when executing.
export function canSwitchRoot(login,profile) {
  return login==='root' || (profile?.user==='root' && !!profile.command);
}

// Inventory is workspace-owned data. Only explicitly projected fields may reach the model.
const pageSize=25;
export function chatInventory(catalog,targetsFor,grants,chatId,args) {
  const {envId,query='',cursor='0'}=args;
  if (typeof query!=='string' || query.length>250 ||
      (envId!==undefined && (typeof envId!=='string' || envId.length>120)) ||
      typeof cursor!=='string' || !/^(?:0|[1-9]\d{0,7})$/.test(cursor)) throw new Error('清单筛选或游标无效');
  const offset=Number(cursor), needle=query.trim().toLowerCase();
  const matches=value=>value.toLowerCase().includes(needle);
  const envs=new Map(catalog.environments.map(env=>[env.id,env]));
  if (envId!==undefined && !envs.has(envId)) throw new Error('工作区中不存在该环境，请先查询环境清单');
  const counts=new Map();
  const found=catalog.hosts.filter(h=>{
    if (envId!==undefined && h.envId!==envId) return false;
    counts.set(h.envId,(counts.get(h.envId)??0)+1);
    return !needle || [h.id,h.name,h.address,h.envId,h.terminalType??'bash',envs.get(h.envId)?.name??''].some(matches) ||
      h.identities.some(i=>matches(i.user));
  });
  const matchedEnvs=new Set(found.map(h=>h.envId));
  const matched=catalog.environments.filter(e=>(envId===undefined || envId===e.id) &&
    (!needle || matchedEnvs.has(e.id) || matches(e.name) || matches(e.id)));
  const page=found.slice(offset,offset+pageSize);
  const targetMap=new Map(targetsFor({...catalog,hosts:page}).map(t=>[JSON.stringify([t.hostId,t.identityId]),t]));
  const hosts=page.map(h=>{
    const identities=h.identities.map(i=>{
      const t=targetMap.get(JSON.stringify([h.id,i.id]));
      return {identityId:i.id,user:i.user,isDefault:t.isDefault,credentialConfigured:t.hasCredential,
        access:grants.check(chatId,t).status,ready:t.ready||(catalog.firstUseTrust===true&&t.hasCredential),canSwitchRoot:h.terminalType!=='vrp' && t.canSwitchRoot};
    });
    return {hostId:h.id,name:h.name,envId:h.envId,envName:envs.get(h.envId)?.name,kind:h.kind,terminalType:h.terminalType??'bash',
      address:h.address,port:h.port,defaultIdentityId:h.defaultIdentityId,
      hostKeyStatus:h.hostKey?'pinned':catalog.firstUseTrust===true?'first-use-auto':'unverified',accessMode:grants.getMode(h.id),
      canSwitchRoot:identities.some(i=>i.canSwitchRoot),identities};
  });
  return {environments:matched.slice(offset,offset+pageSize).map(e=>({id:e.id,name:e.name,hostCount:counts.get(e.id)??0})),
    hosts,environmentCount:matched.length,hostCount:found.length,
    nextCursor:offset+pageSize<Math.max(found.length,matched.length)?String(offset+pageSize):null};
}
