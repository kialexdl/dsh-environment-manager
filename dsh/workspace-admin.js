// Binding is an owner operation. A missing registry entry can still be unbound by its saved id.
export function bindWorkspaceAdmin(service,gate,intents) {
  const deliveries=new Set();
  const ws=w=>({id:w.id,name:w.name || w.title || w.path || w.id,path:w.path || ''});
  const environment=envId=>{
    if(typeof envId!=='string' || !envId || !service.store.getEnvironment(envId))throw new Error('请选择已登记的环境');
  };
  service.workspaceAdmin={
    workspaceForChat:chatId=>gate.workspaceFor(chatId),
    invalidateHostIntents(hostId) {
      intents?.clearHost(hostId);
      for(const row of deliveries)if(row.hostIds.has(hostId))row.controller.abort();
    },
    // Retain the original scope across asynchronous DSH pipeline completion hooks.
    trackDelivery(workspaceId,args,controller) {
      const catalog=service.catalogForWorkspace(workspaceId);
      const hosts=args.hostId?catalog.hosts.filter(host=>host.id===args.hostId)
        :catalog.hosts.filter(host=>!args.envId || host.envId===args.envId);
      const envId=args.hostId?hosts[0]?.envId:args.envId;
      const row={workspaceId,envId,hostIds:new Set(hosts.map(host=>host.id)),controller};
      deliveries.add(row);
      return ()=>deliveries.delete(row);
    },
    summaries(environments){
      const names=new Map(gate.registry.list().map(item=>[item.id,ws(item).name]));
      return Object.fromEntries(environments.map(env=>[env.id,service.store.boundWorkspaces(env.id).map(id=>({id,name:names.get(id)||id}))]));
    },
    describe(envId) {
      const choices=gate.registry.list().map(ws);
      environment(envId);
      const byId=new Map(choices.map(w=>[w.id,w]));
      const bound=service.store.boundWorkspaces(envId).map(id=>{
        const w=byId.get(id);
        return w?{...w,available:true}:{id,name:id,path:'',available:false};
      });
      return {envId,choices,bound};
    },
    bind(envId,workspaceId) {
      environment(envId);
      if(typeof workspaceId!=='string' || !gate.registry.list().some(w=>w.id===workspaceId))throw new Error('所选工作区已移除，请重新选择');
      service.linkWorkspace(envId,workspaceId);
      return this.describe(envId);
    },
    unbind(envId,workspaceId) {
      environment(envId);
      if(typeof workspaceId!=='string' || !workspaceId)throw new Error('请选择要解绑的工作区');
      if(service.store.boundWorkspaces(envId).includes(workspaceId)){
        intents?.clearBinding(envId,workspaceId);
        for(const row of deliveries)if(row.workspaceId===workspaceId && (!row.envId || row.envId===envId))row.controller.abort();
      }
      service.unlinkWorkspace(envId,workspaceId);
      return this.describe(envId);
    }
  };
  const legacyId=gate.legacyWorkspace();
  service.store.migrateWorkspaceBindings(legacyId);
  service.adoptLegacyWorkspace(legacyId);
}
