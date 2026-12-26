// Binding is an owner operation. A missing registry entry can still be unbound by its saved id.
export function bindWorkspaceAdmin(service,gate,intents) {
  const deliveries=new Set();
  const ws=w=>gate.describeWorkspace(w);
  const removed=id=>({id,name:id,path:'',paths:[],available:false});
  // Recheck the exact selection displayed to the owner in the same turn as
  // the write. Older clients send only the immutable workspace id.
  const verifySelection=(id,expected,adding)=>{
    const current=gate.registry.list().find(w=>w.id===id);
    if(adding && !current)throw new Error('所选工作区已移除，请重新选择');
    if(expected===undefined)return;
    const view=current?ws(current):removed(id);
    if(!expected || expected.available!==!!current || expected.name!==view.name || expected.path!==view.path ||
       !Array.isArray(expected.paths) || expected.paths.length!==view.paths.length ||
       view.paths.some((path,index)=>path!==expected.paths[index])){
      throw new Error('工作区已变化，请撤销该项后重新选择');
    }
  };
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
      const names=new Map(gate.registry.list().map(item=>[item.id,item.name || item.title || ws(item).name]));
      return Object.fromEntries(environments.map(env=>[env.id,service.store.boundWorkspaces(env.id).map(id=>({id,name:names.get(id)||id}))]));
    },
    describe(envId) {
      environment(envId);
      const choices=gate.registry.list().map(ws);
      const byId=new Map(choices.map(w=>[w.id,w]));
      const bound=service.store.boundWorkspaces(envId).map(id=>{
        const w=byId.get(id);
        return w?{...w,available:true}:removed(id);
      });
      return {envId,choices,bound,migrationPending:service.store.workspaceMigrationPending(envId)};
    },
    bind(envId,workspaceId,expected) {
      environment(envId);
      verifySelection(workspaceId,expected,true);
      service.linkWorkspace(envId,workspaceId);
      return this.describe(envId);
    },
    unbind(envId,workspaceId,expected) {
      environment(envId);
      if(typeof workspaceId!=='string' || !workspaceId)throw new Error('请选择要解绑的工作区');
      verifySelection(workspaceId,expected,false);
      if(service.store.boundWorkspaces(envId).includes(workspaceId)){
        intents?.clearBinding(envId,workspaceId);
        for(const row of deliveries)if(row.workspaceId===workspaceId && (!row.envId || row.envId===envId))row.controller.abort();
      }
      service.unlinkWorkspace(envId,workspaceId);
      return this.describe(envId);
    }
  };
  const migration=gate.legacyBinding();
  const legacyId=migration.workspaceId??null;
  if(migration.status==='confirm' || migration.status==='retry')service.store.deferWorkspaceBindings(migration.status);
  else service.store.migrateWorkspaceBindings(legacyId);
  // The two databases commit separately. A crash after recording a conflict
  // must not let the next startup transfer grants to a newly unique match.
  service.adoptLegacyWorkspace(service.store.workspaceMigrationPending()?null:legacyId);
}
