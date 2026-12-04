import {setTimeout as wait} from 'node:timers/promises';

const outcomes={
  TARGET_UNAVAILABLE:['刷新来源和目标环境',false],SOURCE_OFFLINE:['连接来源插件后重试',true],
  PUSH_ONLY:['到来源插件发起推送',false],MAPPING_MISSING:['在来源插件配置该环境的采集范围',false],
  SOURCE_AUTH:['在来源插件修复认证后重新采集',false],SOURCE_LIMIT:['等待后仅重试此环境',true],
  COLLECTION_TIMEOUT:['仅重试此环境的采集',true],COLLECTION_FAILED:['检查来源插件并重新采集',true],
  INCOMPLETE:['重新获取完整清单',true],INVALID_INVENTORY:['修正清单后重新预览',false],
  STALE_TARGET:['重新读取目标并预览',false],REQUEST_CONFLICT:['请勿更改同一请求的内容',false],
  UNKNOWN_PREVIEW:['重新预览',false],PREVIEW_CLOSED:['重新预览',false],CANCELLED:['可重新发起导入',false],
  WRITE_FAILED:['核实回执后重试原请求',true],RESULT_UNKNOWN:['查询原请求结果',true]
};
function fault(code,message){return Object.assign(new Error(message),{code});}
function contextError(err,stage,source,args){
  const fallback={collect:'COLLECTION_FAILED',commit:'WRITE_FAILED',status:'RESULT_UNKNOWN'}[stage]||'INVALID_INVENTORY';
  const code=Object.hasOwn(outcomes,err?.code)?err.code:fallback;
  const [nextAction,retryable]=outcomes[code];
  const unknown=code==='RESULT_UNKNOWN';
  if(err?.inventoryError)return err;
  const error=fault(code,String(err?.message||'操作失败').slice(0,700));
  error.inventoryError={code,source,envId:args.envId,requestId:args.requestId,stage,
    owner:['SOURCE_OFFLINE','SOURCE_AUTH','SOURCE_LIMIT','COLLECTION_TIMEOUT','COLLECTION_FAILED','MAPPING_MISSING','INCOMPLETE'].includes(code)?'source':'manager',writeState:unknown?'unknown':'notWritten',nextAction,retryable};
  if(Number.isFinite(err?.retryAfterMs)&&err.retryAfterMs>=0)error.inventoryError.retryAfterMs=err.retryAfterMs;
  return error;
}
function mappingOf(provider,envId){
  if(!provider?.mappingVersion)return null;
  const value=provider.mappingVersion(envId);
  if(value==null||value==='')return null;
  if(typeof value!=='string'||value.length>200)throw fault('MAPPING_MISSING','来源未返回有效的采集配置版本');
  return value;
}
export class InventoryExchange{
  constructor(service){
    this.service=service;
    this.store=service.store;
    this.providers=new Map();
    this.collecting=new Map();
    this.store.db.prepare("UPDATE import_events SET record=json_set(record,'$.status','interrupted','$.message','采集已中断，可重新采集本环境') WHERE json_extract(record,'$.status')='collecting'").run();
  }
  connect(source,provider){
    if(this.providers.has(source))throw Error('此来源实例已连接：'+source);
    if(provider?.collectInventory && (typeof provider.collectInventory!=='function'||typeof provider.mappingVersion!=='function'))
      throw Error('可采集来源须提供 collectInventory 和 mappingVersion');
    if(provider.timeoutMs!==undefined && (!Number.isSafeInteger(provider.timeoutMs)||provider.timeoutMs<1||provider.timeoutMs>86400000))
      throw Error('来源采集超时须为 1 到 86400000 毫秒');
    this.providers.set(source,provider);
    return ()=>{if(this.providers.get(source)!==provider)return;
      this.providers.delete(source);
      for(const job of this.collecting.values())if(job.source===source)job.controller.abort(fault('SOURCE_OFFLINE','来源已断开'));
    };
  }
  close(){
    for(const job of this.collecting.values())job.controller.abort(fault('SOURCE_OFFLINE','管理服务已停止'));
    this.providers.clear();
  }
  options(source){
    const provider=this.providers.get(source);
    return this.store.importTargets(source).map(t=>{
      let mapped=true,mappingVersion=null;
      try{if(provider?.mappingVersion){mappingVersion=mappingOf(provider,t.envId);mapped=mappingVersion!==null;}}catch{mapped=false;}
      return {...t,mappingVersion,legacy:!!provider?.legacy,connected:!!provider,pull:typeof provider?.collectInventory==='function',mapped};
    });
  }
  describe(catalog){
    return {discovered:[...this.providers].map(([id,p])=>({id,name:p.name||id})),
      targets:catalog.providers.flatMap(p=>p.environmentIds.map(envId=>{
        const provider=this.providers.get(p.id);
        let mapped=true;
        try{if(provider?.mappingVersion)mapped=mappingOf(provider,envId)!==null;}catch{mapped=false;}
        return {source:p.id,sourceName:p.name,envId,envName:catalog.environments.find(e=>e.id===envId)?.name||envId,version:this.store._importVersion(p.id,envId),
          connected:!!provider,legacy:!!provider?.legacy,pull:typeof provider?.collectInventory==='function',mapped};
      }))};
  }
  event(source,args,status,extra={}){
    const record={source,envId:args.envId,requestId:args.requestId,status,...extra};
    this.store.db.prepare('INSERT OR REPLACE INTO import_events VALUES(?,?,?,?,?)').run(source,args.envId,args.requestId,JSON.stringify(record),Date.now());
  }
  history(source,envId){
    this.store._importScope(this.store._read(),source,envId);
    return this.store.db.prepare('SELECT request,record FROM import_events WHERE source=? AND env=? ORDER BY updated DESC LIMIT 12')
      .all(source,envId).map(r=>{
        const latest=this.store.importRequest(source,envId,r.request);
        const result=latest.status==='notFound'?JSON.parse(r.record):latest;
        const {changes,warnings,...summary}=result;
        const last=JSON.parse(r.record);
        if(result.status==='preview' && last.status==='failed')Object.assign(summary,{message:last.message,error:last.error});
        return summary;
      });
  }
  async run(stage,source,args={}){
    let committed=false;
    try{
      if(this.service.closed)throw fault('SOURCE_OFFLINE','管理服务已停止');
      if(args.source!==undefined && args.source!==source)throw fault('TARGET_UNAVAILABLE','接收器与请求来源不一致');
      if(stage==='targets')return this.options(source);
      const {envId,requestId}=args;
      if(stage==='history')return this.history(source,envId);
      if(typeof requestId!=='string'||!/^[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,119}$/.test(requestId))throw Error('请求编号无效');
      const scope=this.store._importScope(this.store._read(),source,envId);
      const key=JSON.stringify([source,envId,requestId]),active=this.collecting.get(key);
      if(stage==='status'){
        const result=this.store.importRequest(source,envId,requestId);
        if(result.status!=='notFound')return result;
        const row=this.store.db.prepare('SELECT record FROM import_events WHERE source=? AND env=? AND request=?').get(source,envId,requestId);
        return row?JSON.parse(row.record):result;
      }
      if(stage==='cancel'&&active){active.controller.abort(fault('CANCELLED','已取消采集'));return {status:'cancelled',source,envId,requestId};}
      if(stage==='collect'){
        const existing=this.store.importRequest(source,envId,requestId);
        if(existing.status!=='notFound'){
          if(existing.mode!==(args.mode??'replace'))throw fault('REQUEST_CONFLICT','同一请求编号对应不同的导入方式');
          return existing;
        }
        const previous=this.store.db.prepare('SELECT record FROM import_events WHERE source=? AND env=? AND request=?').get(source,envId,requestId);
        if(previous && JSON.parse(previous.record).status==='cancelled')throw fault('CANCELLED','原采集请求已取消，请使用新请求');
        if(active){
          if(active.mode!==(args.mode??'replace'))throw fault('REQUEST_CONFLICT','同一请求编号对应不同的导入方式');
          return active.promise;
        }
        const controller=new AbortController(),provider=this.providers.get(source);
        const job={source,mode:args.mode??'replace',controller};
        this.collecting.set(key,job);
        try{this.event(source,args,'collecting');job.promise=this.collect(provider,scope,args,controller);return await job.promise;}
        finally{this.collecting.delete(key);}
      }
      if(stage==='preview'){
        if(args.mode!=='clear' && this.providers.get(source)?.mappingVersion && !args.mappingVersion)
          throw fault('MAPPING_MISSING','请使用目标目录返回的采集配置版本');
        this.checkMapping(source,envId,args.mappingVersion);
        const r=this.store.prepareImport(source,args);
        this.event(source,args,r.status);return r;
      }
      if(stage==='commit'||stage==='cancel'){
        this.service.finishRemovals();
        const result=this.service.catalogChange(()=>{
          const r=this.store.finishImport(source,args,stage==='cancel',version=>this.checkMapping(source,envId,version));
          committed=r.status==='committed';
          if(r.removed)this.service.needRemovalCleanup=true;
          return r;
        });
        this.service.finishRemovals();
        this.event(source,args,result.status);
        if(stage==='commit'&&!result.replayed)this.service.record('逐环境导入资产',{source,envId,requestId,version:result.version},'来源资产');
        return result;
      }
      throw Error('未知的资产导入操作');
    }catch(err){
      const error=contextError(err,stage,source,args);
      // A cleanup or reply can fail after the catalog transaction committed.
      if(!this.service.closed && committed){
        try{if(this.store.importRequest(source,args.envId,args.requestId).status==='committed')return this.store.importRequest(source,args.envId,args.requestId);}
        catch{error.inventoryError.writeState='unknown';error.inventoryError.nextAction='查询原请求结果';}
      }
      if(!this.service.closed && ['collect','preview','commit'].includes(stage)){
        try{this.store._importScope(this.store._read(),source,args.envId);
          if(typeof args.requestId==='string'&&args.requestId.length<=120)this.event(source,args,error.code==='CANCELLED'?'cancelled':'failed',{message:error.message,error:error.inventoryError});
        }catch{/* Preserve the original result if recording the diagnostic also fails. */}
      }
      throw error;
    }
  }
  checkMapping(source,envId,version){
    if(version==null)return;
    const provider=this.providers.get(source);
    if(!provider)throw fault('SOURCE_OFFLINE','来源离线，无法核对采集范围');
    if(mappingOf(provider,envId)!==version)throw fault('STALE_TARGET','来源的采集范围已变化，请重新采集');
  }
  async readSource(provider,context){
    for(let attempt=0;;attempt++){
      context.signal.throwIfAborted();
      try{return await provider.collectInventory(context);}
      catch(err){
        if(attempt>=2||!['SOURCE_LIMIT','COLLECTION_FAILED'].includes(err?.code)||err.retryable===false)throw err;
        const delay=Number.isFinite(err.retryAfterMs)?Math.max(0,err.retryAfterMs):500*(2**attempt);
        if(delay>5000)throw err;
        await wait(delay,undefined,{signal:context.signal});
      }
    }
  }
  async collect(provider,scope,args,controller){
    const {envId,requestId}=args,source=scope.config.id,mode=args.mode??'replace';
    if(!['append','replace'].includes(mode))throw Error('请选择追加或完整替换');
    if(!provider)throw fault('SOURCE_OFFLINE','来源插件未连接');
    if(!provider.collectInventory)throw fault('PUSH_ONLY','此插件仅支持主动推送');
    const mappingVersion=mappingOf(provider,envId);
    if(provider.mappingVersion&&!mappingVersion)throw fault('MAPPING_MISSING','此环境尚未关联采集范围');
    const timer=setTimeout(()=>controller.abort(fault('COLLECTION_TIMEOUT','来源采集超时，原资产已保留')),provider.timeoutMs||120000);
    try{
      const signal=controller.signal;
      const interrupted=new Promise((_,reject)=>signal.addEventListener('abort',()=>reject(signal.reason),{once:true}));
      const batch=await Promise.race([interrupted,this.readSource(provider,{source,envId,requestId,signal,mappingVersion})]);
      signal.throwIfAborted();
      this.checkMapping(source,envId,mappingVersion);
      if(!batch||!Array.isArray(batch.hosts))throw fault('INCOMPLETE','来源未返回有效清单');
      return await this.run('preview',source,{envId,requestId,mode,base:scope.base,complete:batch.complete,hosts:batch.hosts,mappingVersion});
    }finally{clearTimeout(timer);}
  }
}
