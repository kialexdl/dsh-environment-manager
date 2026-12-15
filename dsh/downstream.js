import {randomUUID} from 'node:crypto';
import {nestedToolContext, resolveEnvironmentTool} from './tool-access.js';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {isAbsolute} from 'node:path';

async function loadPipeline() {
  const moduleName='@deepseek-ai/dsh-tools/pipeline';
  try {return (await import(moduleName)).ToolExecutionPipeline;}
  catch (error) {
    // A DSH isolated plugin overlay can keep the SDK beside the launcher.
    if (error.code!=='ERR_MODULE_NOT_FOUND' || !process.argv[1] || !isAbsolute(process.argv[1])) throw error;
    const modulePath=createRequire(process.argv[1]).resolve(moduleName);
    return (await import(pathToFileURL(modulePath).href)).ToolExecutionPipeline;
  }
}

/** Expose only live nested tool calls, using DSH's own prepare/dispatch/complete policy pipeline. */
export function registerDownstream(ctx, operations, gate, workspaceAdmin) {
  const inflight=new Map();
  const definitions=new Map([...operations.values()].map(definition=>[definition.name,definition]));
  let pipeline;
  ctx.on('tools/execute',async (exec,next)=>{
    if (!exec.agent || typeof exec.token!=='symbol') return next();
    const lifetime=new AbortController();
    const parent=inflight.get(exec.parent?.token ?? exec.parent);
    const workspaceId=parent?parent.workspaceId:gate.workspaceFor(exec.agent.id);
    inflight.set(exec.token,{exec,lifetime,workspaceId});
    try {return await next();}
    finally {lifetime.abort();inflight.delete(exec.token);}
  });
  ctx.provide('environmentManager',Object.freeze({
    async invoke(execution,op,args={}) {
      const row=inflight.get(execution?.token);
      if (!row || row.exec.agent!==execution.agent || row.exec.callId!==execution.callId)
        throw new Error('需要真实、仍在执行中的 DSH 工具调用和已知操作');
      const assertWorkspace=()=>{
        if(!row.workspaceId || gate.workspaceFor(row.exec.agent.id)!==row.workspaceId)throw new Error('会话工作区已改变，请重新发起操作');
      };
      assertWorkspace();
      if(op==='elevate')throw new Error('elevate 已由 switch_root 取代。本次未连接远端。');
      const definition=operations.get(op);
      if (!definition)throw new Error('未知的环境管理操作');
      const outer=row.exec;
      const delivery=new AbortController();
      const signal=AbortSignal.any([outer.signal,execution.signal,row.lifetime.signal,delivery.signal]);
      signal.throwIfAborted();
      const release=workspaceAdmin.trackDelivery(row.workspaceId,args,delivery);
      try {
        if (!pipeline) {
          const Pipeline=await loadPipeline();
          pipeline=new Pipeline(ctx,{get(name,scope,step) {
            return resolveEnvironmentTool(ctx.tools,definitions.get(name),scope,step);
          }});
        }
        const call=await pipeline.prepare({callId:randomUUID(),rootCallId:outer.rootCallId,
          ...nestedToolContext(ctx.tools,outer),agent:outer.agent,name:definition.name,arguments:args,signal});
        assertWorkspace();
        signal.throwIfAborted();
        const outcome=call.kind==='dispatch'?await pipeline.dispatch(call.exec):call;
        const result=await pipeline.complete(call.exec,outcome);
        assertWorkspace();
        signal.throwIfAborted();
        for (const item of result.additionalContexts || []) execution.deferContext(item);
        if (result.isError) throw new Error(result.content.filter(block=>block.type==='text').map(block=>block.text).join('\n') || 'DSH 工具调用被拒绝');
        if (result.concludesTurn) execution.concludeTurn();
        return JSON.parse(result.value);
      } finally {release();}
    }
  }));
  return (execution,workspaceId)=>!inflight.has(execution.token) || inflight.get(execution.token).workspaceId===workspaceId;
}
