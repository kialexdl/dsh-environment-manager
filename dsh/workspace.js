import {readFileSync, realpathSync} from 'node:fs';
import {join, posix, win32} from 'node:path';

/** A Windows root-relative path such as \data depends on the launcher's current drive. */
export function isFullyQualified(path, platform=process.platform) {
  if (platform!=='win32') return posix.isAbsolute(path);
  return win32.isAbsolute(path) && win32.parse(path).root.length>1;
}

function validSavedId(id) {
  return typeof id==='string' && !!id && id===id.trim() && id.length<=2048 && !/[\u0000-\u001f\u007f]/u.test(id);
}

// A workspace with a default environment must use that environment's main
// directory. A stale path on a wrapper or a secondary directory is not evidence
// of ownership. Directory lookups never participate in live authorization.
function mainDirectory(registry,project) {
  try {
    const path=project.defaultEnvironmentId==null ? project.path
      : registry.environments.mainDirectory(project.defaultEnvironmentId);
    return typeof path==='string'?path:'';
  } catch {return '';}
}

export class WorkspaceGate {
  constructor(registry, directory, config={}) {
    this.registry=registry;
    this.directory=directory;
    this.config=config;
  }
  describeWorkspace(project) {
    const path=mainDirectory(this.registry,project);
    const paths=new Set(path?[path]:[]);
    if(path && project.defaultEnvironmentId!=null) {
      try {
        const environment=this.registry.environments.get?.(project.defaultEnvironmentId);
        for(const resource of environment?.resources??[]) {
          if(resource?.kind==='dir' && typeof resource.path==='string' && resource.path)paths.add(resource.path);
        }
      } catch { /* A missing optional directory list must not hide the workspace. */ }
    }
    return {id:project.id,name:project.name || project.title || path || project.id,path,paths:[...paths]};
  }
  // Old settings are evidence for a one-time migration, never a runtime restriction.
  // A conflict requires a deliberate owner choice, even if a duplicate later goes away.
  legacyBinding() {
    let pin;
    try {
      pin=JSON.parse(readFileSync(join(this.directory,'workspace-binding.json'),'utf8')).workspaceId;
      if(!validSavedId(pin))return {status:'confirm'};
    } catch(error) {
      if(error.code!=='ENOENT')return {status:'retry'};
    }
    const {workspaceId,workspaceDirectory:path}=this.config;
    if(workspaceId!=null && (!validSavedId(workspaceId) || (pin && pin!==workspaceId)))return {status:'confirm'};
    const selected=pin ?? workspaceId;
    if(path==null){
      // A durable pin remains removable after the workspace disappears.
      if(pin)return {status:'resolved',workspaceId:pin};
      if(!selected)return {status:'none'};
    }
    let projects;
    try {projects=this.registry.list();} catch {return {status:'retry'};}
    if(path==null)return projects.some(project=>project.id===selected)
      ? {status:'resolved',workspaceId:selected} : {status:'retry'};
    if(typeof path!=='string' || !isFullyQualified(path))return {status:'confirm'};
    let canonical;
    try {
      canonical=process.platform==='win32'?realpathSync.native(path):realpathSync(path);
    } catch {return {status:'retry'};}
    const directories=projects.map(project=>mainDirectory(this.registry,project));
    const matches=projects.filter((_,index)=>directories[index]===canonical);
    if(matches.length>1 || (matches.length && selected && selected!==matches[0].id))return {status:'confirm'};
    // When a lookup failed the remaining visible match may not be unique.
    if(!matches.length || directories.includes('') || !validSavedId(matches[0].id))return {status:'retry'};
    return {status:'resolved',workspaceId:matches[0].id};
  }
  legacyWorkspace() {
    return this.legacyBinding().workspaceId??null;
  }
  memberships() {
    const excluded=new Set(this.registry.archivedSessionIds);
    const live=new Map();
    for(const project of this.registry.list()){
      for(const id of project.sessionIds){
        if(excluded.has(id))continue;
        if(live.has(id) && live.get(id)!==project.id){
          live.delete(id);
          excluded.add(id);
        }else{
          live.set(id,project.id);
        }
      }
    }
    return live;
  }
  workspaceFor(chatId) {
    if(typeof chatId!=='string' || !chatId || this.registry.archivedSessionIds.includes(chatId))return null;
    const matches=this.registry.list().filter(project=>project.sessionIds.includes(chatId));
    return matches.length===1?matches[0].id:null;
  }
  sessionAllowed(chatId) {return this.workspaceFor(chatId)!==null;}
  accept(agent) {
    const workspaceId=agent?.id && agent.session?.id===agent.id && this.workspaceFor(agent.id);
    if(!workspaceId)throw new Error('无法确认当前会话唯一且未归档的工作区。');
    return workspaceId;
  }
}
