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

export class WorkspaceGate {
  constructor(registry, directory, config={}) {
    this.registry=registry;
    this.directory=directory;
    this.config=config;
  }
  // Old settings are evidence for a one-time migration, never a runtime restriction.
  legacyWorkspace() {
    let pin;
    try {
      pin=JSON.parse(readFileSync(join(this.directory,'workspace-binding.json'),'utf8')).workspaceId;
      if(!validSavedId(pin))return null;
    } catch(error) {
      if(error.code!=='ENOENT')return null;
    }
    const {workspaceId,workspaceDirectory:path}=this.config;
    if(workspaceId!=null && (!validSavedId(workspaceId) || (pin && pin!==workspaceId)))return null;
    const selected=pin ?? workspaceId;
    if(path==null){
      // A durable pin remains removable after the workspace disappears.
      if(pin)return pin;
      return selected && this.registry.list().some(project=>project.id===selected)?selected:null;
    }
    if(typeof path!=='string' || !isFullyQualified(path))return null;
    let canonical;
    try {
      canonical=process.platform==='win32'?realpathSync.native(path):realpathSync(path);
    }catch{return null;}
    const matches=this.registry.list().filter(project=>project.path===canonical);
    if(matches.length!==1 || (selected && selected!==matches[0].id))return null;
    return matches[0].id;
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
