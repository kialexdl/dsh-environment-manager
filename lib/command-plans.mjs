import {randomUUID} from 'node:crypto';

const planLifetimeMs=5*60_000;
const stale=()=>new Error('该命令组已失效、已结束或不属于当前终端，请重新核对；命令未发送');

export function reviewedCommands(values) {
  if(!Array.isArray(values) || values.length<2 || values.length>12)
    throw new Error('命令组需要 2 至 12 条命令');
  let size=0;
  for(const command of values){
    if(typeof command!=='string' || !command.trim() || command.length>2048 || /[\p{Cc}\p{Cf}\p{Cs}\u2028\u2029]/u.test(command))
      throw new Error('命令组每项须为可完整展示的单行命令');
    size+=Buffer.byteLength(command);
  }
  if(size>4096)throw new Error('命令组内容超过 4096 字节');
  return [...values];
}

// A reviewed plan belongs to a live shell and deliberately does not survive a restart.
export class CommandPlans {
  rows=new Map();
  open(owner,commands,terminal) {
    this.revoke(row=>row.chatId===owner.chatId && row.hostId===owner.hostId && row.identityId===owner.identityId);
    const planId=randomUUID(),expiresAt=Date.now()+planLifetimeMs;
    const row={...owner,planId,commands,expiresAt,index:0,busy:false,terminalId:terminal.id,expectedUser:terminal.effectiveUser,
      identityEpoch:terminal.identityEpoch,inputEpoch:terminal.inputEpoch,cwd:terminal.cwd,needsRootProfile:terminal.effectiveUser==='root'};
    row.timer=setTimeout(()=>this.remove(row),planLifetimeMs);
    row.timer.unref();
    this.rows.set(planId,row);
    return {status:'approved',planId,commandCount:commands.length,expiresAt};
  }
  remove(row) {
    clearTimeout(row.timer);
    this.rows.delete(row.planId);
  }
  revoke(matches) {for(const row of this.rows.values())if(matches(row))this.remove(row);}
  lookup(planId,owner) {
    const row=this.rows.get(planId);
    if(!row || row.chatId!==owner.chatId || row.workspaceId!==owner.workspaceId || row.hostId!==owner.hostId ||
        row.identityId!==owner.identityId || row.signature!==owner.signature)throw stale();
    if(Date.now()>=row.expiresAt){this.remove(row);throw stale();}
    return row;
  }
  claim(row,command,terminal) {
    this.verify(row);
    if(row.busy)throw new Error('上一条命令尚未结束，请等待其结果');
    if(row.terminalId!==terminal.id || row.identityEpoch!==terminal.identityEpoch || row.expectedUser!==terminal.effectiveUser ||
        row.inputEpoch!==terminal.inputEpoch || row.cwd!==terminal.cwd){this.remove(row);throw stale();}
    if(row.commands[row.index]!==command)throw new Error('命令与已批准组中的下一条不一致，命令未发送');
    row.busy=true;
  }
  verify(row) {
    if(this.rows.get(row.planId)!==row || Date.now()>=row.expiresAt)throw stale();
  }
  finish(row,result,terminal) {
    if(this.rows.get(row.planId)!==row)return;
    row.index++;
    // Dispatch advances the input epoch once. More changes mean another writer
    // touched the terminal while this operation was running.
    if(result?.exitCode!==0 || row.index===row.commands.length || !terminal ||
       terminal.state!=='open' || terminal.identityEpoch!==row.identityEpoch || terminal.effectiveUser!==row.expectedUser ||
       terminal.inputEpoch!==row.inputEpoch+1 || Date.now()>=row.expiresAt){this.remove(row);return;}
    row.inputEpoch=terminal.inputEpoch;
    row.cwd=terminal.cwd;
    row.busy=false;
  }
}
