// Owner-only, in-memory observations of fixed operations on managed connections.
import {StringDecoder} from 'node:string_decoder';
import {stripVTControlCharacters} from 'node:util';

const keepBytes=256*1024, keepItems=1024, fetchBytes=64*1024;
const retainedSessions=32, retentionMs=30*60*1000;
function summary(row) { return {...row.info}; }

export class ManagedObservations {
  #rows=new Map();

  open(connection,hostName) {
    const {id,chatId,hostId,identityId,user}=connection;
    const row={info:{id,chatId,hostId,hostName,identityId,user,state:'connecting',operation:'',runAs:user,calls:0,
      createdAt:Date.now(),updatedAt:Date.now()},items:[],bytes:0,sequence:0};
    this.#rows.set(id,row);
    this.#append(row,'status','正在连接');
  }
  ready(id) {
    const row=this.#rows.get(id);
    if(!row || row.info.state!=='connecting')return;
    row.info.state='idle';
    this.#append(row,'status','已连接');
  }
  #append(row,type,text) {
    const normalized=stripVTControlCharacters(String(text)).replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/gu,'');
    for(let start=0;start<normalized.length;) {
      let end=Math.min(start+8192,normalized.length);
      if(end<normalized.length && /[\uD800-\uDBFF]/u.test(normalized[end-1]))end--;
      const part=normalized.slice(start,end),time=Date.now();
      const entry={seq:++row.sequence,time,type,text:part,runAs:row.info.runAs};
      const size=Buffer.byteLength(part)+96;
      row.items.push({entry,size});row.bytes+=size;row.info.updatedAt=time;
      while(row.items.length>keepItems || row.bytes>keepBytes)row.bytes-=row.items.shift().size;
      start=end;
    }
  }
  begin(id,trace) {
    const row=this.#rows.get(id);
    if(!row || !trace)return;
    row.info.state='running';row.info.calls++;row.info.operation=trace.text;row.info.runAs=trace.runAs || row.info.user;
    row.decoder=new StringDecoder('utf8');row.streamed=false;
    row.omitOutput=trace.rawConfiguration===true;
    this.#append(row,'command',trace.text);
  }
  stdout(id,bytes) {
    const row=this.#rows.get(id);
    if(!row?.decoder || row.omitOutput || row.info.state!=='running')return;
    row.streamed=true;
    this.#append(row,'stdout',row.decoder.write(bytes));
  }
  finish(id,result,failed=false) {
    const row=this.#rows.get(id);
    if(!row || !row.decoder)return;
    this.#append(row,'stdout',row.decoder.end());row.decoder=null;
    if(!failed) {
      if(!row.omitOutput && !result?.rawConfiguration){
        if(!row.streamed && typeof result?.stdout==='string')this.#append(row,'stdout',result.stdout);
        if(typeof result?.stderr==='string')this.#append(row,'stderr',result.stderr);
      }
      if(typeof result?.effectiveUser==='string')row.info.runAs=result.effectiveUser;
      const status=result?.completion==='prompt'
        ?'已返回设备提示符'+(result.rawConfiguration?'，当前配置原文未写入观察记录':result.redacted?'，配置已脱敏（隐藏 '+result.redactedLines+' 行）':'')+(result.truncated?'，输出已截断':'')
        :Number.isInteger(result?.exitCode)?'退出码 '+result.exitCode:'操作完成';
      this.#append(row,'status',status);
    } else this.#append(row,'status','操作未完成');
    if(row.info.state!=='closed')row.info.state='idle';
  }
  close(id) {
    const row=this.#rows.get(id);
    if(!row || row.info.state==='closed')return;
    this.finish(id,null,true);
    row.info.state='closed';this.#append(row,'status','连接已断开');
    this.#prune();
  }
  #prune() {
    const closed=[...this.#rows.values()].filter(r=>r.info.state==='closed').sort((a,b)=>b.info.updatedAt-a.info.updatedAt);
    for(const [n,row] of closed.entries())
      if(n>=retainedSessions || row.info.updatedAt<Date.now()-retentionMs)this.#rows.delete(row.info.id);
  }
  list() {
    this.#prune();
    return [...this.#rows.values()].map(summary).sort((a,b)=>b.updatedAt-a.updatedAt);
  }
  read(id,cursor=0) {
    if(!Number.isSafeInteger(cursor)||cursor<0)throw new Error('无效的观察记录游标');
    this.#prune();
    const row=this.#rows.get(id);
    if(!row)throw new Error('该连接的观察记录已移除或过期');
    const first=(row.items[0]?.entry.seq??1)-1;
    const truncated=cursor<first || cursor>row.sequence;
    const from=truncated?first:cursor,items=[];
    let bytes=0;
    for(const {entry,size} of row.items) {
      if(entry.seq<=from)continue;
      if(items.length && bytes+size>fetchBytes)break;
      items.push({...entry});bytes+=size;
    }
    return {session:summary(row),items,cursor:items.at(-1)?.seq??from,truncated};
  }
  forgetHost(hostId) {
    for(const [id,row] of this.#rows)if(row.info.hostId===hostId)this.#rows.delete(id);
  }
  clear() {this.#rows.clear();}
}
