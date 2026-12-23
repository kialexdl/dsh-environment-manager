import {createHash,randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {deflateSync} from 'node:zlib';

const source=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const digest=createHash('sha256').update(source('./elevation_guard.py')).digest('hex');
const pack=text=>deflateSync(Buffer.from(text)).toString('base64');
const boot=pack(source('./switched_bootstrap.py'));
const plain=command=>command;

// Only the fixed startup of a managed su receives this wrapper. Bind the
// helper's source to the local package, never to a file in a remote account.
export async function prepareSwitchedStartup(row,user,reservation){
  if(!row.guarded || !row.chatId)return plain;
  const {shellPid,uid}=row.sharedShell;
  const runId=randomUUID().replaceAll('-','');
  const link=await row.worker.call('run.input',{action:'prepareSwitch',runId,data:{user,shellPid,uid}});
  if(!link || !/^[0-9a-f]{40}$/.test(link.address) || !Number.isSafeInteger(link.pid) || link.pid<=0)return plain;
  reservation.cancelSwitch=()=>row.worker.call('run.input',{action:'cancelSwitch',runId}).catch(()=>{});
  const guard=row.sharedShell.startupGuard(user==='root');
  return command=>guard+'; exec /usr/bin/python3 -I -S -u -c \'import base64,zlib;exec(zlib.decompress(base64.b64decode("'+boot+'")))\' '+
    link.address+' '+link.pid+' '+digest+' '+pack(command);
}
