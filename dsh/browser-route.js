import {randomBytes, timingSafeEqual} from 'node:crypto';
import { offersConfiguredScope } from '../lib/task-scope.mjs';
import { ownerBrowserRejection, sameOriginIfPresent } from '../lib/dsh-ui-origin.mjs';
export const ROUTE = '/dsh-environment-manager/browser';
const MAX_POST = 32768;

function send(res, code, value) {
  res.writeHead(code,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store, private',
    'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'});
  res.end(JSON.stringify(value));
}
async function body(req) {
  let size=0;
  const parts=[];
  for await (const chunk of req) {
    size+=chunk.length;
    if (size>MAX_POST) throw new Error('Too large');
    parts.push(chunk);
  }
  return JSON.parse(Buffer.concat(parts).toString('utf8'));
}

/** Challenges exist only while the original admitted tool invocation is alive. */
export class HumanAnswers {
  constructor() { this.rows = new Map(); }
  ask(chatId, details, signal, current=()=>true) {
    if (signal?.aborted || !current()) return Promise.resolve(undefined);
    return new Promise(resolve => {
      const challenge = randomBytes(24).toString('base64url');
      const finish = decision => {
        const row=this.rows.get(details.id);
        if (!row || row.challenge!==challenge) return;
        this.rows.delete(details.id);
        signal?.removeEventListener('abort', abort);
        resolve(decision);
      };
      const abort = () => finish(undefined);
      this.rows.set(details.id,{chatId,details,challenge,finish,current});
      signal?.addEventListener('abort',abort,{once:true});
    });
  }
  clear() { for (const row of this.rows.values()) row.finish(undefined); }
  handle(connection, gate, intents, authentication) {
    return async (req,res,peer) => {
      try {
        const rejection=ownerBrowserRejection(connection,req,peer,authentication);
        if(rejection)return send(res,rejection,{error:'Owner browser required'});
        const url=new URL(req.url,'http://localhost');
        if (url.pathname !== ROUTE) return send(res,404,{error:'Not found'});
        if (req.method==='GET') {
          const chatId=url.searchParams.get('session');
          const id=url.searchParams.get('id');
          const rows=[];
          if(url.searchParams.get('view')==='pending'){
            for(const row of this.rows.values()){
              if(!gate.sessionAllowed(row.chatId) || !row.current())continue;
              const {id,kind,expiresAt}=row.details;
              rows.push({id,chatId:row.chatId,kind,expiresAt});
            }
          }else if(chatId && gate.sessionAllowed(chatId)){
            const candidates=id?[this.rows.get(id)]:this.rows.values();
            for(const row of candidates){
              if(row?.chatId===chatId && row.current())rows.push({...row.details,chatId,challenge:row.challenge});
            }
          }
          return send(res,200,{requests:rows});
        }
        if (req.method!=='POST') return send(res,405,{error:'Method not allowed'});
        // Desktop forwarding removes Origin; DSH Connection.admit enforces source trust.
        if (!sameOriginIfPresent(req.headers) || req.headers['x-dsh-environment-ui']!=='1' ||
            !/^application\/json(?:;|$)/i.test(req.headers['content-type']||'')) return send(res,403,{error:'Same-origin browser action required'});
        const payload=await body(req);
        if(payload.action==='submit-command' && intents) {
          if(typeof payload.chatId!=='string' || !gate.sessionAllowed(payload.chatId))return send(res,403,{error:'会话不属于此工作区'});
          return send(res,200,{accepted:intents.submit(payload.chatId,payload.text)});
        }
        const {id,chatId,challenge,allow}=payload;
        const row=this.rows.get(id);
        if (!row || row.chatId!==chatId || !row.current() || !gate.sessionAllowed(chatId) || typeof allow!=='boolean' ||
            typeof challenge!=='string' || !/^[A-Za-z0-9_-]{32}$/.test(challenge) ||
            !timingSafeEqual(Buffer.from(challenge,'ascii'),Buffer.from(row.challenge,'ascii'))) return send(res,409,{error:'申请已失效，请刷新'});
        const commandPlan=row.details.kind==='command_plan';
        if(commandPlan && allow && payload.reviewedPlan!==true)
          return send(res,409,{error:'请刷新页面，核对全部命令后再授权'});
        if(Object.hasOwn(payload,'reviewedPlan') && !(commandPlan && allow && payload.reviewedPlan===true))
          return send(res,409,{error:'命令组确认与当前请求不匹配'});
        const wantsScope=Object.hasOwn(payload,'scope') || Object.hasOwn(payload,'includeRoot');
        const wantsRemember=Object.hasOwn(payload,'rememberCommand');
        const keyboard=row.details.kind==='terminal_reply' && row.details.keyboard===true;
        if(Object.hasOwn(payload,'keyboard')){
          const valid=allow
            ? payload.keyboard==='session' && row.details.allowSessionKeyboard===true
            : payload.keyboard==='deny';
          if(!keyboard || !valid || wantsScope || wantsRemember)
            return send(res,409,{error:'键盘授权选项与本次申请不匹配'});
          row.finish({allow,keyboard:payload.keyboard});
          return send(res,200,{ok:true});
        }
        if(keyboard && (wantsScope || wantsRemember))
          return send(res,409,{error:'键盘输入需要独立授权'});
        if (wantsScope && wantsRemember) {
          return send(res,409,{error:'不能同时选择免审范围和单命令会话复用'});
        }
        if (wantsScope) {
          const offer=row.details.scopeOffer;
          if (commandPlan || !allow || !offersConfiguredScope(offer,payload.scope) ||
              typeof payload.includeRoot!=='boolean' ||
              (payload.includeRoot && !(offer.rootRevision && offer.rootCommand))) {
            return send(res,409,{error:'本次申请没有提供所选范围'});
          }
          row.finish({allow:true,scope:payload.scope,includeRoot:payload.includeRoot});
        } else if (wantsRemember) {
          if (commandPlan || !allow || payload.rememberCommand!==true || row.details.kind!=='run' || row.details.allowSessionRemember!==true) {
            return send(res,409,{error:'本次申请不支持本会话允许此命令'});
          }
          row.finish({allow:true,rememberCommand:true});
        } else {
          row.finish(commandPlan && allow?{allow:true,reviewedPlan:true}:allow);
        }
        return send(res,200,{ok:true});
      } catch {
        if (!res.headersSent) send(res,400,{error:'Invalid request'});
      }
    };
  }
}
