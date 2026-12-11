import {createServer} from 'node:http';
import {randomBytes,timingSafeEqual,createHash} from 'node:crypto';
import {readFile,stat,writeFile,rename,unlink} from 'node:fs/promises';
import {dirname,extname,join,resolve,sep} from 'node:path';
import {fileURLToPath} from 'node:url';

const root = fileURLToPath(new URL('../web/',import.meta.url));
const MAX_BODY = 12*1024*1024;
const digest = x => createHash('sha256').update(x).digest();
const loginPage = `<!doctype html><html lang="zh-CN" data-theme="dark"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark"><title>登录环境管理</title><style>:root{color-scheme:dark}body{font:14px/1.6 -apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",system-ui,sans-serif;color:rgb(249,250,251);background:rgb(21,21,23);margin:0}main{max-width:368px;background:rgb(31,31,33);margin:14vh auto;padding:28px;border:1px solid rgba(255,255,255,0.11);border-radius:12px}h1{font-size:18px;font-weight:600;margin:0 0 8px;letter-spacing:-0.01em}label{display:block;font-size:12.5px;color:rgb(198,202,207);margin-top:16px}input,button{box-sizing:border-box;width:100%;padding:9px 12px;font:inherit;border-radius:8px}input{margin-top:6px;background:rgb(21,21,23);color:rgb(249,250,251);border:1px solid rgba(255,255,255,0.16)}input:focus{outline:2px solid rgb(122,170,255);outline-offset:1px}button{margin-top:16px;background:rgb(249,250,251);color:rgb(15,17,21);font-weight:600;border:0;cursor:pointer}button:hover{opacity:0.92}p{color:rgb(156,161,168);font-size:13px;margin:0}</style></head><body><main><h1>登录环境管理</h1><p>输入插件数据目录内 console-access 文件中的控制台口令。</p><form method="post" action="/login"><label>控制台口令<input name="code" type="password" autocomplete="current-password" required autofocus></label><button>进入控制台</button></form></main></body></html>`;

export async function readBody(req,limit) {
  if(Number(req.headers['content-length'] || 0)>limit)throw new Error('请求内容过大');
  const parts=[];let size=0;
  for await(const chunk of req){size+=chunk.length;if(size>limit)throw new Error('请求内容过大');parts.push(chunk);}
  return Buffer.concat(parts).toString('utf8');
}
export const consoleMime={'.js':'text/javascript','.mjs':'text/javascript','.css':'text/css','.html':'text/html','.txt':'text/plain','.svg':'image/svg+xml'};
const consoleCodes=new Set(['FILE_PASSWORD_REQUIRED','HOST_KEY_UNTRUSTED','HOST_KEY_MISMATCH','HOST_KEY_CONFIRMATION_STALE',
  'SSH_PYTHON','SSH_NATIVE_LIBRARY','SSH_ADDRESS','SSH_CONNECT','SSH_HANDSHAKE','SSH_WORKER_EXIT','SSH_TIMEOUT',
  'SSH_NODE_BACKEND','SSH_AUTH','SSH_CONFIG','SSH_DISCONNECTED','SSH_PTY','SSH_PROMPT_TIMEOUT','SSH_PROMPT_UNSUPPORTED']);
export function consoleError(error) {
  const result={ok:false,error:error instanceof Error?error.message:'操作失败'};
  if(error?.inventoryError){result.inventoryError=error.inventoryError;result.code=error.inventoryError.code;}
  if (consoleCodes.has(error?.code)) result.code=error.code;
  return result;
}
export async function startConsole({service,host='127.0.0.1',port=18623}) {
  if(host!=='127.0.0.1')throw new Error('管理控制台仅允许绑定 IPv4 本机回环地址');
  if(!Number.isInteger(port)||port<0||port>65535)throw new Error('控制台端口无效');
  const sessions=new Map();
  const code=randomBytes(30).toString('base64url');
  let origin='',accessFile='',cookieName='',attempts=0,intervalStart=Date.now();
  const server=createServer(async(req,res)=>{
    res.setHeader('Cache-Control','no-store');
    res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('X-Frame-Options','DENY');
    res.setHeader('Referrer-Policy','same-origin');
    res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    const send=(status,type,body)=>{res.writeHead(status,{'Content-Type':type+'; charset=utf-8'});res.end(body);};
    const json=(status,body)=>send(status,'application/json',JSON.stringify(body));
    try{
      if(!origin || req.headers.host!==new URL(origin).host){send(403,'text/plain','仅允许使用控制台文件列出的回环地址');return;}
      const url=new URL(req.url,origin), path=url.pathname;
      if(url.origin!==origin){send(403,'text/plain','地址不匹配');return;}
      const token=(req.headers.cookie||'').split(';').map(s=>s.trim()).find(s=>s.startsWith(cookieName+'='))?.slice(cookieName.length+1);
      const expiry=sessions.get(token)||0, authenticated=expiry>Date.now();
      if(token && !authenticated)sessions.delete(token);
      if(req.method==='POST'){
        if(req.headers.origin!==origin){json(403,{ok:false,error:'请求来源无效'});return;}
        if(path==='/login'){
          if(!req.headers['content-type']?.startsWith('application/x-www-form-urlencoded')){send(415,'text/plain','无效登录请求');return;}
          if(Date.now()-intervalStart>60000){attempts=0;intervalStart=Date.now();}
          if(attempts>=20){send(429,'text/plain','尝试过于频繁，请稍后再试');return;}
          const supplied=new URLSearchParams(await readBody(req,2048)).get('code')||'';
          if(!timingSafeEqual(digest(code),digest(supplied))){attempts++;send(403,'text/html',loginPage.replace('输入插件数据目录','口令错误。请输入插件数据目录'));return;}
          const key=randomBytes(32).toString('base64url'),now=Date.now();
          for(const [k,t] of sessions)if(t<now)sessions.delete(k);
          sessions.set(key,now+8*3600000);
          res.writeHead(303,{'Set-Cookie':cookieName+'='+key+'; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800','Location':'/'});res.end();return;
        }
        if(!authenticated){json(401,{ok:false,error:'请重新登录管理控制台'});return;}
        if(req.headers['x-dsh-console']!=='1'||!req.headers['content-type']?.startsWith('application/json')){json(403,{ok:false,error:'缺少管理请求标志'});return;}
        if(path==='/logout'){sessions.delete(token);res.setHeader('Set-Cookie',cookieName+'=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');json(200,{ok:true});return;}
        if(path!=='/api'){json(404,{ok:false,error:'接口不存在'});return;}
        const payload=JSON.parse(await readBody(req,MAX_BODY));
        if(typeof payload?.op!=='string'||!payload.args||Array.isArray(payload.args)||typeof payload.args!=='object')throw new Error('管理请求格式无效');
        const result=await service.human(payload.op,payload.args);
        json(200,{ok:true,result:result??null});return;
      }
      if(req.method!=='GET'){send(405,'text/plain','请求方式无效');return;}
      if(!authenticated){send(200,'text/html',loginPage);return;}
      const relative=path==='/'?'index.html':decodeURIComponent(path.slice(1));
      if(!/^[a-zA-Z0-9_./-]+$/.test(relative)||relative.split('/').includes('..')){send(404,'text/plain','文件不存在');return;}
      const f=resolve(root,relative);
      if(!f.startsWith(resolve(root)+sep)||!Object.hasOwn(consoleMime,extname(f))){send(404,'text/plain','文件不存在');return;}
      try{const bytes=await readFile(f);send(200,consoleMime[extname(f)],bytes);}catch{send(404,'text/plain','文件不存在');}
    }catch(err){if(!res.headersSent)json(400,consoleError(err));else res.end();}
  });
  server.headersTimeout=15000;server.requestTimeout=30000;server.maxHeadersCount=50;
  await new Promise((ok,bad)=>{server.once('error',bad);server.listen(port,host,ok);});
  const assigned=server.address().port;
  origin='http://127.0.0.1:'+assigned;cookieName='dsh_env_'+assigned;
  accessFile=join(service.directory,'console-access-'+assigned+'.txt');
  const temporary=accessFile+'.'+randomBytes(8).toString('hex');
  try{
    if(!((await stat(dirname(accessFile))).isDirectory()))throw new Error('控制台目录无效');
    await writeFile(temporary,origin+'/\n'+code+'\n',{mode:0o600,flag:'wx'});await rename(temporary,accessFile);
  }catch(err){server.close();await unlink(temporary).catch(()=>{});throw err;}
  return {url:origin,accessFile,async close(){sessions.clear();const stopped=new Promise(resolve=>server.close(resolve));server.closeAllConnections();await stopped;await unlink(accessFile).catch(()=>{});}};
}
