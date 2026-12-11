import { readFile } from 'node:fs/promises';
import { extname } from 'node:path';
import { readBody, consoleMime, consoleError } from './console-server.mjs';
import { ownerBrowserRejection, sameOriginIfPresent } from './dsh-ui-origin.mjs';

export const OWNER_CONSOLE = '/dsh-environment-manager/console/';
const assets = new Set(['index.html','theme.js','app.js','admin.js','source-import.js','terminal.js','palette.js','app.css','terminal.css',
  'vendor/xterm.css','vendor/xterm.mjs','vendor/fit.mjs']);
const webRoot = new URL('../web/',import.meta.url);

/** Same-origin DSH Web entry, bound only to DSH's authenticated owner browser peer. */
export function registerOwnerConsole(web, service, authentication) {
  const routes = [];
  const handler = async (req,res,peer) => {
    const send = (code,type,body) => {
      res.writeHead(code,{'Content-Type':type+'; charset=utf-8','Cache-Control':'no-store',
        'X-Content-Type-Options':'nosniff','Referrer-Policy':'same-origin','X-Frame-Options':'SAMEORIGIN',
        'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'self'"});
      res.end(body);
    };
    const json = (code,data) => send(code,'application/json',JSON.stringify(data));
    try {
      const rejection=ownerBrowserRejection(web.connection,req,peer,authentication);
      if(rejection){json(rejection,{ok:false,error:'需使用已登录的工作区所有者浏览器'});return;}
      const path=new URL(req.url,'http://localhost').pathname;
      if(req.method==='GET' && path===OWNER_CONSOLE.slice(0,-1)){
        res.writeHead(308,{'Location':OWNER_CONSOLE,'Cache-Control':'no-store'});res.end();return;
      }
      const relative=path.slice(OWNER_CONSOLE.length) || 'index.html';
      if(relative==='api' && req.method==='POST'){
        // Desktop strips Origin on the trusted application-to-Host hop.
        // Route admission already checked Host, credentials and any supplied Origin.
        if(!sameOriginIfPresent(req.headers) || req.headers['x-dsh-console']!=='1' ||
           !/^application\/json(?:;|$)/i.test(req.headers['content-type']||'')){
          json(403,{ok:false,error:'需要同源的管理页面操作'});return;
        }
        const input=JSON.parse(await readBody(req,12*1024*1024));
        if(typeof input?.op!=='string'||!input.args||typeof input.args!=='object'||Array.isArray(input.args))throw new Error('参数格式无效');
        const result=await service.human(input.op,input.args);
        json(200,{ok:true,result:result??null});return;
      }
      if(req.method!=='GET' || !assets.has(relative)){json(404,{ok:false,error:'页面不存在'});return;}
      send(200,consoleMime[extname(relative)],await readFile(new URL(relative,webRoot)));
    }catch(error){if(!res.headersSent)json(400,consoleError(error));else res.end();}
  };
  try{
    for(const path of [OWNER_CONSOLE.slice(0,-1),OWNER_CONSOLE,OWNER_CONSOLE+'api',...Array.from(assets,s=>OWNER_CONSOLE+s)]){
      routes.push(web.webServer.register({kind:'exact',path,auth:'required',handler}));
    }
    return ()=>{for(const stop of routes.reverse())stop();};
  }catch(error){for(const stop of routes.reverse())stop();throw error;}
}
