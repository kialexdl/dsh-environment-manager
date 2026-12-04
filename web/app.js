import { createAdmin, escapeHtml as html } from './admin.js';

const routes = {
  terminal:'远程控制台', assets:'环境资产', commands:'命令与策略', credentials:'登录凭据',
  sessions:'会话管理', access:'授权请求', providers:'插件接入', audit:'操作审计'
};
const managed = ['sessions','access','credentials','providers','audit'];

export async function mountApp(container, api) {
  if (!container || typeof api !== 'function') throw new Error('缺少管理页面或服务连接');
  const root = document.createElement('div');
  root.className = 'dsh-env';
  root.innerHTML = '<a href="#env-content" class="de-skip">跳到工作区</a>' +
    '<header class="de-bar"><div class="de-brand"><span class="de-mark" aria-hidden="true">›_</span>DSH 环境管理</div>' +
    '<nav aria-label="主导航"><button data-go="terminal">远程控制台</button><button data-go="assets">环境资产</button><button data-go="commands">命令与策略</button>' +
    '<div class="de-more"><button data-more aria-expanded="false" aria-haspopup="true">管理 ▾</button><div class="de-menu" hidden>' +
    managed.map(k=>'<button data-go="'+k+'">'+routes[k]+'</button>').join('')+
    '</div></div></nav>' +
    '<button class="de-inbox" hidden data-go="access"></button></header>' +
    '<div class="de-feedback" role="status" aria-live="polite" hidden></div>' +
    '<main id="env-content" tabindex="-1"></main><dialog class="de-dialog" aria-labelledby="env-dialog-title"></dialog>';
  container.textContent=''; container.append(root);
  const main = root.querySelector('main'), dlg = root.querySelector('dialog');
  const menu = root.querySelector('.de-menu'), more = root.querySelector('[data-more]');
  let data = {}, active = '', serial = 0, sequence = 0, accepted = 0, terminalCleanup = null, interval, timer, pendingPoll=false, destroyed=false;
  let admin,viewController;
  const feedback = (message, error=false) => {
    if (destroyed) return;
    const bar = root.querySelector('.de-feedback'); bar.textContent=message;
    bar.classList.toggle('de-error',error); bar.hidden=false;
    clearTimeout(timer); timer=setTimeout(()=>{bar.hidden=true;},error ? 9000 : 3500);
  };
  const report = error => feedback(error?.message || String(error),true);
  const closeDialog = () => { if (dlg.open) dlg.close(); };
  dlg.addEventListener('close',()=>{
    if(!dlg.open)dlg.replaceChildren();
  });
  const dialog = (title, body, wide=false) => {
    dlg.classList.toggle('de-wide',wide);
    dlg.innerHTML = '<header><h2 id="env-dialog-title">'+html(title)+'</h2><button type="button" data-close aria-label="关闭">×</button></header><div class="de-dialog-body">'+body+'</div>';
    dlg.querySelector('[data-close]').onclick = closeDialog;
    if (!dlg.open) dlg.showModal();
    return dlg.querySelector('.de-dialog-body');
  };
  const updateBadge = () => {
    const count = (data.pending || []).length, inbox = root.querySelector('.de-inbox');
    inbox.hidden = count===0; inbox.textContent='待授权 '+count;
  };
  const refreshSnapshot = async () => {
    const idx = ++sequence;
    const result = await api('snapshot',{});
    if (!result || !Array.isArray(result.hosts)) throw new Error('服务未返回环境资产');
    if (idx >= accepted && !destroyed) { accepted = idx; data = {...result,hosts:[...result.hosts].sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:a.id<b.id?-1:a.id>b.id?1:0)}; updateBadge(); main.dispatchEvent(new CustomEvent('terminal-snapshot',{detail:data})); }
    return data;
  };
  const shutdownTerminal = () => { if (terminalCleanup) { terminalCleanup(); terminalCleanup=null; } };
  async function go(route, options = {}) {
    if (!(route in routes) || destroyed) return;
    const local = ++serial;
    viewController?.abort();viewController=new AbortController();
    closeDialog(); shutdownTerminal(); active=route;
    menu.hidden=true; more.setAttribute('aria-expanded','false');
    more.textContent=managed.includes(route) ? routes[route]+' ▾' : '管理 ▾';
    more.classList.toggle('de-current',managed.includes(route));
    root.querySelectorAll('[data-go]').forEach(b=>{
      b.classList.toggle('de-current', b.dataset.go===route);
      if (b.dataset.go===route) b.setAttribute('aria-current','page'); else b.removeAttribute('aria-current');
    });
    main.className = route==='terminal' ? 'de-terminal-page' : 'de-admin-page';
    main.innerHTML='<p class="de-loading" role="status">正在加载…</p>';
    try {
      const snapshot = await refreshSnapshot();
      if (local!==serial || destroyed) return;
      main.textContent='';
      if (route==='terminal') {
        const {mountTerminal} = await import('./terminal.js');
        if (local!==serial || destroyed) return;
        const region=document.createElement('section'); main.append(region);
        const off = await mountTerminal(region,api,{snapshot,refreshSnapshot,snapshotEvents:main,reviewApproval:admin.reviewApproval,onNavigate:go,onError:report,signal:viewController.signal,...options});
        if (local!==serial || destroyed) { if (typeof off==='function') off(); }
        else if (typeof off==='function') terminalCleanup=off;
      } else {
        admin.render(route);
        if(route==='assets'&&options.verifyHost)admin.verifyHost(options.verifyHost).catch(report);
      }
    } catch(e) {
      if (local!==serial || destroyed) return;
      main.innerHTML='<section class="de-empty" role="alert"><h2>页面加载失败</h2><p>'+html(e?.message || e)+'</p><button class="de-btn" type="button">重试</button></section>';
      main.querySelector('button').onclick=()=>go(route,options);
    }
  }
  async function refreshPage() {
    const view=active, version=serial;
    await refreshSnapshot();
    if (!destroyed && serial===version && view!=='terminal') admin.render(view);
  }
  admin = createAdmin({main,getData:()=>data,api,dialog,closeDialog,go,refresh:refreshPage,feedback,report,getViewSignal:()=>viewController?.signal});
  more.onclick=()=>{menu.hidden=!menu.hidden;more.setAttribute('aria-expanded',String(!menu.hidden));};
  root.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>go(b.dataset.go));
  const outside = e => {if (!e.target.closest?.('.de-more')) {menu.hidden=true;more.setAttribute('aria-expanded','false');}};
  const escape = e => {if(e.key==='Escape'&&!menu.hidden){menu.hidden=true;more.setAttribute('aria-expanded','false');more.focus();}};
  document.addEventListener('pointerdown',outside); root.addEventListener('keydown',escape);
  const params=new URL(location.href).searchParams,verifyHost=params.get('verifyHost');
  if(verifyHost)await go('assets',{verifyHost});
  else await go('terminal',{initialHostId:params.get('hostId'),initialIdentityId:params.get('identityId')});
  interval = setInterval(async()=>{
    if (destroyed || pendingPoll || document.hidden) return;
    pendingPoll = true;
    try {
      const previous=JSON.stringify([data.pending,data.terminals,data.connections]); await refreshSnapshot();
      if (!destroyed && !dlg.open && ['sessions','access'].includes(active) && previous!==JSON.stringify([data.pending,data.terminals,data.connections])) admin.render(active);
    } catch { /* Explicit refresh displays service errors. */ }
    finally { pendingPoll=false; }
  }, 6000);
  return () => {
    destroyed=true; serial++; viewController?.abort();clearInterval(interval); clearTimeout(timer); shutdownTerminal(); closeDialog();
    document.removeEventListener('pointerdown',outside); root.removeEventListener('keydown',escape); root.remove();
  };
}

export async function humanApi(op, args={}) {
  const response=await fetch(new URL('api', document.baseURI),{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',
    headers:{'Content-Type':'application/json','X-DSH-Console':'1'},body:JSON.stringify({op,args})});
  let envelope; try { envelope=await response.json(); } catch { throw new Error('管理会话已失效或服务不可用，请重新打开控制台'); }
  if (!response.ok || envelope.ok!==true) {
    const error=new Error(typeof envelope.error==='string'?envelope.error:envelope.error?.message||'请求失败（'+response.status+'）');
    error.inventoryError=envelope.inventoryError;
    error.code=envelope.code??envelope.error?.code;throw error;
  }
  return envelope.result;
}

const site = document.getElementById('dsh-environment-app');
if (site) mountApp(site,humanApi).catch(e=>{site.textContent=e.message;});
