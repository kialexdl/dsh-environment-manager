import { createAdmin, escapeHtml as html } from './admin.js';
import { createCommandPalette } from './palette.js';

const PAGE_LABELS = {
  assets: '环境资产',
  terminal: '远程终端',
  approvals: '授权中心',
  audit: '操作审计',
  manage: '治理与配置'
};

// Keep backwards compatibility with legacy route names used in internal calls.
const ROUTE_ALIASES = {
  assets: { route: 'assets' },
  terminal: { route: 'terminal' },
  approvals: { route: 'approvals' },
  access: { route: 'approvals', tab: 'pending' },
  sessions: { route: 'approvals', tab: 'connections' },
  audit: { route: 'audit' },
  manage: { route: 'manage' },
  commands: { route: 'manage', tab: 'policy' },
  credentials: { route: 'manage', tab: 'credentials' },
  providers: { route: 'manage', tab: 'providers' }
};

const ICONS = {
  assets: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>',
  terminal: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>',
  approvals: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></svg>',
  audit: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15 14"/></svg>',
  manage: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="4" y1="6" x2="20" y2="6"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="18" x2="20" y2="18"/><circle cx="9" cy="6" r="2" fill="currentColor"/><circle cx="15" cy="12" r="2" fill="currentColor"/><circle cx="11" cy="18" r="2" fill="currentColor"/></svg>',
  search: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>',
  folder: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>',
  sun: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><line x1="12" y1="2" x2="12" y2="5"/><line x1="12" y1="19" x2="12" y2="22"/><line x1="4.93" y1="4.93" x2="7.05" y2="7.05"/><line x1="16.95" y1="16.95" x2="19.07" y2="19.07"/><line x1="2" y1="12" x2="5" y2="12"/><line x1="19" y1="12" x2="22" y2="12"/><line x1="4.93" y1="19.07" x2="7.05" y2="16.95"/><line x1="16.95" y1="7.05" x2="19.07" y2="4.93"/></svg>',
  moon: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>'
};

export async function mountApp(container, api) {
  if (!container || typeof api !== 'function') throw new Error('缺少管理页面或服务连接');
  const root = document.createElement('div');
  root.className = 'dsh-env';
  root.innerHTML =
    '<a href="#env-content" class="de-skip">跳到工作区</a>' +
    '<aside class="de-rail" aria-label="环境管理导航">' +
      '<div class="de-brand"><span class="de-mark" aria-hidden="true">›_</span><span class="de-brand-title">环境管理</span></div>' +
      '<div class="de-rail-group">工作区</div>' +
      '<nav aria-label="工作区">' +
        '<button type="button" class="de-nav-btn" data-go="assets"><span class="de-nav-icon">' + ICONS.assets + '</span><span>环境资产</span></button>' +
        '<button type="button" class="de-nav-btn" data-go="terminal"><span class="de-nav-icon">' + ICONS.terminal + '</span><span>远程终端</span><span class="de-nav-count" data-count="terminal" hidden></span></button>' +
        '<button type="button" class="de-nav-btn" data-go="approvals"><span class="de-nav-icon">' + ICONS.approvals + '</span><span>授权中心</span><span class="de-nav-count de-warn" data-count="approvals" hidden></span></button>' +
      '</nav>' +
      '<div class="de-rail-group">治理</div>' +
      '<nav aria-label="治理">' +
        '<button type="button" class="de-nav-btn" data-go="audit"><span class="de-nav-icon">' + ICONS.audit + '</span><span>操作审计</span></button>' +
        '<button type="button" class="de-nav-btn" data-go="manage"><span class="de-nav-icon">' + ICONS.manage + '</span><span>治理与配置</span></button>' +
      '</nav>' +
      '<div class="de-rail-foot">DeepSeek Harness</div>' +
    '</aside>' +
    '<div class="de-shell">' +
      '<header class="de-topbar">' +
        '<div class="de-crumb">' +
          '<button type="button" class="de-icon-btn" data-toggle-nav hidden><svg width="17" height="17" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><rect x="2" y="3" width="16" height="14" rx="2"/><path d="M7 3v14"/></svg></button>' +
          '<span class="de-crumb-root">环境管理</span>' +
          '<span class="de-crumb-sep de-crumb-root" aria-hidden="true">/</span>' +
          '<span class="de-crumb-current" data-crumb>环境资产</span>' +
        '</div>' +
        '<div class="de-topbar-controls">' +
          '<label class="de-scope-wrap">' + ICONS.folder + '<span class="de-scope-label">浏览范围</span>' +
            '<select data-scope aria-label="资产浏览范围"><option value="">全部环境</option></select>' +
          '</label>' +
          '<button type="button" class="de-search-trigger" data-palette aria-label="搜索主机、连接或页面">' +
            ICONS.search + '<span class="de-search-label">查找主机或连接</span><kbd class="de-kbd">Ctrl K</kbd>' +
          '</button>' +
          '<button type="button" class="de-icon-btn" data-theme-toggle aria-label="切换深浅色主题"></button>' +
        '</div>' +
      '</header>' +
      '<div class="de-feedback" role="status" aria-live="polite" hidden></div>' +
      '<main id="env-content" tabindex="-1"></main>' +
    '</div>' +
    '<dialog class="de-dialog" aria-labelledby="env-dialog-title"></dialog>';

  container.textContent = '';
  container.append(root);

  const main = root.querySelector('main');
  const dlg = root.querySelector('dialog.de-dialog');
  const rail = root.querySelector('.de-rail');
  const navToggle = root.querySelector('[data-toggle-nav]');
  const navKey = 'dsh-env-nav-hidden:' + location.pathname;
  let navHidden = false;
  try { navHidden = sessionStorage.getItem(navKey) === 'true'; } catch {}
  function updateNavigation(route) {
    navToggle.hidden = route !== 'terminal';
    rail.hidden = route === 'terminal' && navHidden;
    navToggle.title = rail.hidden ? '展开导航栏' : '收起导航栏';
    navToggle.setAttribute('aria-label', navToggle.title);
    navToggle.setAttribute('aria-expanded', String(!rail.hidden));
  }
  navToggle.onclick = () => {
    navHidden = !navHidden;
    updateNavigation(active);
    try { sessionStorage.setItem(navKey, String(navHidden)); } catch {}
  };
  const crumb = root.querySelector('[data-crumb]');
  const scopeSelect = root.querySelector('[data-scope]');
  const themeBtn = root.querySelector('[data-theme-toggle]');
  const paletteBtn = root.querySelector('[data-palette]');

  let data = {};
  let active = '';
  let scope = '';
  let serial = 0;
  let sequence = 0;
  let accepted = 0;
  let terminalCleanup = null;
  let interval;
  let timer;
  let pendingPoll = false;
  let destroyed = false;
  let admin;
  let viewController;

  const feedback = (message, error = false) => {
    if (destroyed) return;
    const bar = root.querySelector('.de-feedback');
    bar.textContent = message;
    bar.classList.toggle('de-error', error);
    bar.hidden = false;
    clearTimeout(timer);
    timer = setTimeout(() => { bar.hidden = true; }, error ? 9000 : 3500);
  };
  const report = error => feedback(error?.message || String(error), true);

  const closeDialog = () => { if (dlg.open) dlg.close(); };
  dlg.addEventListener('close', () => {
    if (!dlg.open) dlg.replaceChildren();
  });
  const dialog = (title, body, wide = false) => {
    dlg.classList.toggle('de-wide', wide);
    dlg.innerHTML = '<header><h2 id="env-dialog-title">' + html(title) + '</h2><button type="button" data-close aria-label="关闭">×</button></header><div class="de-dialog-body">' + body + '</div>';
    dlg.querySelector('[data-close]').onclick = closeDialog;
    if (!dlg.open) dlg.showModal();
    return dlg.querySelector('.de-dialog-body');
  };

  function syncThemeButton() {
    const dark = (document.documentElement.dataset.theme || 'dark') !== 'light';
    themeBtn.innerHTML = dark ? ICONS.sun : ICONS.moon;
    const label = dark ? '切换浅色外观' : '切换深色外观';
    themeBtn.title = label;
    themeBtn.setAttribute('aria-label', label);
  }
  syncThemeButton();
  const onThemeEvent = () => syncThemeButton();
  document.documentElement.addEventListener('dsh-console-theme', onThemeEvent);
  themeBtn.onclick = () => {
    if (window.__dshEnvTheme?.toggle) {
      window.__dshEnvTheme.toggle();
    } else {
      const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
      document.documentElement.dataset.theme = next;
      document.documentElement.dispatchEvent(new Event('dsh-console-theme'));
    }
    syncThemeButton();
  };

  function syncScopeSelector() {
    const envs = Array.isArray(data.environments) ? data.environments : [];
    if (scope && !envs.some(e => e.id === scope)) scope = '';
    const optionsHtml = '<option value="">全部环境</option>' +
      envs.map(e => '<option value="' + html(e.id) + '">' + html(e.name) + '</option>').join('');
    if (scopeSelect.innerHTML !== optionsHtml) scopeSelect.innerHTML = optionsHtml;
    scopeSelect.value = scope;
  }

  function setScope(nextScope) {
    const envs = Array.isArray(data.environments) ? data.environments : [];
    scope = nextScope && envs.some(e => e.id === nextScope) ? nextScope : '';
    scopeSelect.value = scope;
    updateBadges();
    main.dispatchEvent(new CustomEvent('scope-changed', { detail: { scope } }));
    if (active && active !== 'terminal' && !destroyed) admin.render(active);
  }
  scopeSelect.onchange = () => setScope(scopeSelect.value);

  const updateBadges = () => {
    const hostsById = new Map((data.hosts || []).map(h => [h.id, h]));
    const pendingInScope = (data.pending || []).filter(r => !scope || hostsById.get(r.hostId)?.envId === scope);
    const liveConns = (data.connections || []).filter(c => c.state !== 'closed' && c.online !== false).length +
      (data.terminals || []).filter(t => !t.managedConnectionId && !t.shared && t.state !== 'closed' && t.online !== false && !t.closed).length;

    const appBadge = root.querySelector('[data-count="approvals"]');
    appBadge.hidden = pendingInScope.length === 0;
    appBadge.textContent = String(pendingInScope.length);

    const termBadge = root.querySelector('[data-count="terminal"]');
    termBadge.hidden = liveConns === 0;
    termBadge.textContent = String(liveConns);
  };

  const refreshSnapshot = async () => {
    const idx = ++sequence;
    const result = await api('snapshot', {});
    if (!result || !Array.isArray(result.hosts)) throw new Error('服务未返回环境资产');
    if (idx >= accepted && !destroyed) {
      accepted = idx;
      data = {
        ...result,
        hosts: [...result.hosts].sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
      };
      syncScopeSelector();
      updateBadges();
      main.dispatchEvent(new CustomEvent('terminal-snapshot', { detail: data }));
    }
    return data;
  };

  const shutdownTerminal = () => {
    if (terminalCleanup) {
      terminalCleanup();
      terminalCleanup = null;
    }
  };

  async function go(rawRoute, options = {}) {
    if (destroyed) return;
    const mapped = ROUTE_ALIASES[rawRoute];
    if (!mapped) return;
    const route = mapped.route;
    const mergedOptions = { ...(mapped.tab ? { tab: mapped.tab } : {}), ...options };

    const local = ++serial;
    viewController?.abort();
    viewController = new AbortController();
    closeDialog();
    shutdownTerminal();
    active = route;
    updateNavigation(route);
    crumb.textContent = PAGE_LABELS[route] || route;

    root.querySelectorAll('[data-go]').forEach(b => {
      const current = b.dataset.go === route;
      b.classList.toggle('de-current', current);
      if (current) b.setAttribute('aria-current', 'page');
      else b.removeAttribute('aria-current');
    });

    main.className = route === 'terminal' ? 'de-terminal-page' : 'de-admin-page';
    main.innerHTML = '<p class="de-loading" role="status">正在加载…</p>';

    try {
      const snapshot = await refreshSnapshot();
      if (local !== serial || destroyed) return;
      main.textContent = '';
      if (route === 'terminal') {
        const { mountTerminal } = await import('./terminal.js');
        if (local !== serial || destroyed) return;
        const region = document.createElement('section');
        region.style.display = 'flex';
        region.style.flex = '1 1 0';
        region.style.minHeight = '0';
        region.style.minWidth = '0';
        main.append(region);
        const off = await mountTerminal(region, api, {
          snapshot,
          getScope: () => scope,
          refreshSnapshot,
          snapshotEvents: main,
          reviewApproval: admin.reviewApproval,
          manageNodeAccess: admin.accessHost,
          onNavigate: go,
          onError: report,
          signal: viewController.signal,
          ...mergedOptions
        });
        if (local !== serial || destroyed) {
          if (typeof off === 'function') off();
        } else if (typeof off === 'function') {
          terminalCleanup = off;
        }
      } else {
        if (mergedOptions.tab) admin.setTab(route, mergedOptions.tab);
        admin.render(route);
        if (route === 'assets' && mergedOptions.verifyHost) admin.verifyHost(mergedOptions.verifyHost).catch(report);
        if (route === 'assets' && mergedOptions.inspectHost) admin.inspectHost(mergedOptions.inspectHost);
      }
    } catch (e) {
      if (local !== serial || destroyed) return;
      main.innerHTML = '<section class="de-empty" role="alert"><h2>页面加载失败</h2><p>' + html(e?.message || e) + '</p><button class="de-btn" type="button">重试</button></section>';
      main.querySelector('button').onclick = () => go(rawRoute, options);
    }
  }

  async function refreshPage() {
    const view = active;
    const version = serial;
    await refreshSnapshot();
    if (!destroyed && serial === version && view !== 'terminal') admin.render(view);
  }

  admin = createAdmin({
    main,
    getData: () => data,
    getScope: () => scope,
    setScope,
    api,
    dialog,
    closeDialog,
    go,
    refresh: refreshPage,
    feedback,
    report,
    getViewSignal: () => viewController?.signal
  });

  const palette = createCommandPalette({
    root,
    getData: () => data,
    getScope: () => scope,
    onNavigate: (route, opts) => go(route, opts),
    onOpenHost: hostId => go('assets', { inspectHost: hostId }),
    onResumeConnection: opts => go('terminal', opts)
  });

  paletteBtn.onclick = () => palette.open();
  root.querySelectorAll('[data-go]').forEach(b => { b.onclick = () => go(b.dataset.go); });

  const onKeyDown = e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      const target = e.target;
      if (active === 'terminal' && target?.closest?.('.xterm')) return;
      e.preventDefault();
      palette.toggle();
    }
  };
  window.addEventListener('keydown', onKeyDown);

  const params = new URL(location.href).searchParams;
  const verifyHost = params.get('verifyHost');
  const initialHostId = params.get('hostId');
  const initialIdentityId = params.get('identityId');
  const wantsPending=()=>['#pending-approvals','#pending-approvals-open'].includes(location.hash);
  const openPending=()=>{
    if(scope)setScope('');
    return go('access');
  };
  const onHashChange=()=>{if(wantsPending())openPending();};
  window.addEventListener('hashchange',onHashChange);
  if (wantsPending()) await openPending();
  else if (verifyHost) await go('assets', { verifyHost });
  else if (initialHostId) await go('terminal', { initialHostId, initialIdentityId });
  else await go('assets');

  interval = setInterval(async () => {
    if (destroyed || pendingPoll || document.hidden) return;
    pendingPoll = true;
    try {
      const previous = JSON.stringify([data.pending, data.terminals, data.connections, data.grants]);
      await refreshSnapshot();
      if (!destroyed && !dlg.open && active === 'approvals' &&
        previous !== JSON.stringify([data.pending, data.terminals, data.connections, data.grants])) {
        admin.render(active);
      }
    } catch { /* Explicit refresh displays service errors. */ }
    finally { pendingPoll = false; }
  }, 6000);

  return () => {
    destroyed = true;
    serial++;
    viewController?.abort();
    clearInterval(interval);
    clearTimeout(timer);
    shutdownTerminal();
    closeDialog();
    palette.destroy();
    window.removeEventListener('keydown', onKeyDown);
    window.removeEventListener('hashchange',onHashChange);
    document.documentElement.removeEventListener('dsh-console-theme', onThemeEvent);
    root.remove();
  };
}

export async function humanApi(op, args = {}) {
  const response = await fetch(new URL('api', document.baseURI), {
    method: 'POST',
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    headers: { 'Content-Type': 'application/json', 'X-DSH-Console': '1' },
    body: JSON.stringify({ op, args })
  });
  let envelope;
  try { envelope = await response.json(); }
  catch { throw new Error('管理会话已失效或服务不可用，请重新打开控制台'); }
  if (!response.ok || envelope.ok !== true) {
    const error = new Error(typeof envelope.error === 'string' ? envelope.error : envelope.error?.message || '请求失败（' + response.status + '）');
    error.inventoryError = envelope.inventoryError;
    error.code = envelope.code ?? envelope.error?.code;
    throw error;
  }
  return envelope.result;
}

const site = document.getElementById('dsh-environment-app');
if (site) mountApp(site, humanApi).catch(e => { site.textContent = e.message; });
