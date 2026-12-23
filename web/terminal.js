import { reviewHostKey, keyboardNotice, keyboardAccessLabel, resetKeyboardLabel } from './admin.js';
import { Terminal } from './vendor/xterm.mjs';
import { FitAddon } from './vendor/fit.mjs';

const LAYOUTS = [['single', '单窗'], ['side', '左右分屏'], ['stack', '上下分屏']];

function deviceStatus(s) {
  if (s.devicePrompt === 'password') return '等待人工认证';
  if (s.devicePrompt === 'confirm') return '等待人工确认';
  if (s.devicePrompt === 'pager') return '分页中';
  if (s.pendingConfiguration) return '配置待提交';
  if (s.awaitingInitialPrompt) return '等待设备提示符';
  return ({ starting: '正在初始化', editing: '输入未完成', busy: '执行中', private: '私密输入',
    untracked: '请核对设备状态', ready: '已就绪' })[s.terminalState] || '已连接';
}

// The prompt can move to another view even when the terminal remains ready.
function syncDevice(s, result) {
  let changed = false;
  for (const key of ['terminalType', 'view', 'devicePrompt', 'pendingConfiguration', 'initializationWarning']) {
    if (Object.hasOwn(result, key) && s[key] !== result[key]) {
      s[key] = result[key];
      changed = true;
    }
  }
  return changed;
}

// Each xterm renderer owns its colors; updating options preserves its buffer, selection and connection.
function terminalTheme() {
  const styles = getComputedStyle(document.documentElement);
  const color = name => styles.getPropertyValue('--et-' + name).trim();
  const theme = {
    background: color('bg') || '#101113',
    foreground: color('fg') || '#e8ebf0',
    cursor: color('cursor') || '#f9fafb',
    cursorAccent: color('bg') || '#101113',
    selectionBackground: color('selection') || 'rgba(122,170,255,0.28)'
  };
  if (document.documentElement.dataset.theme === 'light') {
    Object.assign(theme, {
      black: '#161b22', red: '#cf2626', green: '#1a8a4b', yellow: '#9a6006', blue: '#2b5fc7',
      magenta: '#7c3aed', cyan: '#0e7490', white: '#4e545b', brightBlack: '#60676f',
      brightRed: '#dc2626', brightGreen: '#16a34a', brightYellow: '#b06c0a', brightBlue: '#3b6fd8',
      brightMagenta: '#9333ea', brightCyan: '#0891b2', brightWhite: '#232529'
    });
  } else {
    Object.assign(theme, {
      black: '#1f2023', red: '#f47676', green: '#5ed38e', yellow: '#ebb556', blue: '#7aaaff',
      magenta: '#c49bff', cyan: '#67d4e0', white: '#d4d8df', brightBlack: '#787d84',
      brightRed: '#ff9494', brightGreen: '#7ee6a8', brightYellow: '#f5cb78', brightBlue: '#9bc0ff',
      brightMagenta: '#d8bcff', brightCyan: '#8ce3ec', brightWhite: '#f9fafb'
    });
  }
  return theme;
}

const LIMIT = 8 * 1024 * 1024;
const encoder = new TextEncoder();
// The command strip and its history are plain text, never terminal input.
const commandText = text => text.replace(/[\p{Cf}\p{Cs}]/gu, c => '\\u{' + c.codePointAt(0).toString(16) + '}');
const el = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
};
function btn(label, run, cls = '') {
  const b = el('button', cls, label);
  b.type = 'button';
  b.addEventListener('click', run);
  return b;
}
function setAttr(n, name, val) { n.setAttribute(name, String(val)); return n; }
function b64(bytes) {
  let raw = '';
  for (let i = 0; i < bytes.length; i += 16384) raw += String.fromCharCode(...bytes.subarray(i, i + 16384));
  return btoa(raw);
}
function bytes(str) { return Uint8Array.from(atob(str), c => c.charCodeAt(0)); }
function restored(key) {
  try { return JSON.parse(sessionStorage.getItem(key)) || {}; } catch { return {}; }
}
function sizeText(n) {
  if (!Number.isFinite(n)) return '—';
  if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MiB';
  if (n >= 1024) return (n / 1024).toFixed(1) + ' KiB';
  return n + ' B';
}
function scopeMatches(scope, h) { return !scope || scope === 'global' || scope === 'host:' + h.id || scope === 'env:' + h.envId; }
function showModal(target, title, content, actions = []) {
  const d = el('dialog', 'et-dialog');
  const head = el('header');
  head.append(el('h2', '', title), setAttr(btn('×', () => d.close()), 'aria-label', '关闭'));
  const body = el('div', 'et-dbody');
  body.append(content);
  const foot = el('footer');
  for (const [label, run, cls] of actions) foot.append(btn(label, () => run(d), cls));
  d.append(head, body);
  if (actions.length) d.append(foot);
  target.append(d);
  d.addEventListener('close', () => d.remove(), { once: true });
  d.showModal();
  return d;
}

export async function mountTerminal(container, api, options = {}) {
  const scope = new AbortController();
  const signal = scope.signal;
  if (options.signal?.aborted) return () => {};

  let stopped = false;
  let layout = 'single';
  let active = null;
  let visible = [];
  let zoom = null;
  let split = 50;
  let pendingFocus = null;
  let snap = options.snapshot || await api('snapshot', {});
  let descriptors = [];
  let hostFilter = '';
  let showAllScopes = false;
  let fitTimer;
  let opening = false;

  const key = 'dsh-env-terminal-layout:' + (options.storageKey || location.pathname);
  const old = restored(key);
  let inspectorOpen = old.inspector !== false;
  let catalogOpen = old.catalog !== false;
  // Narrow drawers are transient and never overwrite the wide layout.
  let compact = false;
  let drawer = null;
  const terminals = new Map();

  document.documentElement.addEventListener('dsh-console-theme', () => {
    const theme = terminalTheme();
    for (const view of terminals.values()) if (view.term) view.term.options.theme = theme;
  }, { signal });

  const root = el('section', 'et-root');
  const cols = el('div', 'et-cols');
  const aside = el('aside', 'et-catalog');
  const catalogHead = el('div', 'et-catalog-head');
  const count = el('span', 'et-catalog-count');
  catalogHead.append(el('strong', '', '主机目录'), count);
  const tree = el('div', 'et-tree');
  const scopeHintBtn = btn('', () => { showAllScopes = !showAllScopes; renderTree(); }, 'et-link');
  scopeHintBtn.hidden = true;

  const main = el('section', 'et-console');
  const tabbar = el('div', 'et-tabbar');
  const tabs = el('div', 'et-tabs');
  const tabActions = el('div', 'et-tab-actions');
  const activeConnsBtn = btn('活动连接', () => openConnectionsPicker());
  function togglePanel(panel) {
    if (compact) drawer = drawer === panel ? null : panel;
    else if (panel === 'catalog') catalogOpen = !catalogOpen;
    else inspectorOpen = !inspectorOpen;
    renderInspector();
    persist();
    scheduleFit();
  }
  const catalogBtn = btn('主机目录', () => togglePanel('catalog'));
  catalogHead.append(setAttr(btn('×', () => togglePanel('catalog')), 'aria-label', '收起主机目录'));
  const inspectorBtn = btn('检查器', () => togglePanel('inspector'));
  const newButton = btn('新建终端', () => chooseHost(), 'et-primary');
  tabActions.append(activeConnsBtn, inspectorBtn, newButton);
  tabbar.append(catalogBtn, tabs, tabActions);

  const bar = el('div', 'et-bar');
  const desk = el('div', 'et-desk');
  const status = setAttr(el('div', 'et-notice'), 'role', 'status');
  const handoffNote = el('div');
  const message = el('div');
  handoffNote.hidden = true;
  status.append(handoffNote, message);
  const splitHandle = setAttr(el('div', 'et-divider'), 'role', 'separator');
  splitHandle.tabIndex = 0;

  const search = el('input', 'et-search');
  search.type = 'search';
  search.placeholder = '搜索主机或地址';
  search.setAttribute('aria-label', '搜索主机或地址');
  search.addEventListener('input', () => { hostFilter = search.value.trim().toLowerCase(); renderTree(); });
  aside.append(catalogHead, search, scopeHintBtn, tree);
  if (options.onNavigate) aside.append(btn('管理环境资产', () => options.onNavigate('assets'), 'et-link'));

  const toolbarRight = el('div', 'et-toolbar-group');
  const fileBtn = btn('文件', () => activeView() && files(activeView()));
  const quickBtn = btn('快捷命令', () => activeView() && quick(activeView()));
  const searchBtn = btn('查找输出', () => activeView() && findOutput(activeView()));
  const moreBtn = btn('更多', () => sessionMenu(active));

  const passwordPicker = el('div', 'et-password-picker');
  const passwordBtn = btn('粘贴密码 ▾', togglePasswordMenu);
  passwordBtn.setAttribute('aria-expanded', 'false');
  passwordBtn.title = '选择当前主机的已存密码，粘贴后按回车提交';
  const passwordMenu = setAttr(el('div', 'et-password-menu'), 'aria-label', '当前节点的密码');
  passwordMenu.setAttribute('role', 'group');
  passwordMenu.hidden = true;
  passwordPicker.append(passwordBtn, passwordMenu);
  let passwordView = null;
  let menuRequest = 0;

  const switchBtn = btn('切换用户', beginElevation);
  const switchTarget = el('span', 'et-muted');
  const sendPassword = btn('发送已存密码', () => elevationAction('send'));
  const verifySwitch = btn('已返回命令提示符，核验身份', () => elevationAction('verify'));
  toolbarRight.append(fileBtn, quickBtn, switchBtn, switchTarget, sendPassword, verifySwitch, searchBtn, passwordPicker, moreBtn);

  const layoutBtns = el('div', 'et-layout');
  for (const [id, label] of LAYOUTS) {
    const b = btn(label, () => changeLayout(id));
    b.dataset.layout = id;
    layoutBtns.append(b);
  }
  bar.append(toolbarRight, layoutBtns);

  const approval = el('div', 'et-approval');
  approval.hidden = true;
  approval.setAttribute('aria-label', '本终端的授权请求');

  const inspector = el('aside', 'et-inspector');
  inspector.setAttribute('aria-label', '会话检查器');

  main.append(tabbar, bar, desk, approval, status);
  cols.append(aside, main, inspector);
  root.append(cols);
  container.replaceChildren(root);

  const host = id => snap.hosts.find(h => h.id === id);
  const isVrp = s => s?.terminalType === 'vrp' || (!!s && host(s.hostId)?.terminalType === 'vrp');
  const envName = id => snap.environments?.find(e => e.id === id)?.name || id || '未分组';
  const user = s => s.user || host(s.hostId)?.identities?.find(x => x.id === s.identityId)?.user || '';
  const name = s => host(s.hostId)?.name || s.hostName || s.name || s.hostId;
  const displayView = id => terminals.get(id);
  const activeView = () => displayView(active);
  const tabId = v => v.s.id;
  const sharedId = s => s?.managedConnectionId || (s?.shared ? s.connectionId || s.id : null);
  // Ownership belongs to this view only. Never persist the token or infer it
  // from a shared connection's public state (another window may own it).
  const targetOf = v => v.controlToken ? { id: v.s.id, controlToken: v.controlToken } : { id: v.s.id };
  const canInput = v => !!v && !stopped && !v.dead && live(v.s) && !v.controlBusy &&
    (!sharedId(v.s) || (!!v.controlToken && v.cursor >= v.controlOffset));

  async function writeTerminal(v, op, args = {}) {
    const request = api(op, { ...targetOf(v), ...args });
    v.writes.add(request);
    try { return await request; }
    finally { v.writes.delete(request); }
  }

  function notify(msg) { if (!stopped) message.textContent = String(msg || ''); }
  function persist() {
    const shared = descriptors.map(sharedId).filter(Boolean);
    const savedId = id => { const connection = sharedId(terminals.get(id)?.s); return connection ? 'shared:' + connection : id; };
    try {
      sessionStorage.setItem(key, JSON.stringify({
        active: savedId(active),
        layout,
        visible: visible.map(savedId),
        split,
        shared,
        catalog: catalogOpen,
        inspector: inspectorOpen
      }));
    } catch { /* ignore */ }
  }

  let displayedApproval = null;
  let decidingApproval = null;
  function refreshApproval() {
    const v = activeView();
    const req = sharedId(v?.s) && (snap.pending || []).find(r =>
      r.chatId === v.s.chatId && r.hostId === v.s.hostId && r.identityId === v.s.identityId &&
      (!r.action?.terminalId || r.action.terminalId === v.s.id) &&
      ['run', 'elevate', 'command_plan', 'terminal_reply'].includes(r.action?.kind)
    );
    if (displayedApproval === req?.id) return;
    displayedApproval = req?.id;
    approval.hidden = !req;
    approval.replaceChildren();
    if (!req) { scheduleFit(); return; }
    const target = req.action.kind === 'elevate' ? 'root' : req.action.expectedUser || v.s.effectiveUser || user(v.s);
    const users = [req.action.expectedUser, target].filter((item, i, all) => item && (i === 0 || item !== all[i - 1]));
    const label = el('strong', '', '等待你授权 · ' + (v.s.chatLabel || v.s.chatId) + ' · ' + name(v.s) + ' · ' + users.join(' → '));
    const plan = req.action.kind === 'command_plan';
    const isReply = req.action.kind === 'terminal_reply';
    const isKeyboard = isReply && req.action.keyboard === true;
    let code;
    if (plan) {
      code = setAttr(el('ol', 'et-plan-commands'), 'aria-label', '待授权的命令');
      for (const command of req.action.commands || []) {
        const item = el('li');
        item.append(el('pre', '', command));
        code.append(item);
      }
    } else if (isKeyboard) {
      code = el('pre', '', [req.action.command, req.action.program && '前台程序  ' + req.action.program, req.action.prompt, '拟发送按键  ' + req.action.replyLabel].filter(Boolean).join('\n'));
    } else {
      code = el('pre', '', isReply ? ('提示：' + (req.action.prompt || '') + '\n拟发送：' + (req.action.replyLabel || '')) : (req.action.command || req.command));
    }
    const controls = el('div', 'et-toolbar-group');
    const canRemember = req.action.kind === 'run' && (req.allowSessionRemember === true || req.action.allowSessionRemember === true);
    const decide = async (allow, { rememberCommand = false, keyboard } = {}) => {
      if (decidingApproval || stopped || displayedApproval !== req.id) return;
      decidingApproval = req.id;
      for (const b of controls.children) b.disabled = true;
      try {
        const decision = await api('access.decide', {
          id: req.id,
          allow,
          ...(plan && allow ? { reviewedPlan: true } : {}),
          ...(keyboard ? { keyboard } : {}),
          ...(rememberCommand ? { rememberCommand: true } : {})
        });
        if (stopped) return;
        if (decision.status !== (allow ? 'approved' : 'rejected')) throw Error('请求已失效');
        snap = { ...snap, pending: snap.pending.filter(r => r.id !== req.id) };
        refreshApproval();
        if (keyboard) notify(allow ? '本连接已允许助手按键。' : '本连接已禁止助手按键。');
        else notify(allow ? (plan ? '已允许此命令组。' : rememberCommand ? '已允许并记住本会话复用此命令。' : '已允许本次执行。') : '已拒绝此次请求。');
        if (options.refreshSnapshot) await options.refreshSnapshot();
      } catch (error) {
        if (!stopped) err(error);
      } finally {
        decidingApproval = null;
        for (const b of controls.children) b.disabled = false;
      }
    };
    const accept = btn(isKeyboard ? '仅发送本次按键' : isReply ? '发送本次应答' : plan ? '允许此命令组' : '仅允许本次执行', () => decide(true), canRemember ? '' : 'et-primary');
    if (plan && !(req.action.commands?.length >= 2)) accept.disabled = true;
    if (isKeyboard) controls.append(btn('本连接禁止助手按键', () => decide(false, { keyboard: 'deny' })));
    controls.append(btn(isKeyboard ? '拒绝本次' : '拒绝', () => decide(false), 'et-danger'));
    if (isKeyboard && req.action.allowSessionKeyboard === true)
      controls.append(btn('本连接允许助手按键', () => decide(true, { keyboard: 'session' })));
    controls.append(accept);
    if (canRemember) controls.append(btn('本会话允许此命令', () => decide(true, { rememberCommand: true }), 'et-primary'));
    const offer = !isVrp(v.s) && !isKeyboard && (req.scopeOffer || req.action.scopeOffer);
    if (offer?.kind === 'configured-commands' && options.reviewApproval) {
      controls.append(btn('按配置免审…', () => options.reviewApproval(req.id)));
    }
    approval.append(label);
    if (isVrp(v.s)) {
      approval.append(el('span', 'et-muted', '华为 VRP · 设备视图 ' + (req.action.view || '待核对')));
      if (req.action.approvalReason) approval.append(el('span', 'et-muted', req.action.approvalReason));
      if (req.action.riskReview) approval.append(el('span', 'et-muted', req.action.riskReview.reason));
    }
    if (isKeyboard) {
      approval.append(el('span', 'et-muted', keyboardNotice));
      if (req.action.approvalReason) approval.append(el('span', 'et-muted', req.action.approvalReason));
      if (req.action.riskReview) approval.append(el('span', 'et-muted', req.action.riskReview.reason));
    }
    if (plan) approval.append(el('span', 'et-muted', '批准后 5 分钟内，可在当前终端按顺序各执行一次。'));
    if (offer?.allCommands) approval.append(el('span', 'et-muted', offer.openAll ? '规则文件含 ALL：覆盖全部未排除命令与应答。' : '规则文件含 ALL：仅覆盖可静态核对的命令。'));
    if (req.action.switchCommand) approval.append(el('span', 'et-muted', '先执行 ' + req.action.switchCommand));
    approval.append(code, controls);
    scheduleFit();
  }

  options.snapshotEvents?.addEventListener('terminal-snapshot', event => {
    if (stopped) return;
    snap = event.detail;
    renderTree();
    refreshApproval();
    renderInspector();
  }, { signal });

  options.snapshotEvents?.addEventListener('scope-changed', () => {
    if (stopped) return;
    showAllScopes = false;
    renderTree();
  }, { signal });

  function err(e) { notify(e?.message || e); }
  function live(s) { return !['closed', 'error', 'ended', 'failed', 'exited'].includes(s?.state); }

  function closePasswordMenu() {
    menuRequest++;
    passwordView = null;
    passwordMenu.hidden = true;
    passwordMenu.replaceChildren();
    passwordBtn.setAttribute('aria-expanded', 'false');
  }
  async function togglePasswordMenu() {
    if (!passwordMenu.hidden) { closePasswordMenu(); return; }
    const v = activeView();
    if (!canInput(v) || isVrp(v.s)) return;
    const request = ++menuRequest;
    passwordView = v;
    passwordMenu.hidden = false;
    passwordBtn.setAttribute('aria-expanded', 'true');
    passwordMenu.textContent = '正在读取账号…';
    try {
      const opts = await api('terminal.passwordOptions', targetOf(v));
      if (!canInput(v) || request !== menuRequest || activeView() !== v) return;
      passwordMenu.replaceChildren();
      if (!opts.length) { passwordMenu.textContent = '此节点没有已存密码'; return; }
      for (const choice of opts) {
        passwordMenu.append(btn(choice.label, async () => {
          if (request !== menuRequest || activeView() !== v || !canInput(v)) return;
          closePasswordMenu();
          v.pastingPassword = true;
          passwordBtn.disabled = true;
          try {
            await writeTerminal(v, 'terminal.pastePassword', { optionId: choice.id });
            if (!stopped && !v.dead && activeView() === v) { notify('密码已粘贴，按回车提交。'); v.term?.focus(); }
          } catch (error) {
            if (!stopped && !v.dead && activeView() === v) err(error);
          } finally {
            v.pastingPassword = false;
            if (!stopped && activeView() === v) passwordBtn.disabled = !canInput(v);
          }
        }));
      }
      if (document.activeElement === passwordBtn) passwordMenu.firstElementChild?.focus();
    } catch (error) {
      if (request === menuRequest && !stopped) { closePasswordMenu(); err(error); }
    }
  }
  document.addEventListener('pointerdown', e => {
    if (passwordView && !passwordPicker.contains(e.target)) closePasswordMenu();
  }, { signal });
  passwordPicker.addEventListener('focusout', e => {
    if (passwordView && e.relatedTarget && !passwordPicker.contains(e.relatedTarget)) closePasswordMenu();
  }, { signal });
  passwordPicker.addEventListener('keydown', e => {
    if (e.key === 'Escape' && passwordView) { e.preventDefault(); closePasswordMenu(); passwordBtn.focus(); }
  }, { signal });

  function renderElevation() {
    const v = activeView();
    const vrp = isVrp(v?.s);
    const profile = !vrp && v && host(v.s.hostId)?.elevation;
    const pending = !vrp && v?.elevation;
    const switching = pending?.phase === 'switching';
    let handoff = switching ? pending.handoffReason || '' : '';
    if (vrp && live(v.s)) {
      const prefix = sharedId(v.s) && !v.controlToken ? '请接管输入后' : '请';
      if (v.s.devicePrompt === 'confirm') handoff = prefix + '核对设备提示及影响，手动确认或取消。';
      else if (v.s.devicePrompt === 'password') handoff = prefix + '在终端完成认证，不要在对话中提供密码。';
      else if (v.s.devicePrompt === 'pager') handoff = prefix + '按设备提示继续翻页或退出分页。';
      else if (v.s.pendingConfiguration) handoff = '检测到待提交配置，请核对变更。插件不会自动提交。';
      else if (sharedId(v.s) && v.s.view?.startsWith('[')) handoff = prefix + '回到用户视图再交还，助手仅能在用户视图中查询。';
      else if (v.s.promptIssue) handoff = v.s.promptIssue;
    }
    if (handoffNote.textContent !== handoff) handoffNote.textContent = handoff;
    handoffNote.hidden = !handoff;
    switchBtn.hidden = !profile || !live(v?.s) || switching || v?.s.effectiveUser === profile?.user;
    switchBtn.disabled = !canInput(v) || !!v?.elevationBusy || !!v?.s.awaitingInitialPrompt;
    if (profile) {
      switchBtn.textContent = '切换到 ' + profile.user;
      switchBtn.title = v?.s.awaitingInitialPrompt ? '请先在本终端完成登录启动流程' : profile.command;
    }
    switchTarget.hidden = !switching && !['unverified', 'mismatch'].includes(pending?.phase);
    switchTarget.textContent = switching
      ? '正在切换至 ' + (pending.expectedUser || profile?.user || '目标账号')
      : pending?.phase === 'unverified'
        ? '前台进程身份未核验，可继续手动操作'
        : '核验身份与目标不符';
    const autoVerify = pending?.autoVerifying ?? (!!sharedId(v?.s) && pending?.expectedUser === 'root' && Date.now() < pending.expiresAt);
    if (handoff) switchTarget.textContent = '等待人工处理';
    else if (switching && pending.passwordIssue) switchTarget.textContent = pending.passwordIssue;
    else if (switching && pending.autoWaiting) switchTarget.textContent += ' · 正在等待密码提示';
    else if (switching && autoVerify) switchTarget.textContent += ' · 后台核验中';
    sendPassword.hidden = !switching || !pending?.hasPassword || !pending?.guarded || !v?.ownedTicket || pending.used || pending.autoWaiting;
    sendPassword.disabled = !canInput(v) || !pending?.canSend || !!v?.elevationBusy;
    verifySwitch.hidden = !switching || (autoVerify && !handoff);
    verifySwitch.disabled = !canInput(v) || !!v?.elevationBusy;
  }

  function beginElevation() {
    const v = activeView();
    if (!canInput(v) || isVrp(v.s) || v.elevationBusy) return;
    if (v.s.terminalState !== 'untracked') { elevationAction('begin'); return; }
    const profile = host(v.s.hostId)?.elevation;
    if (!profile) return;
    const content = el('div');
    content.append(el('p', '', '请确认 ' + name(v.s) + ' 已回到空闲的命令提示符，且输入行为空。'), el('pre', 'et-paste', profile.command));
    showModal(root, '切换到 ' + profile.user, content, [
      ['取消', d => d.close()],
      ['已在命令提示符，切换', d => { d.close(); if (activeView() === v) elevationAction('begin', true); }, 'et-primary']
    ]);
  }

  async function elevationAction(op, ownerAtPrompt = false) {
    const v = activeView();
    if (!canInput(v) || isVrp(v.s) || v.elevationBusy) return;
    v.elevationBusy = true;
    v.elevationEpoch++;
    renderElevation();
    try {
      if (op === 'begin') {
        const result = await writeTerminal(v, 'terminal.elevate.begin', ownerAtPrompt ? { ownerAtPrompt: true } : {});
        if (stopped || v.dead) return;
        if (result.terminal?.id !== v.s.id) throw Error('切换操作返回了不同终端，请重新打开连接。');
        v.ownedTicket = result.ticket;
        v.elevation = result.elevation || { ...result, phase: result.phase || 'switching', expectedUser: result.expectedUser || result.elevationUser || host(v.s.hostId)?.elevation?.user };
        if (activeView() === v) {
          v.term?.focus();
          notify(host(v.s.hostId)?.elevation?.waitFor ? '切换命令已发送，正在等待配置的认证提示。' : '切换命令已发送。如有密码提示，请在本终端完成认证。');
        }
      } else if (op === 'verify') {
        await writeTerminal(v, 'terminal.elevate.verify');
        if (activeView() === v) notify('已请求核验当前终端身份。');
      } else if (op === 'send') {
        await writeTerminal(v, 'terminal.elevate.send', { ticket: v.ownedTicket });
        if (activeView() === v) notify('已发送密码，请等待远端提示。');
      }
    } catch (error) {
      if (!stopped && !v.dead) err(error);
    } finally {
      v.elevationBusy = false;
      if (!stopped && !v.dead) { renderElevation(); renderInspector(); }
    }
  }

  // ---------- Right Session Inspector ----------
  function renderInspector() {
    aside.hidden = compact ? drawer !== 'catalog' : !catalogOpen;
    inspector.hidden = compact ? drawer !== 'inspector' : !inspectorOpen;
    for (const [button, panel, label] of [[catalogBtn, aside, '主机目录'], [inspectorBtn, inspector, '会话检查器']]) {
      button.setAttribute('aria-expanded', String(!panel.hidden));
      button.title = (panel.hidden ? '展开' : '收起') + label;
    }
    inspector.replaceChildren();
    if (inspector.hidden) return;
    const head = el('div', 'et-insp-head');
    head.append(el('h3', '', '会话检查器'), setAttr(btn('×', () => togglePanel('inspector')), 'aria-label', '收起会话检查器'));
    inspector.append(head);

    const v = activeView();
    if (!v) {
      inspector.append(el('p', 'et-muted', '当前未选中终端。从左侧主机目录或「活动连接」打开一个会话即可查看身份链与权限状态。'));
      return;
    }

    const s = v.s;
    const h = host(s.hostId);
    const vrp = isVrp(s);
    const isShared = !!sharedId(s);
    const loginUser = user(s);
    const effective = s.effectiveUser || (s.terminalState || isShared ? '待核验' : loginUser);

    const kv = (pairs) => {
      const dl = el('dl', 'et-insp-kv');
      for (const [k, val] of pairs) {
        dl.append(el('dt', '', k), el('dd', '', val));
      }
      return dl;
    };

    const secInfo = el('div', 'et-insp-section');
    secInfo.append(el('div', 'et-insp-label', '连接与目标'));
    secInfo.append(kv([
      ['会话类型', isShared ? '对话共享连接' : '人工独立终端'],
      ...(isShared ? [['关联对话', s.chatLabel || s.chatId || '—'], ['本窗口', live(s) ? v.mode.textContent : '已结束']] : []),
      ['目标主机', name(s)],
      ['所属环境', envName(h?.envId)],
      ['地址端口', h ? h.address + ':' + h.port : '—'],
      ['连接状态', v.meta.textContent || '已连接']
    ]));
    inspector.append(secInfo);

    const secId = el('div', 'et-insp-section');
    secId.append(el('div', 'et-insp-label', vrp ? '华为 VRP' : '身份链（登录 → 执行）'));
    secId.append(kv(vrp ? [
      ['登录账号', loginUser || '—'],
      ['设备视图', s.view || '尚未识别'],
      ['配置状态', s.pendingConfiguration ? '有待提交的变更' : '未检测到待提交标记'],
      ['受管操作', '用户视图查询、有限诊断']
    ] : [
      ['登录账号', loginUser || '—'],
      ['当前账号', effective || '—'],
      ['切换配置', h?.elevation ? (h.elevation.command || ('su - ' + h.elevation.user)) : '未配置']
    ]));
    if (vrp) {
      secId.append(el('p', 'et-muted', '此终端不支持切换系统用户、粘贴已存密码和文件交换。'));
      if (s.initializationWarning) secId.append(el('p', 'et-muted', s.initializationWarning));
    }
    inspector.append(secId);
    if (isShared) {
      const sec = el('div','et-insp-section');
      const task = s.task;
      const modes = {native:'原生',isolated:'隔离交互','managed-user':'受管账号切换','policy-native':'按规则固定程序路径','policy-isolated':'固定程序路径 · 隔离交互'};
      const activity = {running:'运行中',possible_input:'疑似等待输入',authentication_prompt:'疑似认证提示',human_control:'人工接管',shell_changed:'已切换账号',completed:'已结束',unknown:'结果待核对'};
      sec.append(el('div','et-insp-label','命令执行'),kv([
        ...(vrp ? [] : [['工作目录', s.cwd || '—']]),
        ['终端状态', vrp ? v.meta.textContent : ({ready:s.controlMode === 'manual' ? '等待人工输入' : '可执行命令',busy:'前台占用',private:'私密输入',editing:'输入未完成',closed:'已断开'})[s.terminalState] || '待核验'],
        ...(task ? [['最近任务',activity[task.activity] || '待核对'],['执行方式',vrp ? '设备命令行' : modes[task.dispatch] || '—']] : []),
        ...(task && !vrp ? [['单行应答',task.canInput?'可申请应答':'不可用'],
          ['前台按键',task.canKeyboard?(task.interruptOnly?'仅可中断':'可申请发送'):'不可用']] : [])
      ]));
      if (task?.command) {
        const details = el('details');
        details.append(el('summary','','查看提交的命令'),el('pre','et-original-command',commandText(task.command)));
        sec.append(details);
      }
      inspector.append(sec);
    }

    if (isShared) {
      const grant = (snap.grants || []).find(g => g.hostId === s.hostId && (g.chatId || g.chat) === s.chatId && g.identityId === s.identityId);
      const hasScope = !vrp && grant?.taskScope?.kind === 'configured-commands';
      const remembered = Number(grant?.approvedCommands || 0);
      const keyboard = !vrp && keyboardAccessLabel(grant?.keyboardAccess);
      const secGrant = el('div', 'et-insp-section');
      secGrant.append(el('div', 'et-insp-label', '本会话授权与复用'));
      secGrant.append(kv([
        ...(vrp ? [['交互应答', '由操作者接管']] : [
          ['命令免审', hasScope ? ('按配置免审' + (grant.taskScope.includeRoot ? '（含管理员）' : '')) : '未授权'],
          ['键盘权限', keyboard || '发送前询问']]),
        ['已记命令', remembered ? remembered + ' 条单命令可复用' : '0 条']
      ]));
      const grantActs = el('div', 'et-insp-actions');
      grantActs.style.marginTop = '8px';
      if (keyboard) {
        grantActs.append(btn(resetKeyboardLabel(grant.keyboardAccess), async () => {
          try {
            await api('access.revokeKeyboard', { chatId: s.chatId, hostId: s.hostId, identityId: s.identityId });
            if (options.refreshSnapshot) await options.refreshSnapshot();
            notify('键盘权限已恢复为发送前询问。');
          } catch (error) { err(error); }
        }));
      }
      if (remembered > 0) {
        grantActs.append(btn('撤销本会话已记命令', async () => {
          try {
            await api('access.revokeCommands', { chatId: s.chatId, hostId: s.hostId, identityId: s.identityId });
            if (options.refreshSnapshot) await options.refreshSnapshot();
            notify('已撤销本会话记住的单命令复用结论。');
          } catch (error) { err(error); }
        }));
      }
      if (hasScope) {
        grantActs.append(btn('撤销按配置免审', async () => {
          try {
            await api('access.revokeScope', { chatId: s.chatId, hostId: s.hostId, identityId: s.identityId });
            if (options.refreshSnapshot) await options.refreshSnapshot();
            notify('已撤销按配置免审授权。');
          } catch (error) { err(error); }
        }));
      }
      if (options.manageNodeAccess) {
        grantActs.append(btn('管理节点授权', () => options.manageNodeAccess(s.hostId)));
      }
      secGrant.append(grantActs);
      inspector.append(secGrant);
    }

    const secAct = el('div', 'et-insp-section');
    secAct.append(el('div', 'et-insp-label', '会话控制'));
    const actList = el('div', 'et-insp-actions');
    if (live(s) && !vrp) {
      actList.append(btn('打开文件浏览器', () => files(v)));
    }
    if (isShared) {
      actList.append(btn('离开共享视图（保持连接）', () => askClose(s.id)));
      actList.append(btn('断开对话共享连接', () => {
        const body = el('p', '', '断开对话「' + (s.chatLabel || s.chatId) + '」在 ' + name(s) + ' 上的共享连接？该对话的节点访问授权将保留。');
        showModal(root, '断开共享连接', body, [
          ['取消', d => d.close()],
          ['确认断开', async d => {
            try {
              await api('connection.release', { chatId: s.chatId, hostId: s.hostId, identityId: s.identityId, id: sharedId(s) });
              if (stopped) return;
              d.close();
              discardView(s.id);
              renderDesk();
              if (options.refreshSnapshot) await options.refreshSnapshot();
              notify('已断开对话共享连接。');
            } catch (error) { err(error); d.close(); }
          }, 'et-danger']
        ]);
      }, 'et-danger'));
    } else {
      actList.append(btn('复制独立终端', () => openHost(s.hostId, s.identityId, true)));
      actList.append(btn('结束此终端', () => askClose(s.id), 'et-danger'));
    }
    secAct.append(actList);
    inspector.append(secAct);
  }

  // ---------- Active Connections Picker ----------
  function openConnectionsPicker() {
    const wrap = el('div', 'et-q-list');
    const aiList = (snap.connections || []).filter(c => c.state !== 'closed' && c.online !== false);
    const humanList = (snap.terminals || []).filter(t => !t.managedConnectionId && !t.shared && live(t) && t.online !== false && !t.closed);

    const d = showModal(root, '活动连接', wrap);
    if (!aiList.length && !humanList.length) {
      wrap.append(el('p', 'et-muted', '当前没有在线的对话连接或人工终端。请从左侧主机目录新建连接。'));
      return;
    }
    for (const c of aiList) {
      const cid = c.connectionId || c.id;
      const existing = descriptors.find(s => sharedId(s) === cid);
      const b = btn('', async () => {
        d.close();
        if (existing) { activate(existing.id); return; }
        await attachSharedConnection(cid);
      });
      b.append(
        el('strong', '', (c.chatLabel || c.chatId || '对话') + ' · ' + (host(c.hostId)?.name || c.hostName || c.hostId) + (existing ? '（已打开）' : '（后台保持中）')),
        el('code', '', (c.user || c.identityId) + '@' + (host(c.hostId)?.address || '') +
          (isVrp(c) ? ' · 华为 VRP ' + (c.view || '') : ' · 当前 ' + (c.effectiveUser || '待核验')))
      );
      wrap.append(b);
    }
    for (const t of humanList) {
      const existing = descriptors.find(s => s.id === t.id);
      const b = btn('', () => {
        d.close();
        if (existing) { activate(existing.id); return; }
        descriptors.push(t);
        terminals.set(t.id, view(t));
        activate(t.id);
      });
      b.append(
        el('strong', '', (host(t.hostId)?.name || t.hostName || t.hostId) + ' · 人工终端' + (existing ? '（已打开）' : '')),
        el('code', '', (t.user || t.identityId) + '@' + (host(t.hostId)?.address || '') +
          (isVrp(t) ? ' · 华为 VRP ' + (t.view || '') : ' · 当前 ' + (t.effectiveUser || t.user || '—')))
      );
      wrap.append(b);
    }
  }

  async function attachSharedConnection(id) {
    const connection = snap.connections?.find(r => (r.connectionId || r.id) === id);
    if (!connection || !live(connection) || connection.online === false) {
      notify('共享连接已结束。');
      return null;
    }
    try {
      const attached = await api('terminal.attachManaged', { connectionId: id });
      if (stopped) return null;
      if (!attached?.id || sharedId(attached) !== id) throw Error('返回的终端与所选对话连接不匹配');
      const chatLabel = connection.chatLabel || snap.chats?.find(c => c.id === connection.chatId)?.label || connection.chatId;
      const s = { ...attached, chatLabel, chatId: connection.chatId, hostName: connection.hostName };
      if (!terminals.has(s.id)) {
        descriptors.push(s);
        terminals.set(s.id, view(s));
      }
      activate(s.id);
      return s.id;
    } catch (error) {
      if (!stopped) notify('共享终端未打开。' + (error?.message || error));
      return null;
    }
  }

  function focusDisplay(id) {
    const v = displayView(id);
    if (v?.term) { v.term.focus(); pendingFocus = null; } else pendingFocus = id;
  }
  function visibleViews() {
    return zoom ? [zoom] : layout === 'single' ? [active].filter(Boolean) : visible.slice(0, 2);
  }
  function chooseVisible(id) {
    if (!id || visible.includes(id)) return;
    if (visible.length < 2) visible.push(id);
    else visible[Math.max(0, visible.indexOf(active))] = id;
  }
  function activate(id) {
    if (!terminals.has(id)) return;
    chooseVisible(id);
    active = id;
    if (zoom) zoom = id;
    pendingFocus = id;
    renderDesk();
    focusDisplay(id);
  }
  function changeLayout(id) {
    layout = id;
    zoom = null;
    visible = visible.filter(x => terminals.has(x)).slice(0, 2);
    if (active && !visible.includes(active)) visible = [active, ...visible].slice(0, 2);
    if (layout !== 'single' && visible.length < 2) {
      const other = descriptors.find(s => !visible.includes(s.id));
      if (other) visible.push(other.id);
    }
    renderDesk();
  }
  function setSplit(value) {
    split = Math.max(22, Math.min(78, value));
    desk.style.setProperty('--et-a', split + 'fr');
    desk.style.setProperty('--et-b', (100 - split) + 'fr');
    splitHandle.setAttribute('aria-valuenow', String(Math.round(split)));
    persist();
    scheduleFit();
  }

  splitHandle.onpointerdown = e => { e.preventDefault(); splitHandle.setPointerCapture(e.pointerId); };
  splitHandle.onpointermove = e => {
    if (!splitHandle.hasPointerCapture(e.pointerId)) return;
    const box = desk.getBoundingClientRect();
    setSplit(layout === 'stack' || matchMedia('(max-width:820px)').matches ? (e.clientY - box.top) * 100 / box.height : (e.clientX - box.left) * 100 / box.width);
  };
  splitHandle.onpointerup = e => { if (splitHandle.hasPointerCapture(e.pointerId)) splitHandle.releasePointerCapture(e.pointerId); };
  splitHandle.onkeydown = e => {
    if (['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(e.key)) {
      e.preventDefault();
      setSplit(split + (['ArrowRight', 'ArrowDown'].includes(e.key) ? 5 : -5));
    }
  };

  const empty = el('div', 'et-empty');
  empty.append(el('strong', '', '选择主机或活动连接打开终端'), el('span', 'et-muted', '支持多标签与左右/上下分屏，切换页面不会断开连接。'), btn('选择主机', () => chooseHost(), 'et-primary'));

  function renderDesk() {
    const ids = visibleViews();
    const multi = !zoom && layout !== 'single';
    desk.dataset.layout = multi ? layout : 'single';
    splitHandle.setAttribute('aria-orientation', layout === 'stack' ? 'horizontal' : 'vertical');
    for (const descriptor of descriptors) {
      const id = descriptor.id;
      const v = terminals.get(id);
      const index = ids.indexOf(id);
      v.pane.hidden = index === -1;
      v.pane.style.order = index === -1 ? 5 : index * 2;
      v.pane.classList.toggle('et-focused', id === active);
      if (!v.pane.isConnected) desk.append(v.pane);
    }
    if (!empty.isConnected) desk.append(empty);
    empty.hidden = multi ? ids.length >= 2 : ids.length > 0;
    empty.style.order = ids.length ? '2' : '0';
    if (!splitHandle.isConnected) desk.append(splitHandle);
    splitHandle.hidden = !multi || !ids.length;
    splitHandle.style.order = '1';
    if (multi && !ids.length) desk.dataset.layout = 'single';
    for (const b of layoutBtns.children) b.setAttribute('aria-pressed', String(b.dataset.layout === layout && !zoom));
    for (const s of descriptors) {
      const v = terminals.get(s.id);
      if (!v.tab) {
        const tab = el('div', 'et-tab');
        const sel = btn('', () => activate(s.id));
        tab.append(sel, setAttr(btn('×', () => askClose(s.id)), 'aria-label', sharedId(s) ? '离开共享终端 · ' + (s.chatLabel || s.chatId) : '结束 ' + name(s) + ' 的终端'));
        tab.oncontextmenu = e => { e.preventDefault(); sessionMenu(s.id); };
        tab.draggable = true;
        tab.ondragstart = e => e.dataTransfer.setData('application/x-dsh-terminal', s.id);
        tabs.append(tab);
        v.tab = tab;
      }
      const shown = displayView(s.id);
      const label = name(shown.s) + (sharedId(s) ? ' · ' + (s.chatLabel || s.chatId || '对话') : '');
      const sel = v.tab.firstElementChild;
      if (sel.textContent !== label) sel.textContent = label;
      sel.title = (user(s) ? user(s) + '@' : '') + label;
      v.tab.classList.toggle('selected', s.id === active);
    }
    const current = activeView();
    const vrp = isVrp(current?.s);
    quickBtn.disabled = !canInput(current);
    fileBtn.hidden = passwordPicker.hidden = vrp;
    fileBtn.disabled = vrp || !current || !live(current.s);
    fileBtn.title = '打开文件并查看文件操作使用的账号';
    searchBtn.disabled = !current;
    moreBtn.disabled = !descriptors.length;
    passwordBtn.disabled = vrp || !canInput(current) || !!current.pastingPassword;
    if (passwordView && (passwordView !== current || passwordBtn.disabled)) closePasswordMenu();
    count.textContent = descriptors.length + ' 活跃';
    renderElevation();
    refreshApproval();
    renderInspector();
    setSplit(split);
    persist();
  }

  function scheduleFit() {
    clearTimeout(fitTimer);
    if (!stopped) fitTimer = setTimeout(() => { for (const id of visibleViews()) fitPane(displayView(id)); }, 45);
  }
  function fitPane(v) {
    if (!v || v.pane.hidden || v.screen.hidden || stopped || v.screen.clientWidth < 12 || v.screen.clientHeight < 8) return;
    if (!v.term) startView(v);
    try { v.fit.fit(); } catch (e) { err(e); }
    if (pendingFocus === tabId(v)) { v.term.focus(); pendingFocus = null; }
    if (canInput(v) && !v.resizeBusy && v.term.cols > 1 && v.term.rows > 0) resizeRemote(v);
  }
  async function resizeRemote(v) {
    const dims = v.term.cols + 'x' + v.term.rows;
    if (v.size === dims || v.resizeBusy || v.dead) return;
    v.resizeBusy = true;
    try { await writeTerminal(v, 'terminal.resize', { cols: v.term.cols, rows: v.term.rows }); v.size = dims; }
    catch (e) { err(e); }
    finally { v.resizeBusy = false; if (!stopped && !v.dead && dims !== v.term.cols + 'x' + v.term.rows) scheduleFit(); }
  }
  function focused(id) {
    if (active === id) return;
    active = id;
    renderDesk();
  }
  function renderControl(v) {
    if (stopped || v.dead) return;
    if (v.term) {
      v.term.options.disableStdin = !canInput(v);
      v.term.options.cursorBlink = canInput(v);
    }
    updateCaption(v);
    renderDesk();
  }

  function syncControl(v, r, token = null) {
    if (!sharedId(v.s) || !Number.isSafeInteger(r.controlEpoch) || r.controlEpoch < v.s.controlEpoch) return;
    if (r.controlEpoch === v.s.controlEpoch && !token) return;
    if (v.controlToken && !token) {
      if (!v.controlBusy) notify(name(v.s) + ' 的输入权已变更，本窗口已回到只读观察。');
      v.inputParts = [];
      v.inputLength = 0;
      v.ownedTicket = null;
    }
    v.s.controlEpoch = r.controlEpoch;
    v.s.controlMode = r.controlMode;
    v.controlToken = token;
    v.controlOffset = r.controlOffset ?? 0;
    v.size = null;
    syncDevice(v.s, r);
    if (r.terminalState) v.s.terminalState = r.terminalState;
    renderControl(v);
  }

  async function releaseControl(v) {
    const target = targetOf(v);
    if (await v.inputDrain === false) throw Error('请先核对未确认送达的输入，再交还 AI。');
    await Promise.allSettled(v.writes);
    return api('terminal.releaseControl', target);
  }

  async function changeControl(v, replace = false) {
    if (v.controlBusy || v.dead || stopped || !live(v.s)) return false;
    const release = !!v.controlToken;
    const controlEpoch = v.s.controlEpoch;
    if (!release && v.s.controlMode === 'manual' && !replace) {
      const question = el('p', '', '另一窗口正在接管 ' + name(v.s) + '。确认后，原窗口将回到只读观察，只有本窗口可以输入。');
      showModal(root, '将输入权转到本窗口', question, [
        ['取消', d => d.close()],
        ['确认接管', d => {
          d.close();
          if (v.s.controlEpoch === controlEpoch) changeControl(v, true);
          else notify('输入权已变更，请重新确认。');
        }, 'et-primary']
      ]);
      return false;
    }
    v.controlBusy = true;
    renderControl(v);
    try {
      if (release) {
        const result = await releaseControl(v);
        syncControl(v, result);
        if (result.controlEpoch === v.s.controlEpoch) notify('已交还 AI，本窗口继续只读观察。');
      } else {
        const result = await api('terminal.takeControl', { id: v.s.id, controlEpoch, ...(replace ? { replace: true } : {}) });
        if (!result.controlToken) throw Error('未取得输入权，请刷新共享终端。');
        if (stopped || v.dead) {
          await api('terminal.releaseControl', { id: v.s.id, controlToken: result.controlToken });
          return false;
        }
        syncControl(v, result, result.controlToken);
        if (v.controlToken === result.controlToken) notify('已接管输入。完成操作后请点击「交还 AI」。');
      }
      return true;
    } catch (error) { err(error); return false; }
    finally {
      if (!stopped && !v.dead && v.controlToken && activeView() === v) v.term?.focus();
      v.controlBusy = false;
      renderControl(v);
    }
  }

  function updateCaption(v) {
    const s = v.s;
    const login = user(s);
    const vrp = isVrp(s);
    const current = s.effectiveUser || (s.terminalState || sharedId(s) ? '待核验' : login);
    v.address.textContent = (host(s.hostId)?.address || '') + ' · 登录 ' + login +
      (vrp ? ' · 华为 VRP ' + (s.view || '') : ' · 当前 ' + current);
    v.address.title = v.address.textContent;
    v.meta.title = s.promptIssue || '';
    v.meta.textContent = !live(s)
      ? '已结束'
      : vrp ? deviceStatus(s)
      : s.awaitingInitialPrompt
        ? '等待登录提示符'
        : ({ starting: '正在初始化', editing: sharedId(s) ? '输入未完成' : '人工输入中', busy: '执行中', private: '正在认证', closed: '已结束' }[s.terminalState] ||
          (sharedId(s) ? '共享终端' : '已连接'));
    if (v.control) {
      const other = !v.controlToken && s.controlMode === 'manual';
      v.control.hidden = v.mode.hidden = !live(s);
      v.control.disabled = v.controlBusy || !Number.isSafeInteger(s.controlEpoch);
      v.control.textContent = v.controlToken ? '交还 AI' : other ? '转到本窗口' : '接管输入';
      v.mode.textContent = v.controlBusy ? '正在切换…' : v.controlToken
        ? (canInput(v) ? '人工接管' : '同步输出中…') : other ? '只读观察 · 其他窗口接管' : '只读观察';
      v.mode.title = v.controlToken ? '人工接管期间 AI 暂停输入' : '可查看、选中复制和查找输出。接管后才会向终端发送输入。';
      v.mode.classList.toggle('et-manual', !!v.controlToken);
    }
  }
  function showCommands(v) {
    const list = el('div', 'et-command-history');
    for (const entry of v.recentCommands.toReversed()) {
      const item = el('section');
      item.append(el('strong', '', entry.user), el('pre', '', commandText(entry.command)));
      list.append(item);
    }
    showModal(root, '最近发出的对话命令 · ' + name(v.s), list);
  }
  function updateCommands(v, entries) {
    if (!v.commandBar || !entries?.length) return;
    v.recentCommands = entries;
    const latest = entries.at(-1);
    v.commandUser.textContent = latest.user;
    const text = commandText(latest.command);
    v.commandLine.textContent = text.replaceAll('\n', ' ↵ ');
    v.commandLine.title = text;
    v.commandButton.textContent = '查看记录 (' + entries.length + ')';
    if (v.commandBar.hidden) {
      v.commandBar.hidden = false;
      scheduleFit();
    }
  }
  function view(s) {
    const id = s.id;
    const pane = el('section', 'et-pane');
    const cap = el('div', 'et-caption');
    const screen = el('div', 'et-screen');
    const meta = el('span', 'et-state');
    const address = el('span', 'et-address');
    if (sharedId(s)) pane.dataset.managedConnection = sharedId(s);
    cap.append(el('strong', '', name(s)), address, meta,
      setAttr(btn('⛶', () => { if (zoom === id) zoom = null; else { zoom = id; active = id; } renderDesk(); }), 'aria-label', '最大化或还原窗格'));
    pane.append(cap, screen);
    const v = {
      s, pane, cap, screen, address, meta, term: null, fit: null, cursor: 0, lastOutput: null,
      readBusy: false, resizeBusy: false, dead: false,
      elevation: s.elevation || null, ownedTicket: null, elevationEpoch: 0, elevationBusy: false,
      inputParts: [], inputLength: 0, inputDrain: null, writes: new Set(),
      controlBusy: false, controlToken: null, controlOffset: 0,
      readTimer: null, readDelay: 90, size: null, readEnded: false
    };
    if (sharedId(s)) {
      v.mode = el('span', 'et-mode');
      v.control = btn('', () => changeControl(v), 'et-control');
      cap.lastElementChild.before(v.mode, v.control);
      v.commandBar = el('div', 'et-command-bar');
      v.commandBar.hidden = true;
      v.commandUser = el('span', 'et-command-user');
      v.commandLine = el('code', 'et-command-line');
      v.commandButton = btn('', () => showCommands(v), 'et-command-button');
      v.commandBar.append(el('span', '', '最近命令'), v.commandUser, v.commandLine, v.commandButton);
      screen.before(v.commandBar);
    }
    updateCaption(v);
    pane.onpointerdown = () => focused(id);
    pane.ondragover = e => { if (e.dataTransfer.types.includes('application/x-dsh-terminal')) e.preventDefault(); };
    pane.ondrop = e => {
      const other = e.dataTransfer.getData('application/x-dsh-terminal');
      if (!terminals.has(other) || other === s.id) return;
      e.preventDefault();
      visible = [s.id, other];
      active = other;
      zoom = null;
      if (layout === 'single') layout = 'side';
      renderDesk();
    };
    return v;
  }

  function queueInput(v, data) {
    if (!canInput(v) || v.screen.hidden || v.pane.hidden || !data.length) return;
    if (v.inputLength + data.length > 512 * 1024) { notify('待发送的输入过多，请等待当前输入发送完成。'); return; }
    v.inputParts.push(data);
    v.inputLength += data.length;
    v.inputDrain ??= flushInput(v);
  }
  function ended(v) {
    v.readEnded = true;
    v.s.state = 'closed';
    v.controlToken = null;
    updateCaption(v);
    if (passwordView === v) closePasswordMenu();
    if (activeView() === v) passwordBtn.disabled = true;
    if (v.term) { v.term.options.disableStdin = true; v.term.options.cursorBlink = false; }
  }
  async function flushInput(v) {
    const target = targetOf(v);
    try {
      while (v.inputLength) {
        const merged = new Uint8Array(v.inputLength);
        let at = 0;
        for (const part of v.inputParts) { merged.set(part, at); at += part.length; }
        v.inputParts = [];
        v.inputLength = 0;
        for (let off = 0; off < merged.length; off += 16384) {
          if (target.controlToken ? v.controlToken !== target.controlToken : v.dead || stopped) return false;
          await api('terminal.input', { ...target, data: b64(merged.subarray(off, off + 16384)) });
        }
      }
      return true;
    } catch (e) {
      v.inputParts = [];
      v.inputLength = 0;
      notify('输入发送状态未知，未重发。' + (e?.message || e));
      return false;
    } finally {
      v.inputDrain = null;
    }
  }

  async function copySelection(v) {
    if (!v.term?.hasSelection()) return;
    const text = v.term.getSelection();
    try { await navigator.clipboard.writeText(text); }
    catch { notify('选区已保留。请按 Ctrl+Shift+C 或使用浏览器复制。'); }
  }
  function paste(v, raw) {
    if (!raw || !canInput(v)) return;
    const text = raw.replace(/\r\n?/g, '\n');
    if (/[\x00-\x08\x0b-\x1f\x7f\x80-\x9f]/.test(text)) { notify('剪贴板含不可见控制字符，已取消粘贴。'); return; }
    const send = t => { if (canInput(v)) { v.term.focus(); v.term.paste(t); } };
    if (!text.includes('\n')) { send(text); return; }
    const wrap = el('div');
    wrap.append(el('p', '', '目标 ' + user(v.s) + '@' + name(v.s) + '。多行内容可能逐行执行。'), el('pre', 'et-paste', text));
    const trimmed = text.replace(/\n+$/, '');
    const single = trimmed && !trimmed.includes('\n');
    showModal(root, '确认粘贴', wrap, [
      ['取消', d => d.close()],
      [single ? '仅填入单行' : '发送多行', d => { d.close(); if (live(v.s) && !stopped && !v.dead) send(single ? trimmed : text); }, 'et-primary']
    ]);
  }

  async function poll(v) {
    if (v.dead || stopped || v.readEnded || v.readBusy) return;
    if (v.pane.hidden || v.screen.hidden || document.hidden) { v.readTimer = setTimeout(() => poll(v), 500); return; }
    v.readBusy = true;
    try {
      const elevationEpoch = v.elevationEpoch;
      const r = await api('terminal.read', { ...targetOf(v), offset: v.cursor,
        ...(v.recentCommands ? {lastCommandId: v.recentCommands.at(-1).id} : {}) });
      if (stopped || v.dead) return;
      const next = Number(r.offset ?? r.cursor);
      if (!Number.isSafeInteger(next) || next < 0) throw Error('终端输出偏移无效');
      // Apply revocation before rendering data: xterm may synchronously
      // answer device queries embedded in the remote output.
      syncControl(v, r);
      if (r.reset || r.truncated) { v.term.reset(); notify(name(v.s) + ' 的部分早期输出已超过缓冲区，只显示保留的记录。'); }
      if (r.data) await new Promise(resolve => v.term.write(bytes(r.data), resolve));
      if (stopped || v.dead) return;
      const caughtUp = v.cursor < v.controlOffset && next >= v.controlOffset;
      v.cursor = next;
      if (caughtUp) renderControl(v);
      if (r.controlEpoch < v.s.controlEpoch) return;
      updateCommands(v, r.recentCommands);
      if (!v.elevationBusy && elevationEpoch === v.elevationEpoch) {
        const prevEff = v.s.effectiveUser;
        const changed = syncDevice(v.s, r) || v.s.terminalState!==r.terminalState || v.s.cwd!==r.cwd ||
          (isVrp(v.s) && v.s.awaitingInitialPrompt !== (r.awaitingInitialPrompt === true)) ||
          JSON.stringify(v.s.task)!==JSON.stringify(r.task);
        v.s.cwd=r.cwd;
        v.s.task=r.task;
        if (Object.hasOwn(r, 'elevation')) v.elevation = r.elevation;
        if (Object.hasOwn(r, 'effectiveUser')) v.s.effectiveUser = r.effectiveUser;
        v.s.awaitingInitialPrompt = r.awaitingInitialPrompt === true;
        v.s.promptIssue = r.promptIssue || '';
        if (r.terminalState) v.s.terminalState = r.terminalState;
        if (!v.elevation) v.ownedTicket = null;
        else if (v.elevation.ticket) v.ownedTicket = v.elevation.ticket;
        const refresh = changed || prevEff !== v.s.effectiveUser;
        if (refresh) updateCaption(v);
        if (activeView() === v) {
          renderElevation();
          if (refresh) renderInspector();
        }
      }
      v.readDelay = r.data ? 30 : 180;
      if (r.state && !live({ state: r.state })) {
        if (r.data) { v.s.state = r.state; v.readDelay = 0; }
        else { ended(v); renderDesk(); }
      } else updateCaption(v);
    } catch (e) {
      if (!v.dead && !stopped) {
        v.meta.textContent = '正在恢复显示';
        v.readDelay = Math.min(Math.max(450, v.readDelay * 2), 4000);
        notify(name(v.s) + ' · ' + (e?.message || e));
        try {
          const listing = await api('terminal.list', {});
          const items = Array.isArray(listing) ? listing : listing.sessions;
          if (!stopped && !v.dead && Array.isArray(items)) {
            const current = items.find(s => s.id === v.s.id && live(s));
            if (current) syncControl(v, current);
            else { ended(v); renderDesk(); }
          }
        } catch { /* The control connection may itself be unavailable. */ }
      }
    } finally {
      v.readBusy = false;
      if (!v.dead && !stopped && !v.readEnded) v.readTimer = setTimeout(() => poll(v), v.readDelay);
    }
  }

  function startView(v) {
    v.term = new Terminal({
      cursorBlink: canInput(v),
      disableStdin: !canInput(v),
      scrollback: 6000,
      fontSize: 13.5,
      fontFamily: '"JetBrains Mono","Cascadia Mono",Consolas,"DejaVu Sans Mono",monospace',
      theme: terminalTheme(),
      minimumContrastRatio: 4.5,
      allowProposedApi: false
    });
    v.fit = new FitAddon();
    v.term.loadAddon(v.fit);
    v.term.open(v.screen);
    v.term.onData(t => {
      // A shared view is not the remote foreground process. Moving focus
      // between its toolbar and canvas must not create a pending shell line.
      if (sharedId(v.s) && (t === '\x1b[I' || t === '\x1b[O')) return;
      queueInput(v, encoder.encode(t));
    });
    v.term.onBinary(t => queueInput(v, Uint8Array.from(t, c => c.charCodeAt(0) & 255)));
    v.term.attachCustomKeyEventHandler(e => {
      if (e.type === 'keydown' && (e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'c' && v.term.hasSelection()) {
        if (navigator.clipboard?.writeText) { e.preventDefault(); copySelection(v); }
        return false;
      }
      if (e.type === 'keydown' && e.key === 'Escape' && e.shiftKey) { e.preventDefault(); newButton.focus(); return false; }
      if (e.type === 'keydown' && e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey &&
        v.control && !v.controlToken && !v.controlBusy && live(v.s)) {
        notify('本窗口只读观察中。需要输入时，请点击「' + v.control.textContent + '」。');
      }
      return canInput(v);
    });
    v.screen.addEventListener('pointerup', e => { if (e.button === 0) setTimeout(() => { if (!stopped && !v.dead) copySelection(v); }, 0); }, { signal });
    v.screen.addEventListener('paste', e => {
      e.preventDefault();
      e.stopImmediatePropagation();
      if (canInput(v) && e.clipboardData) paste(v, e.clipboardData.getData('text/plain'));
    }, { capture: true, signal });
    v.screen.addEventListener('contextmenu', async e => {
      if (e.shiftKey || !canInput(v)) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      focused(tabId(v));
      v.term.focus();
      try { paste(v, await navigator.clipboard.readText()); }
      catch { notify('浏览器未允许读取剪贴板。已聚焦 ' + name(v.s) + '，请按 Ctrl+V 粘贴。'); }
    }, { capture: true, signal });
    poll(v);
  }

  function destroy(v) {
    v.dead = true;
    clearTimeout(v.readTimer);
    v.term?.dispose();
    if (v.fileDialog?.open) v.fileDialog.close();
    v.tab?.remove();
    v.pane.remove();
  }
  function discardView(id) {
    const v = terminals.get(id);
    if (!v) return;
    destroy(v);
    terminals.delete(id);
    descriptors = descriptors.filter(s => s.id !== id);
    visible = visible.filter(x => x !== id);
    if (zoom === id) zoom = null;
    if (active === id) active = visible[0] || descriptors[0]?.id || null;
    if (active && !visible.includes(active)) visible.push(active);
  }
  async function askClose(id) {
    const v = terminals.get(id);
    if (!v || v.controlBusy) return;
    if (sharedId(v.s)) {
      if (v.controlToken && live(v.s) && !await changeControl(v)) return;
      if (stopped || v.dead) return;
      discardView(id);
      renderDesk();
      notify('已离开共享终端视图。连接仍保持存活，可从「活动连接」或授权中心随时返回。');
      return;
    }
    const body = el('p', '', '结束 ' + name(v.s) + ' 的远程终端及其中的交互程序？切换到其他页面可以保留连接。');
    showModal(root, '结束终端', body, [
      ['取消', d => d.close()],
      ['结束终端', async d => {
        if (d.dataset.submitting) return;
        d.dataset.submitting = '1';
        try {
          await api('terminal.close', { id });
          if (stopped) return;
          d.close();
          discardView(id);
          renderDesk();
        } catch (e) { err(e); d.close(); }
      }, 'et-danger']
    ]);
  }
  function closeAll() {
    const list = descriptors.filter(s => !sharedId(s));
    const body = el('p', '', '确认结束列表中的 ' + list.length + ' 个人工终端？其中的交互程序可能终止。');
    showModal(root, '关闭全部终端', body, [
      ['取消', d => d.close()],
      ['确认全部关闭', async d => {
        if (d.dataset.submitting) return;
        d.dataset.submitting = '1';
        d.querySelectorAll('button').forEach(b => { b.disabled = true; });
        const failed = [];
        for (const s of list) {
          try { await api('terminal.close', { id: s.id }); if (!stopped) discardView(s.id); }
          catch (e) { failed.push(name(s) + '：' + (e?.message || e)); }
        }
        if (stopped) return;
        d.close();
        renderDesk();
        notify(failed.length ? '部分终端未关闭。' + failed.join('；') : '人工终端已全部关闭。');
      }, 'et-danger']
    ]);
  }
  function sessionMenu(id) {
    const v = terminals.get(id);
    if (!v) return;
    const actions = el('div', 'et-q-list');
    const d = showModal(root, '终端操作 · ' + name(v.s), actions);
    const item = (label, run) => actions.append(btn(label, () => { d.close(); run(); }));
    if (sharedId(v.s)) { item('离开共享终端视图', () => askClose(id)); return; }
    item('复制会话', () => openHost(v.s.hostId, v.s.identityId, true));
    if (!live(v.s)) item('重新连接（新终端）', () => openHost(v.s.hostId, v.s.identityId, true));
    item('结束此终端', () => askClose(id));
    item('关闭全部人工终端', closeAll);
  }

  function renderTree() {
    tree.replaceChildren();
    const groups = new Map();
    const activeScope = options.getScope?.() || '';
    if (activeScope) {
      scopeHintBtn.hidden = false;
      scopeHintBtn.textContent = showAllScopes ? '仅显示当前范围（' + envName(activeScope) + '）' : '当前范围：' + envName(activeScope) + ' · 显示全部';
    } else {
      scopeHintBtn.hidden = true;
    }
    for (const h of snap.hosts) {
      if (activeScope && !showAllScopes && h.envId !== activeScope) continue;
      if (![h.name, h.address, isVrp(h) ? '华为 VRP 交换机' : 'Linux Bash'].join(' ').toLowerCase().includes(hostFilter)) continue;
      const group = h.envId || '';
      if (!groups.has(group)) groups.set(group, []);
      groups.get(group).push(h);
    }
    for (const [envId, items] of groups) {
      const details = el('details');
      details.open = true;
      details.append(el('summary', '', envName(envId) + ' (' + items.length + ')'));
      for (const h of items) {
        const b = btn(h.name, () => chooseHost(h.id), 'et-host');
        b.append(el('small', '', h.address + ':' + h.port + (isVrp(h) ? ' · 华为 VRP' : '')));
        details.append(b);
      }
      tree.append(details);
    }
    if (!groups.size) tree.append(el('p', 'et-muted', hostFilter ? '没有匹配的主机' : '当前范围尚无主机'));
  }

  async function openHost(hostId, identityId, forceNew = false) {
    const h = host(hostId);
    if (!h || opening || stopped) return;
    const oldSession = descriptors.find(s => !sharedId(s) && s.hostId === hostId && s.identityId === identityId && live(s));
    if (oldSession && !forceNew) { activate(oldSession.id); return; }
    opening = true;
    newButton.disabled = true;
    notify('正在连接 ' + h.name + ' …');
    try {
      const args = { hostId, identityId, cols: 80, rows: 24 };
      let s;
      try { s = await api('terminal.open', args); }
      catch (error) {
        if (!['HOST_KEY_UNTRUSTED', 'HOST_KEY_MISMATCH'].includes(error?.code) || stopped) throw error;
        const approved = await reviewHostKey(root, api, h, { connecting: true, signal });
        if (!approved || stopped) { notify('已取消连接'); return; }
        notify('正在连接 ' + h.name + ' …');
        s = await api('terminal.open', args);
      }
      if (!s?.id) throw Error('服务器未返回终端编号');
      if (stopped) return;
      if (!terminals.has(s.id)) { descriptors.push(s); terminals.set(s.id, view(s)); }
      activate(s.id);
      notify('');
    } catch (e) { err(e); }
    finally { opening = false; newButton.disabled = false; }
  }

  function chooseHost(hostId, identityId, forceNew = false) {
    if (!snap.hosts.length) { notify('请先在环境资产添加主机和登录账号。'); return; }
    const fixed = host(hostId);
    if (fixed && fixed.identities?.length === 1 && !forceNew) { openHost(hostId, fixed.identities[0].id); return; }
    const form = el('div', 'et-form');
    const hs = el('select');
    const logins = el('select');
    for (const h of snap.hosts) hs.add(new Option(h.name + ' · ' + h.address + (isVrp(h) ? ' · 华为 VRP' : ''), h.id));
    if (fixed) hs.value = fixed.id;
    const fill = () => {
      const h = host(hs.value);
      logins.replaceChildren();
      for (const i of h?.identities || []) logins.add(new Option(i.user, i.id));
      logins.value = Array.from(logins.options).some(o => o.value === identityId) ? identityId : h?.defaultIdentityId || logins.options[0]?.value || '';
    };
    fill();
    hs.onchange = fill;
    function field(label, control) { const l = el('label', '', label); l.append(control); form.append(l); }
    field('节点', hs);
    field('登录账号', logins);
    const fresh = el('input');
    fresh.type = 'checkbox';
    fresh.checked = !fixed || forceNew;
    const line = el('label', 'et-check');
    line.append(fresh, document.createTextNode('新建独立终端'));
    form.append(line);
    showModal(root, '打开终端', form, [
      ['取消', d => d.close()],
      ['打开', d => {
        if (!logins.value) { notify('请先为此主机配置登录账号'); return; }
        d.close();
        openHost(hs.value, logins.value, fresh.checked);
      }, 'et-primary']
    ]);
  }

  function quick(v) {
    if (!canInput(v)) return;
    const h = host(v.s.hostId);
    const list = el('div', 'et-q-list');
    const choices = (snap.shortcuts || []).filter(q => scopeMatches(q.scope, h));
    const d = showModal(root, '快捷命令 · ' + name(v.s), list);
    for (const item of choices) {
      const b = btn('', () => { if (!v.term) return; d.close(); paste(v, item.command); });
      b.append(el('strong', '', item.name), el('code', '', item.command));
      list.append(b);
    }
    if (!choices.length) list.append(el('p', 'et-muted', '此主机暂无快捷命令。'));
  }

  function findOutput(v) {
    const form = el('div', 'et-form');
    const query = el('input');
    query.placeholder = '查找保留的终端输出';
    query.type = 'search';
    const list = el('pre', 'et-hits');
    form.append(query, list);
    const update = () => {
      list.textContent = '';
      if (!query.value || !v.term) return;
      const buf = v.term.buffer.active;
      const found = [];
      for (let i = 0; i < buf.length && found.length < 200; i++) {
        const line = buf.getLine(i)?.translateToString(true) || '';
        if (line.toLocaleLowerCase().includes(query.value.toLocaleLowerCase())) found.push(line);
      }
      list.textContent = found.join('\n') || '没有匹配的输出';
    };
    query.oninput = update;
    showModal(root, '查找输出 · ' + name(v.s), form);
    query.focus();
  }

  async function files(v, switched = false) {
    if (!v || v.dead || !live(v.s)) return;
    if (isVrp(v.s)) { notify('华为 VRP 终端暂不支持文件交换。'); return; }
    if (v.fileDialog?.open) { v.fileDialog.focus(); return; }
    const profile = host(v.s.hostId)?.elevation;
    const eligible = v.elevation?.phase === 'verified' && v.s.effectiveUser === profile?.user && profile?.user !== user(v.s);
    if (switched && !eligible) { notify('当前终端的切换身份尚未核验。'); return; }
    const target = switched ? v.s.effectiveUser : user(v.s);
    const wrap = el('div', 'et-files');
    const identity = el('p', 'et-file-identity');
    const above = el('div', 'et-pathbar');
    const rows = el('div', 'et-entries');
    const result = setAttr(el('p', 'et-result'), 'role', 'status');
    const upload = el('input');
    upload.type = 'file';
    upload.hidden = true;
    const address = el(switched ? 'input' : 'code');
    if (switched) { address.type = 'text'; address.setAttribute('aria-label', '远端绝对路径'); }
    const auth = el('form', 'et-file-auth');
    auth.hidden = true;
    const label = el('label', '', '文件认证密码');
    const password = el('input');
    password.type = 'password';
    password.autocomplete = 'off';
    label.append(password);
    const submit = el('button', 'et-primary', '验证身份');
    submit.type = 'submit';
    auth.append(label, submit);
    const nodeName = host(v.s.hostId)?.name || v.s.hostName || v.s.hostId;
    const dlg = showModal(root, '文件 · ' + nodeName, wrap);
    v.fileDialog = dlg;
    let dir = switched ? '/' : '.';
    let handle = null;
    let uid = null;
    let sequence = 0;
    let uploading = false;
    let openingFiles = false;
    const open = () => dlg.open && !stopped && !v.dead;
    const showPath = p => { if (switched) address.value = p; else address.textContent = p === '.' ? '~' : '~/' + p; };
    const join = name => dir === '.' ? name : dir === '/' ? '/' + name : dir + '/' + name;
    const parent = () => dir.includes('/') ? dir.slice(0, dir.lastIndexOf('/')) || (switched ? '/' : '.') : '.';
    const goodName = n => typeof n === 'string' && n !== '.' && n !== '..' && n.length > 0 && !/[\x00-\x1f/]/.test(n);
    const up = btn('上一级', () => browse(parent()));
    const goBtn = btn('前往', () => browse(address.value));
    goBtn.hidden = !switched;
    if (switched) address.onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); browse(address.value); } };
    const choose = btn('上传文件', () => upload.click(), 'et-primary');
    above.append(up, address, goBtn, choose);
    wrap.append(identity, auth, above, rows, result, upload);
    if (switched || eligible) {
      const change = btn(switched ? '使用登录账号 ' + user(v.s) : '验证并使用 ' + profile.user, () => {
        dlg.addEventListener('close', () => { if (!stopped && !v.dead) files(v, !switched); }, { once: true });
        dlg.close();
      }, 'et-link');
      identity.after(change);
    }
    above.hidden = switched;
    identity.textContent = switched
      ? '正在核验文件通道账号 ' + target + '…（与终端执行身份独立认证）'
      : '文件通道使用登录账号 ' + target + '（独立于终端内 su/sudo 身份）';
    const release = id => api('files.close', { id: v.s.id, handle: id }).catch(() => {});
    dlg.addEventListener('close', () => {
      password.value = '';
      if (handle) release(handle);
      handle = null;
      if (v.fileDialog === dlg) v.fileDialog = null;
    }, { once: true });

    const checkIdentity = r => {
      if (r?.effectiveUser !== target || !Number.isSafeInteger(r.effectiveUid) || r.effectiveUid < 0 ||
        (target === 'root') !== (r.effectiveUid === 0) || (uid !== null && r.effectiveUid !== uid)) {
        throw Error('无法核对文件账号，请关闭文件窗口后重新验证。');
      }
    };
    const call = async (op, extra) => {
      if (!open() || (switched && !handle)) throw Error('文件会话已结束，请重新打开。');
      const r = await api('files.' + op, { id: v.s.id, ...(switched ? { handle } : {}), ...extra });
      if (switched) {
        try { checkIdentity(r); }
        catch (error) {
          if (handle) release(handle);
          handle = null;
          uid = null;
          above.hidden = true;
          rows.replaceChildren();
          identity.textContent = '文件身份已失效，请关闭文件窗口后重新验证。';
          throw error;
        }
      }
      return r;
    };
    async function authenticate(secret) {
      if (openingFiles || !open()) return;
      openingFiles = true;
      auth.hidden = true;
      password.value = '';
      rows.replaceChildren();
      result.textContent = '正在建立文件会话…';
      let created;
      let claimed = false;
      try {
        created = await api('files.open', { id: v.s.id, ...(secret ? { password: secret } : {}) });
        if (!open()) return;
        checkIdentity(created);
        if (!created.handle || typeof created.home !== 'string' || !created.home.startsWith('/')) throw Error('服务器未返回可核验的文件会话。');
        handle = created.handle;
        claimed = true;
        uid = created.effectiveUid;
        dir = created.home;
        identity.textContent = '文件账号 ' + target + ' · UID ' + uid + ' · 主目录 ' + created.home;
        above.hidden = false;
        await browse(dir);
      } catch (e) {
        if (!open()) return;
        result.textContent = e?.message || String(e);
        identity.textContent = '文件账号 ' + target + ' 尚未验证';
        if (e?.code === 'FILE_PASSWORD_REQUIRED') { auth.hidden = false; password.focus(); }
        else rows.append(btn('重新验证', () => authenticate()));
      } finally {
        if (created?.handle && !claimed) release(created.handle);
        openingFiles = false;
      }
    }
    auth.onsubmit = e => { e.preventDefault(); if (password.value) authenticate(password.value); };
    async function browse(next) {
      if (!open()) return;
      if (switched && (!next.startsWith('/') || next.split('/').includes('..'))) { result.textContent = '请输入绝对路径，例如 /var/log。'; return; }
      if (switched) next = '/' + next.split('/').filter(part => part && part !== '.').join('/');
      const seq = ++sequence;
      showPath(next);
      rows.replaceChildren();
      up.disabled = true;
      choose.disabled = true;
      result.textContent = '正在读取目录…';
      try {
        const data = await call('list', { path: next });
        if (!open() || seq !== sequence) return;
        const entries = Array.isArray(data) ? data : data.entries;
        if (!Array.isArray(entries)) throw Error('服务器返回了无效的目录列表');
        dir = next;
        showPath(dir);
        for (const item of entries) {
          if (!goodName(item.name)) continue;
          const kind = item.kind || item.type;
          const line = el('div', 'et-file-row');
          const nm = el('span', '', item.name);
          if (kind === 'directory') line.append(btn(item.name + '/', () => browse(join(item.name)), 'et-link'));
          else line.append(nm);
          line.append(el('small', '', kind === 'file' ? sizeText(item.size) : kind === 'directory' ? '目录' : '链接或其他'));
          if (kind === 'file') line.append(btn('下载', () => download(join(item.name), item.name)));
          rows.append(line);
        }
        result.textContent = rows.childElementCount ? '' : '目录为空';
        choose.disabled = uploading;
      } catch (e) {
        if (open() && seq === sequence) {
          result.textContent = e?.message || String(e);
          showPath(dir);
          rows.append(btn('重新读取', () => browse(next)));
        }
      } finally {
        if (open() && seq === sequence) up.disabled = dir === (switched ? '/' : '.');
      }
    }
    async function download(remotePath, name) {
      try {
        result.textContent = '正在下载…';
        const r = await call('read', { path: remotePath });
        if (!open()) return;
        const url = URL.createObjectURL(new Blob([bytes(r.data)]));
        const a = el('a');
        a.href = url;
        a.download = name;
        wrap.append(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 30000);
        result.textContent = '已下载 ' + name;
      } catch (e) { if (open()) result.textContent = e?.message || String(e); }
    }
    upload.onchange = async () => {
      const f = upload.files[0];
      upload.value = '';
      if (!f || uploading || !open()) return;
      if (f.size > LIMIT) { result.textContent = '单文件上限为 8 MiB'; return; }
      if (!goodName(f.name)) { result.textContent = '文件名不可用'; return; }
      const dest = join(f.name);
      uploading = true;
      choose.disabled = true;
      result.textContent = '正在上传…';
      try {
        await call('write', { path: dest, data: b64(new Uint8Array(await f.arrayBuffer())) });
        if (open()) { await browse(dir); if (open()) result.textContent = '已上传 ' + f.name; }
      } catch (e) { if (open()) result.textContent = e?.message || String(e); }
      finally { uploading = false; if (open()) choose.disabled = false; }
    };
    if (switched) await authenticate(); else await browse(dir);
  }

  function teardown() {
    if (stopped) return;
    stopped = true;
    scope.abort();
    clearTimeout(fitTimer);
    observer.disconnect();
    for (const v of terminals.values()) {
      // Route changes cannot wait for the network. A failed release (e.g.
      // unfinished line) remains recoverable via “转到本窗口” on reopen.
      if (v.controlToken && !v.controlBusy) releaseControl(v).catch(() => {});
      destroy(v);
    }
    for (const d of root.querySelectorAll('dialog[open]')) d.close();
    root.remove();
  }

  function updateWidth() {
    const narrow = root.clientWidth <= 820;
    if (compact === narrow) return;
    compact = narrow;
    drawer = null;
    cols.classList.toggle('et-compact', narrow);
    renderInspector();
  }
  updateWidth();
  const observer = new ResizeObserver(() => { updateWidth(); scheduleFit(); });
  observer.observe(root);
  observer.observe(desk);
  options.signal?.addEventListener('abort', teardown, { once: true });
  if (options.signal?.aborted) { teardown(); return teardown; }
  renderTree();

  try {
    const result = await api('terminal.list', {});
    if (stopped) return teardown;
    const sessions = (Array.isArray(result) ? result : result.sessions || []).filter(live);
    descriptors = sessions.filter(s => !sharedId(s));
    for (const s of descriptors) terminals.set(s.id, view(s));
    const requested = options.sharedConnection || options.observeConnection || sharedId(sessions.find(s => s.id === options.initialSessionId));
    const savedConnections = old.shared || old.observations;
    const watched = new Set([requested, ...(Array.isArray(savedConnections) ? savedConnections : [])].filter(Boolean));
    const tabByConnection = new Map();
    for (const id of watched) {
      const connection = snap.connections?.find(r => (r.connectionId || r.id) === id);
      if (!connection || !live(connection) || connection.online === false) {
        if (id === requested) notify('共享连接已结束。');
        continue;
      }
      try {
        const attached = await api('terminal.attachManaged', { connectionId: id });
        if (stopped) return teardown;
        if (!attached?.id || sharedId(attached) !== id) throw Error('返回的终端与所选对话连接不匹配');
        const chatLabel = connection.chatLabel || snap.chats?.find(c => c.id === connection.chatId)?.label || connection.chatId;
        const s = { ...attached, chatLabel, chatId: connection.chatId, hostName: connection.hostName };
        descriptors.push(s);
        terminals.set(s.id, view(s));
        tabByConnection.set(id, s.id);
      } catch (error) {
        if (stopped) return teardown;
        if (id === requested) notify('共享终端未打开。' + (error?.message || error));
      }
    }
    const rootId = id => terminals.has(id) ? id : null;
    const restoreId = id => rootId(id) || (typeof id === 'string' && /^(?:shared|observe):/.test(id) ? tabByConnection.get(id.slice(id.indexOf(':') + 1)) : null);
    active = tabByConnection.get(requested) || rootId(options.initialSessionId) || restoreId(old.active) || descriptors[0]?.id || null;
    if (requested) pendingFocus = active;
    visible = Array.isArray(old.visible) ? [...new Set(old.visible.map(restoreId).filter(Boolean))].slice(0, 2) : [];
    split = Number.isFinite(old.split) ? Math.min(78, Math.max(22, old.split)) : 50;
    changeLayout(LAYOUTS.some(([id]) => id === old.layout) ? old.layout : 'single');
    if (options.initialHostId) {
      if (options.initialIdentityId) openHost(options.initialHostId, options.initialIdentityId);
      else chooseHost(options.initialHostId);
    }
  } catch (e) {
    if (!stopped) { err(e); renderDesk(); }
  }
  return teardown;
}
