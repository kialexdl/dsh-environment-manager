// Global Ctrl/Cmd+K Command Palette for jumping across pages, active connections, and hosts.

const PAGES = [
  { id: 'assets', label: '环境资产', hint: '主机清单、环境工作区与来源导入' },
  { id: 'terminal', label: '远程终端', hint: '多标签与分屏共享终端工作台' },
  { id: 'approvals', label: '授权中心', hint: '待处理申请、生效许可与会话连接' },
  { id: 'audit', label: '操作审计', hint: '权限变更、审批与文件传输记录' },
  { id: 'manage', label: '治理与配置', hint: '命令策略、沙箱、快捷命令、凭据与来源接入' },
  { id: 'manage', tab: 'policy', label: '命令策略与评估沙箱', hint: '黑名单、白名单、强制审批与免审基线' },
  { id: 'manage', tab: 'credentials', label: '共享登录凭据', hint: '凭据轮换与主机引用追踪' },
  { id: 'manage', tab: 'providers', label: '插件接入来源', hint: '配置资产来源插件与凭据映射' }
];

function arr(v) { return Array.isArray(v) ? v : []; }

export function createCommandPalette({ root, getData, getScope, onNavigate, onOpenHost, onResumeConnection }) {
  const dlg = document.createElement('dialog');
  dlg.className = 'de-palette';
  dlg.setAttribute('aria-label', '快捷跳转');

  const inputWrap = document.createElement('div');
  inputWrap.className = 'de-palette-input-wrap';
  const input = document.createElement('input');
  input.type = 'search';
  input.className = 'de-palette-input';
  input.placeholder = '搜索页面、活动连接或主机名称 / 地址…';
  input.setAttribute('aria-label', '搜索页面、活动连接或主机');
  input.autocomplete = 'off';
  const escHint = document.createElement('span');
  escHint.className = 'de-kbd';
  escHint.textContent = 'ESC';
  inputWrap.append(input, escHint);

  const list = document.createElement('div');
  list.className = 'de-palette-list';
  list.setAttribute('role', 'listbox');

  const foot = document.createElement('div');
  foot.className = 'de-palette-foot';
  const footLeft = document.createElement('span');
  footLeft.textContent = '↑ ↓ 选择 · Enter 跳转';
  const footRight = document.createElement('span');
  footRight.textContent = 'Ctrl K 打开/关闭';
  foot.append(footLeft, footRight);

  dlg.append(inputWrap, list, foot);
  root.append(dlg);

  let items = [];
  let selectedIndex = 0;

  function close() {
    if (dlg.open) dlg.close();
  }

  function buildItems(query) {
    const q = query.trim().toLowerCase();
    const ds = getData() || {};
    const scope = getScope();
    const envName = id => arr(ds.environments).find(x => x.id === id)?.name || id || '未分组';
    const hostById = id => arr(ds.hosts).find(h => h.id === id);
    const result = [];

    const liveConnections = arr(ds.connections).filter(c => c.state !== 'closed' && c.online !== false);
    const liveTerminals = arr(ds.terminals).filter(t => !t.managedConnectionId && !t.shared && t.state !== 'closed' && t.online !== false && !t.closed);

    const connEntries = [];
    for (const c of liveConnections) {
      const h = hostById(c.hostId);
      const title = (c.chatLabel || c.chatId || '对话') + ' · ' + (h?.name || c.hostName || c.hostId);
      const sub = (c.user || c.identityId || '') + '@' + (h?.address || '') + ' · 共享连接' + (h?.terminalType === 'vrp' ? ' · 华为 VRP' : '');
      if (!q || (title + ' ' + sub).toLowerCase().includes(q)) {
        connEntries.push({
          group: '活动连接',
          label: title,
          hint: sub,
          run: () => onResumeConnection({ sharedConnection: c.connectionId || c.id })
        });
      }
    }
    for (const t of liveTerminals) {
      const h = hostById(t.hostId);
      const title = (h?.name || t.hostName || t.hostId) + ' · ' + (t.user || t.identityId || '');
      const sub = (h?.address || '') + ' · 人工终端' + (h?.terminalType === 'vrp' ? ' · 华为 VRP' : '');
      if (!q || (title + ' ' + sub).toLowerCase().includes(q)) {
        connEntries.push({
          group: '活动连接',
          label: title,
          hint: sub,
          run: () => onResumeConnection({ initialSessionId: t.id })
        });
      }
    }
    result.push(...connEntries.slice(0, 8));

    const hostEntries = [];
    const scopedHosts = arr(ds.hosts).filter(h => !scope || h.envId === scope);
    const otherHosts = arr(ds.hosts).filter(h => scope && h.envId !== scope);
    for (const h of [...scopedHosts, ...otherHosts]) {
      const sub = envName(h.envId) + ' · ' + h.address + ':' + h.port + (h.terminalType === 'vrp' ? ' · 华为 VRP 交换机' : '');
      if (!q || (h.name + ' ' + h.address + ' ' + sub).toLowerCase().includes(q)) {
        hostEntries.push({
          group: '环境主机',
          label: h.name,
          hint: sub,
          run: () => onOpenHost(h.id)
        });
      }
    }
    result.push(...hostEntries.slice(0, 10));

    for (const p of PAGES) {
      if (!q || (p.label + ' ' + p.hint).toLowerCase().includes(q)) {
        result.push({
          group: '页面导航',
          label: p.label,
          hint: p.hint,
          run: () => onNavigate(p.id, p.tab ? { tab: p.tab } : {})
        });
      }
    }
    return result;
  }

  function render() {
    items = buildItems(input.value);
    if (selectedIndex >= items.length) selectedIndex = 0;
    list.replaceChildren();
    if (!items.length) {
      const empty = document.createElement('div');
      empty.className = 'de-empty';
      empty.textContent = '没有匹配的页面、连接或主机。';
      list.append(empty);
      return;
    }
    let lastGroup = '';
    items.forEach((item, index) => {
      if (item.group !== lastGroup) {
        lastGroup = item.group;
        const g = document.createElement('div');
        g.className = 'de-palette-group';
        g.textContent = item.group;
        list.append(g);
      }
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'de-palette-item' + (index === selectedIndex ? ' de-active' : '');
      btn.setAttribute('role', 'option');
      btn.setAttribute('aria-selected', String(index === selectedIndex));
      const left = document.createElement('span');
      left.textContent = item.label;
      const right = document.createElement('small');
      right.textContent = item.hint;
      btn.append(left, right);
      btn.onmouseenter = () => {
        selectedIndex = index;
        syncSelection();
      };
      btn.onclick = () => {
        close();
        item.run();
      };
      list.append(btn);
    });
  }

  function syncSelection() {
    const buttons = list.querySelectorAll('.de-palette-item');
    buttons.forEach((b, i) => {
      b.classList.toggle('de-active', i === selectedIndex);
      b.setAttribute('aria-selected', String(i === selectedIndex));
    });
    buttons[selectedIndex]?.scrollIntoView({ block: 'nearest' });
  }

  input.addEventListener('input', () => {
    selectedIndex = 0;
    render();
  });

  dlg.addEventListener('keydown', e => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (items.length) {
        selectedIndex = (selectedIndex + 1) % items.length;
        syncSelection();
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (items.length) {
        selectedIndex = (selectedIndex - 1 + items.length) % items.length;
        syncSelection();
      }
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const target = items[selectedIndex];
      if (target) {
        close();
        target.run();
      }
    }
  });

  dlg.addEventListener('click', e => {
    if (e.target === dlg) close();
  });

  function open() {
    input.value = '';
    selectedIndex = 0;
    render();
    if (!dlg.open) dlg.showModal();
    input.focus();
  }

  return {
    open,
    close,
    toggle() { if (dlg.open) close(); else open(); },
    destroy() { close(); dlg.remove(); }
  };
}
