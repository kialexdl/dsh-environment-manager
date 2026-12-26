import { openSourceImport } from './source-import.js';

export const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, c => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
}[c]));

const e = escapeHtml;
export const keyboardNotice = '助手可通过按键修改文件或在程序中执行命令，命令黑白名单无法逐条检查。允许或禁止本连接后，仅对本对话的当前账号生效，断开连接或切换账号后失效。';
export const keyboardAccessLabel = value =>
  value === 'allowed' ? '已允许助手按键' : value === 'denied' ? '已禁止助手按键' : '';
export const resetKeyboardLabel = value => value === 'allowed' ? '撤销键盘授权' : '解除键盘禁用';
const keyboardResetNote = '下次助手发送按键时会重新申请授权。节点接入权限不变。';
const arr = v => Array.isArray(v) ? v : [];
const matches = (rows, id) => arr(rows).find(x => x.id === id);
const terminalLabel = type => type === 'vrp' ? '华为 VRP' : 'Linux Bash';
const vrpRawOutput = '未脱敏的当前配置原文会发送给助手使用的模型并显示在共享终端。内容可能包含凭据、密文、描述和地址，并可能保存在对话历史中。';
const vrpRawNotice = '批准后，' + vrpRawOutput + '本次批准不可复用。';
const vrpConfigNotice = '查看当前配置（display current-configuration）默认免逐条审批。' + vrpRawOutput + '其他敏感查询仍需逐次人工审批，结果脱敏。';
const vrpNotice = '连接授权后，用户视图下的普通 display 查询和常规单目标诊断（ping 连通性测试、tracert 路由跟踪）默认免逐条审批。' + vrpConfigNotice +
  '诊断会主动发包。黑白名单和强制审批优先。tracert 最大跳数超过 64 时需逐次人工审批。启用独立风险评估时仅低风险免审。切换用户、粘贴已存密码和文件交换不可用。';
const vrpRedactionNotice = '脱敏后，对话仍能看到设备地址和网络拓扑。';
const label = (rows, id) => matches(rows, id)?.name || id || '—';
const formValues = form => Object.fromEntries(new FormData(form).entries());
const lines = v => String(v ?? '').split(/\r?\n/).map(x => x.trim()).filter(Boolean);
const field = (title, control, note = '') =>
  '<label class="de-field"><span>' + e(title) + '</span>' + control + (note ? '<small>' + e(note) + '</small>' : '') + '</label>';
const input = (name, value = '', extra = '') => '<input name="' + name + '" value="' + e(value) + '" ' + extra + '>';
const opt = (value, text, selected) => '<option value="' + e(value) + '"' + (value === selected ? ' selected' : '') + '>' + e(text) + '</option>';
const select = (name, pairs, selected, extra = '') =>
  '<select name="' + name + '" ' + extra + '>' + pairs.map(([v, t]) => opt(v, t, selected)).join('') + '</select>';
const options = rows => arr(rows).map(r => [r.id, r.name || r.id]);
const textarea = (name, value = '', extra = '') => '<textarea name="' + name + '" ' + extra + '>' + e(value) + '</textarea>';
const action = (id, text, style = '') => '<button type="button" data-action="' + id + '" class="de-btn ' + style + '">' + e(text) + '</button>';
const link = (id, key, text, extraClass = '') =>
  '<button type="button" class="de-link ' + extraClass + '" data-row-action="' + id + '" data-key="' + e(key) + '">' + e(text) + '</button>';
const table = (heads, rows, empty) => rows.length
  ? '<div class="de-table-wrap"><table class="de-table"><thead><tr>' + heads.map(h => '<th>' + e(h) + '</th>').join('') +
    '</tr></thead><tbody>' + rows.map(cells => '<tr>' + cells.map(cell => '<td>' + cell + '</td>').join('') + '</tr>').join('') + '</tbody></table></div>'
  : '<div class="de-box de-empty">' + e(empty) + '</div>';
const head = (title, subtitle = '', actions = '') =>
  '<header class="de-title"><div class="de-title-block"><h1>' + e(title) + '</h1>' +
  (subtitle ? '<p class="de-subtitle">' + e(subtitle) + '</p>' : '') +
  '</div><div class="de-actions">' + actions + '</div></header>';
const formFoot = (text = '保存') =>
  '<div class="de-form-foot"><button type="button" class="de-btn" data-cancel>取消</button><button class="de-btn de-primary" type="submit">' + e(text) + '</button></div>';
const dateText = value => {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(+date) ? String(value) : date.toLocaleString('zh-CN', { hour12: false });
};
const countdownText = expiresAt => {
  if (!expiresAt) return '无期限';
  const raw = typeof expiresAt === 'number' ? expiresAt : (/^\d+$/.test(String(expiresAt).trim()) ? Number(expiresAt) : new Date(expiresAt).getTime());
  const diff = raw - Date.now();
  if (Number.isNaN(diff)) return '—';
  if (diff <= 0) return '即将过期';
  const sec = Math.floor(diff / 1000);
  const min = Math.floor(sec / 60);
  const rem = sec % 60;
  return min > 0 ? min + ' 分 ' + String(rem).padStart(2, '0') + ' 秒' : rem + ' 秒';
};

const modes = { ask: '按会话询问', all: '全部授权', deny: '禁止调用' };
const modesInfo = {
  ask: '每个对话首次接入时确认一次。后续连接和重连沿用获准的账号清单。',
  all: '已绑定工作区内有访问资格的对话可以使用默认账号。其他账号分别申请。',
  deny: '拒绝智能助手调用这台节点，并关闭已有的受管连接。人工终端仍然可用。'
};

function saveFile(text, name, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function readB64(file) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let result = '';
  for (let n = 0; n < bytes.length; n += 32768) result += String.fromCharCode(...bytes.subarray(n, n + 32768));
  return btoa(result);
}

// The observation ticket belongs to one server handshake. Refresh replaces the
// displayed ticket and both fingerprints together, so a click cannot mix them.
export function reviewHostKey(anchor, api, host, { connecting = false, signal } = {}) {
  if (signal?.aborted || !anchor.isConnected) return Promise.resolve(false);
  const d = document.createElement('dialog');
  d.className = 'de-dialog de-key-dialog';
  d.setAttribute('aria-label', '核对主机密钥');
  d.innerHTML =
    '<header><h2>核对主机密钥</h2><button type="button" data-dismiss aria-label="关闭">×</button></header>' +
    '<div class="de-dialog-body"><p data-target></p><div data-key-info aria-live="polite"></div>' +
    '<p role="alert" class="de-error-text" hidden></p><div class="de-form-foot">' +
    '<button type="button" class="de-btn" data-refresh>重新获取</button>' +
    '<button type="button" class="de-btn" data-cancel autofocus>取消</button>' +
    '<button type="button" class="de-btn de-primary" data-confirm hidden></button></div></div>';

  const pick = attr => d.querySelector(attr);
  const title = pick('h2');
  const info = pick('[data-key-info]');
  const alert = pick('[role=alert]');
  const cancel = pick('[data-cancel]');
  const dismiss = pick('[data-dismiss]');
  const retry = pick('[data-refresh]');
  const accept = pick('[data-confirm]');
  const target = pick('[data-target]');
  target.textContent = host.name + ' · ' + host.address + ':' + host.port;
  anchor.append(d);
  d.showModal();

  return new Promise(resolve => {
    let observation = null;
    let saving = false;
    let finished = false;
    const finish = ok => {
      if (finished) return;
      finished = true;
      signal?.removeEventListener('abort', abort);
      if (d.open) d.close();
      d.remove();
      resolve(ok);
    };
    const abort = () => finish(false);
    signal?.addEventListener('abort', abort, { once: true });
    d.addEventListener('cancel', event => { event.preventDefault(); if (!saving) finish(false); });
    d.addEventListener('close', () => finish(false), { once: true });
    cancel.onclick = dismiss.onclick = () => { if (!saving) finish(false); };

    function fingerprint(captionText, value) {
      const caption = document.createElement('div');
      const code = document.createElement('pre');
      caption.className = 'de-note';
      caption.textContent = captionText;
      code.textContent = value;
      info.append(caption, code);
    }

    async function inspect() {
      if (saving || finished) return;
      observation = null;
      alert.hidden = true;
      retry.disabled = true;
      accept.hidden = true;
      info.textContent = '正在读取服务器公钥…';
      try {
        const result = await api('host.key.inspect', { hostId: host.id });
        if (finished) return;
        if (!result || result.hostId !== host.id || !['new', 'changed', 'matches'].includes(result.status) || !result.fingerprint ||
          (result.status !== 'matches' && !result.ticket)) {
          throw Error('服务未返回可核对的主机指纹，请重新获取。');
        }
        observation = result;
        const changed = result.status === 'changed';
        const exactMatch = result.status === 'matches';
        title.textContent = changed ? '主机密钥已变化' : exactMatch ? '主机密钥一致' : '首次确认主机密钥';
        target.textContent = result.hostName + ' · ' + result.address + ':' + result.port;
        info.replaceChildren();
        const note = document.createElement('p');
        note.textContent = changed
          ? '已暂停登录。请与管理员或服务器控制台核对新指纹，确认是预期的密钥更换后再更新。'
          : exactMatch
            ? '服务器当前指纹与保存记录一致。'
            : '首次连接此主机。请与管理员或服务器控制台核对指纹，确认后保存。';
        info.append(note);
        if (changed) fingerprint('原已保存指纹', result.previousFingerprint);
        fingerprint('服务器当前指纹' + (result.algorithm ? ' · ' + result.algorithm : ''), result.fingerprint);
        cancel.textContent = exactMatch && !connecting ? '完成' : '取消';
        accept.hidden = exactMatch && !connecting;
        accept.textContent = exactMatch
          ? '继续连接'
          : changed
            ? (connecting ? '更新指纹并连接' : '更新可信指纹')
            : (connecting ? '信任并连接' : '保存可信指纹');
      } catch (error) {
        if (!finished) {
          info.textContent = '';
          alert.textContent = error?.message || '无法读取服务器公钥';
          alert.hidden = false;
        }
      } finally {
        if (!finished) retry.disabled = false;
      }
    }

    accept.onclick = async () => {
      if (!observation || saving || finished) return;
      if (observation.status === 'matches') { finish(true); return; }
      saving = true;
      alert.hidden = true;
      accept.disabled = retry.disabled = cancel.disabled = dismiss.disabled = true;
      try {
        await api('host.key.confirm', { hostId: host.id, ticket: observation.ticket });
        finish(true);
      } catch (error) {
        if (finished) return;
        observation = null;
        accept.hidden = true;
        alert.textContent = (error?.message || '指纹未能保存') + ' 请重新获取并核对。';
        alert.hidden = false;
      } finally {
        saving = false;
        accept.disabled = retry.disabled = cancel.disabled = dismiss.disabled = false;
      }
    };
    retry.onclick = inspect;
    if (signal?.aborted) abort(); else inspect();
  });
}

export function createAdmin({ main, getData, getScope, setScope, api, dialog, closeDialog, go, refresh, feedback, report, getViewSignal }) {
  function data() { return getData(); }
  function scope() { return getScope?.() || ''; }
  function host(id) { return matches(arr(data().hosts), id); }
  function chatName(row) {
    return row.chatLabel || arr(data().chats).find(c => c.id === (row.chatId || row.chat))?.label || row.chatId || row.chat || '—';
  }
  function scopeOptions() {
    return [
      ['global', '全局'],
      ...arr(data().environments).map(x => ['env:' + x.id, '环境 · ' + x.name]),
      ...arr(data().hosts).map(x => ['host:' + x.id, '主机 · ' + x.name])
    ];
  }
  function targetBody(row) { return { chatId: row.chatId || row.chat, hostId: row.hostId, identityId: row.identityId }; }
  function safely(fn) { try { Promise.resolve(fn()).catch(report); } catch (ex) { report(ex); } }
  function on(parent, actionName, fn) {
    const b = parent.querySelector('[data-action="' + actionName + '"]');
    if (b) b.onclick = () => safely(fn);
  }
  function rows(parent, handlers) {
    parent.querySelectorAll('[data-row-action]').forEach(b => {
      b.onclick = () => safely(() => handlers[b.dataset.rowAction]?.(b.dataset.key));
    });
  }
  function bindForm(title, content, submit, callback, wide = false) {
    const body = dialog(title, '<form>' + content + '<div class="de-error-text" role="alert" hidden></div>' + formFoot(submit) + '</form>', wide);
    const form = body.querySelector('form');
    const error = form.querySelector('[role=alert]');
    const button = form.querySelector('[type=submit]');
    form.querySelector('[data-cancel]').onclick = closeDialog;
    form.onsubmit = async event => {
      event.preventDefault();
      if (button.disabled || !form.reportValidity()) return;
      button.disabled = true;
      error.hidden = true;
      try { await callback(formValues(form), form); }
      catch (ex) { error.hidden = false; error.textContent = ex?.message || String(ex); }
      finally { button.disabled = false; }
    };
    return body;
  }
  async function saved(message) { closeDialog(); await refresh(); if (message) feedback(message); }
  function confirm(title, description, button, fn) { bindForm(title, '<p>' + e(description) + '</p>', button, fn); }

  const navTabs = (pairs, selected) =>
    '<div class="de-tabs" role="tablist">' +
    pairs.map(([id, name]) => '<button type="button" role="tab" data-tab="' + id + '" aria-selected="' + (id === selected) + '">' + e(name) + '</button>').join('') +
    '</div>';

  // Persistent view sub-state
  let assetTab = 'hosts';
  let hostQuery = '';
  let hostStateFilter = 'all';
  let envQuery = '';
  let workspaceEnvId = '';
  let approvalTab = 'pending';
  let selectedPendingId = '';
  let grantQuery = '';
  let manageTab = 'policy';
  let policyScope = 'global';
  let auditQuery = '';
  let auditActor = 'all';
  let countdownTimer = null;

  function clearCountdown() {
    if (countdownTimer) { clearInterval(countdownTimer); countdownTimer = null; }
  }

  function hostReady(h, ds) {
    return arr(h.identities).some(i => i.authMode === 'hostPassword' || (i.credentialId && matches(arr(ds.credentials), i.credentialId)));
  }

  function hostStatusInfo(h, ds) {
    const ready = hostReady(h, ds);
    if (!ready) return { key: 'unconfigured', text: '待配置凭据', cls: 'de-state-err' };
    if (h.hostKey) return { key: 'ready', text: '已核验可连', cls: 'de-state-ok' };
    if (ds.firstUseTrust) return { key: 'first-use', text: '首次自动信任', cls: 'de-state-warn' };
    return { key: 'unverified', text: '待首次核验指纹', cls: 'de-state-warn' };
  }

  // ==================== Shared CRUD Dialogs ====================
  function environmentForm(env) {
    bindForm(env ? '编辑环境' : '新增环境', field('环境名称', input('name', env?.name, 'required maxlength="120" autocomplete="off"')), '保存', async v => {
      const result = await api('environment.put', { environment: { ...(env ? { id: env.id } : {}), name: v.name.trim() } });
      closeDialog();
      await refresh();
      if (result?.id && !env) setScope?.(result.id);
      feedback('环境已保存');
    });
  }

  async function deleteAsset(kind, id) {
    const isHost = kind === 'host';
    const noun = isHost ? '主机' : '环境';
    const op = kind + '.delete';
    const body = dialog('删除' + noun,
      '<p data-impact role="status">正在读取删除范围…</p>' +
      '<p class="de-note" data-source hidden></p>' +
      '<p class="de-error-text" role="alert" hidden></p>' +
      '<div class="de-form-foot">' + action('cancel', '取消') + action('retry', '重新查看') + action('remove', '确认删除', 'de-danger') + '</div>');
    const impact = body.querySelector('[data-impact]');
    const source = body.querySelector('[data-source]');
    const error = body.querySelector('[role=alert]');
    const remove = body.querySelector('[data-action=remove]');
    const retry = body.querySelector('[data-action=retry]');
    const active = () => body.isConnected && body.closest('dialog')?.open;
    remove.hidden = true;
    retry.hidden = true;
    on(body, 'cancel', closeDialog);
    on(body, 'retry', () => deleteAsset(kind, id));
    const failed = ex => {
      if (!active()) return;
      remove.hidden = true;
      error.hidden = false;
      error.textContent = ex?.message || String(ex);
      retry.hidden = false;
    };
    try {
      const preview = await api(op, { id, preview: true });
      if (!active()) return;
      if (preview?.id !== id || !preview.ticket) throw Error('未能确认删除范围，请重新查看。');
      const address = preview.address ? ('（' + preview.address + ':' + preview.port + '）') : '';
      impact.textContent = isHost
        ? '将删除主机「' + preview.name + '」' + address + '的本地记录、专属登录凭据和节点授权，并断开该主机的连接。'
        : '将删除环境「' + preview.name + '」和其中 ' + preview.hostCount + ' 台主机的本地记录、专属登录凭据及节点授权，并断开这些主机的连接。';
      if (preview.sourceHostCount) {
        source.hidden = false;
        source.textContent = isHost
          ? '这是来源插件导入的主机。来源下次同步时可能重新登记。'
          : '其中 ' + preview.sourceHostCount + ' 台由来源插件导入。删除环境会同时移除来源对该环境的绑定。';
      }
      remove.hidden = false;
      remove.onclick = async () => {
        if (remove.disabled) return;
        remove.disabled = true;
        try {
          await api(op, { id, ticket: preview.ticket });
          if (active()) await saved(noun + '已删除');
          else await refresh();
        } catch (ex) { failed(ex); }
      };
    } catch (ex) { failed(ex); }
  }

  function credentialForm(cred) {
    const body = bindForm(
      cred ? '更新登录凭据' : '新增登录凭据',
      field('凭据名称', input('name', cred?.name, 'required maxlength="120" autocomplete="off"')) +
        field('认证方式', select('type', [['key', '私钥'], ['password', '密码']], cred?.type || 'key')) +
        '<div data-secret></div>',
      cred ? '保存新凭据' : '保存凭据',
      async (v, form) => {
        const credential = { ...(cred ? { id: cred.id } : {}), name: v.name.trim(), type: v.type };
        if (v.type === 'key') { credential.privateKey = v.privateKey; credential.passphrase = v.passphrase || ''; }
        else credential.password = v.password;
        await api('credential.put', { credential });
        form.reset();
        await saved('凭据已保存');
      }
    );
    const sel = body.querySelector('[name=type]');
    const sync = () => {
      body.querySelector('[data-secret]').innerHTML = sel.value === 'key'
        ? field(cred ? '新私钥' : '私钥', textarea('privateKey', '', 'required class="de-mono" rows="5" spellcheck="false" autocomplete="off"')) +
          field('私钥口令（可选）', input('passphrase', '', 'type="password" autocomplete="new-password"'))
        : field(cred ? '新密码' : '密码', input('password', '', 'required type="password" autocomplete="new-password"'));
    };
    sel.onchange = sync;
    sync();
  }

  function hostForm(h) {
    const ds = data();
    const envs = arr(ds.environments);
    const creds = arr(ds.credentials);
    const fromProvider = !!(h?.source && h.source !== 'manual');
    if (!envs.length) {
      const panel = dialog('新增主机', '<p>先为这台主机建立所属环境。</p><div class="de-form-foot">' + action('create', '新增环境', 'de-primary') + '</div>');
      on(panel, 'create', () => environmentForm());
      return;
    }
    const existing = arr(h?.identities);
    const initialType = h?.terminalType || 'bash';
    const sourceType = h?.sourceTerminalType || initialType;
    const choice = fromProvider && !h.sourceTerminalType ? 'source' : initialType;
    const terminalTypes = [['bash', terminalLabel('bash')], ['vrp', '华为 VRP（交换机）']];
    if (fromProvider) terminalTypes.unshift(['source', '跟随来源（' + terminalLabel(sourceType) + '）']);
    const resolvedType = value => value === 'source' ? sourceType : value;
    const terminalField = field('终端类型', select('terminalType', terminalTypes, choice),
      fromProvider ? '选择具体类型可在本地覆盖来源设置，重新导入时仍然保留。' : '') +
      '<p class="de-note" data-vrp-info hidden>' + vrpNotice + '</p>' +
      '<p class="de-state-warn" data-terminal-change hidden>更改终端类型会断开现有连接，原有的对话授权将失效。</p>';
    const details = fromProvider
      ? '<p><strong>' + e(h.name) + '</strong> · <code>' + e(h.address) + ':' + e(h.port) + '</code></p>'
      : field('主机名称', input('name', h?.name, 'required autocomplete="off"')) +
        '<div class="de-grid">' +
          field('所属环境', select('envId', options(envs), h?.envId || scope() || envs[0].id, 'required')) +
          field('主机类型', select('kind', [['vm', '虚拟机'], ['physical', '物理机']], h?.kind || 'vm')) +
        '</div>' +
        '<div class="de-grid">' +
          field('地址', input('address', h?.address, 'required spellcheck="false" autocomplete="off"')) +
          field('端口', input('port', h?.port ?? 22, 'type="number" min="1" max="65535" required')) +
        '</div>';
    const elevation = h?.elevation;
    const defaultCommand = user => 'su - ' + (user || 'root');
    const initialCommand = elevation?.command === defaultCommand(elevation?.user) ? '' : elevation?.command || '';
    const elevationFields =
      '<div class="de-section-head" data-elevation-toggle><label class="de-check-row"><input type="checkbox" name="useElevation"' + (elevation ? ' checked' : '') + '> 登录后切换用户</label></div>' +
      '<small class="de-note" data-elevation-binding hidden></small>' +
      '<div data-elevation-fields class="de-box" hidden><div class="de-grid">' +
        field('切换到的用户', input('elevationUser', elevation?.user || 'root', 'required autocomplete="off" spellcheck="false"')) +
        field('目标用户密码（可选）', input('elevationPassword', '', 'type="password" autocomplete="new-password"' + (elevation?.hasPassword ? ' placeholder="已保存"' : ''))) +
      '</div>' +
      (elevation?.hasPassword ? '<label class="de-check-row"><input type="checkbox" name="clearElevationPassword"> 清除已存的切换密码</label>' : '') +
      field('自定义切换命令（可选）', input('elevationCommand', initialCommand, 'spellcheck="false" autocomplete="off" class="de-mono"'), '可填写完整命令，例如 sudo su。切换在当前终端完成，留空使用默认命令。') +
      field('管理员命令行启动方式', select('elevationStartupMode', [['auto', '自动核验'], ['literal', '原样执行切换命令']], elevation?.startupMode || 'auto'),
        '自动核验会给支持的标准切换命令传入一次性初始化参数。仅放行固定参数的主机请选择「原样执行切换命令」。') +
      '<div class="de-grid">' +
        field('等待字符（可选）', input('elevationWaitFor', elevation?.waitFor || '', 'placeholder="例如 assword 或 密码：" maxlength="128" autocomplete="off" spellcheck="false"'), '收到这些字符时发送一次密码，区分大小写。留空手动输入。') +
        field('自动输入的密码', select('elevationPasswordSource', [['target', '目标用户密码'], ['login', '当前登录账号密码']], elevation?.passwordSource || 'target'),
          '目标用户优先使用上方保存的密码，也可沿用本机唯一同名账号的已存密码。') +
      '</div>' +
      '<small class="de-note" data-sudo-password hidden>如果 sudo 提示输入登录账号的密码，请选择「当前登录账号密码」。</small>' +
      '<small class="de-note" data-elevation-change hidden>更换目标用户或命令后，请重新填写切换密码，或在终端手动输入。</small></div>';

    const lead = details + terminalField + '<div class="de-section-head"><h3>登录账号</h3>' + (fromProvider ? '' : action('add-login', '添加账号', 'de-sm')) + '</div><div data-logins></div>' + elevationFields;
    const accounts = new Map();
    let seq = 0;

    const body = bindForm(fromProvider ? '主机登录设置' : h ? '编辑主机' : '新增主机', lead, fromProvider ? '保存登录设置' : '保存主机', async (v, form) => {
      const identities = [];
      let loginsChanged = false;
      let defaultIdentityId = '';
      for (const row of form.querySelectorAll('[data-login-row]')) {
        const { id, original } = accounts.get(row);
        const user = row.querySelector('[data-user]').value.trim();
        const authMode = row.querySelector('[data-mode]').value;
        const password = row.querySelector('[data-password]').value;
        const shared = row.querySelector('[data-credential]')?.value || '';
        if (!original && !user && !password && !shared) continue;
        if (!user) throw Error('请填写登录用户名。');
        const identity = { id, user, authMode };
        if (password || authMode !== (original?.authMode || 'shared')) loginsChanged = true;
        if (authMode === 'hostPassword') {
          if (!password && original?.authMode !== 'hostPassword') throw Error('请填写 ' + user + ' 的主机密码。');
          if (password) identity.password = password;
        } else {
          identity.credentialId = fromProvider ? '' : shared;
        }
        identities.push(identity);
        if (row.querySelector('[data-default]')?.checked) defaultIdentityId = id;
      }
      const record = fromProvider
        ? { id: h.id, ...(loginsChanged ? { identities } : {}) }
        : {
          ...(h ? { id: h.id } : {}),
          name: v.name.trim(),
          envId: v.envId,
          address: v.address.trim(),
          port: Number(v.port),
          kind: v.kind,
          identities,
          defaultIdentityId: defaultIdentityId || identities[0]?.id || ''
        };
      if (!fromProvider || v.terminalType !== choice) {
        record.terminalType = v.terminalType === 'source' ? null : v.terminalType;
      }
      if (v.useElevation) {
        const user = v.elevationUser.trim();
        const command = v.elevationCommand.trim();
        const waitFor = v.elevationWaitFor || '';
        const passwordSource = v.elevationPasswordSource || 'target';
        const startupMode = v.elevationStartupMode || 'auto';
        if (!elevation || user !== elevation.user || (command || defaultCommand(user)) !== elevation.command || v.elevationPassword || v.clearElevationPassword ||
          startupMode !== (elevation.startupMode || 'auto') || waitFor !== (elevation.waitFor || '') || (waitFor && passwordSource !== elevation.passwordSource)) {
          record.elevation = { user, command, waitFor, startupMode, ...(waitFor ? { passwordSource } : {}) };
          if (v.elevationPassword) record.elevation.password = v.elevationPassword;
          if (v.clearElevationPassword) record.elevation.clearPassword = true;
        }
      } else if (elevation && resolvedType(v.terminalType) !== 'vrp') {
        record.elevation = null;
      }
      await api('host.put', { host: record });
      form.querySelectorAll('input[type=password]').forEach(el => { el.value = ''; });
      await saved(fromProvider ? '主机登录设置已保存' : '主机已保存');
    }, true);

    const controls = body.querySelector('form').elements;
    const section = body.querySelector('[data-elevation-fields]');
    function syncElevation() {
      const vrp = resolvedType(controls.terminalType.value) === 'vrp';
      body.querySelector('[data-vrp-info]').hidden = !vrp;
      body.querySelector('[data-terminal-change]').hidden = !h || resolvedType(controls.terminalType.value) === initialType;
      const rebound = !!h && !fromProvider && (controls.address.value.trim() !== h.address || Number(controls.port.value) !== h.port || controls.envId.value !== h.envId);
      const restoreBash = initialType === 'vrp' && !vrp;
      const bindingNotice = body.querySelector('[data-elevation-binding]');
      bindingNotice.hidden = vrp || !(rebound || restoreBash);
      if (restoreBash) bindingNotice.textContent = '保存后可重新查看并编辑 Linux 用户切换配置。';
      else if (rebound) bindingNotice.textContent = elevation ? '保存新目标后会清除原切换设置，请在新目标上重新配置。' : '请先保存新的主机地址或环境，再配置切换用户。';
      body.querySelector('[data-elevation-toggle]').hidden = vrp || restoreBash;
      controls.useElevation.disabled = vrp || restoreBash || rebound;
      const enabled = controls.useElevation.checked && !controls.useElevation.disabled;
      const user = controls.elevationUser.value.trim();
      section.hidden = !enabled;
      for (const el of section.querySelectorAll('input,select')) el.disabled = !enabled;
      controls.elevationPasswordSource.disabled = !enabled || !controls.elevationWaitFor.value;
      if (!enabled || controls.clearElevationPassword?.checked) controls.elevationPassword.value = '';
      if (controls.clearElevationPassword?.checked) controls.elevationPassword.disabled = true;
      controls.elevationCommand.placeholder = defaultCommand(user);
      body.querySelector('[data-sudo-password]').hidden = !controls.elevationWaitFor.value || !/^(?:\/[^ ]*\/)?sudo(?:\s|$)/.test(controls.elevationCommand.value.trim());
      const changed = elevation && (user !== elevation.user || (controls.elevationCommand.value.trim() || defaultCommand(user)) !== elevation.command);
      body.querySelector('[data-elevation-change]').hidden = !changed || !elevation.hasPassword;
      controls.elevationPassword.placeholder = elevation?.hasPassword && !changed ? '已保存，留空保留' : '可在终端手动输入';
    }
    controls.terminalType.onchange = controls.useElevation.onchange = controls.elevationUser.oninput = controls.elevationCommand.oninput = controls.elevationWaitFor.oninput = syncElevation;
    if (controls.clearElevationPassword) controls.clearElevationPassword.onchange = syncElevation;
    if (h && !fromProvider) controls.address.oninput = controls.port.oninput = controls.envId.onchange = syncElevation;
    syncElevation();

    const group = body.querySelector('[data-logins]');
    function addLogin(login, makeDefault) {
      const ix = seq++;
      const id = login?.id || (!h && !ix ? 'default' : 'login-' + Array.from(crypto.getRandomValues(new Uint8Array(10)), v => v.toString(16).padStart(2, '0')).join(''));
      const mode = login ? (login.authMode || 'shared') : 'hostPassword';
      const row = document.createElement('div');
      row.className = 'de-box';
      row.dataset.loginRow = String(ix);
      accounts.set(row, { id, original: login });
      const choices = [['hostPassword', '本机专属密码'], ['shared', fromProvider ? '使用来源映射' : '共享凭据']];
      const selected = login?.authMode === 'hostPassword' ? '' : login?.credentialId || '';
      row.innerHTML =
        '<div class="de-grid">' +
          field('用户名', '<input data-user autocomplete="off" value="' + e(login?.user) + '"' + (fromProvider ? ' readonly' : '') + '>') +
          field('登录方式', '<select data-mode>' + choices.map(([v, t]) => opt(v, t, mode)).join('') + '</select>') +
        '</div>' +
        '<div data-private-field>' + field('本机密码', '<input data-password type="password" autocomplete="new-password"' +
          (login?.authMode === 'hostPassword' ? ' placeholder="已保存，留空沿用原密码"' : '') + '>') + '</div>' +
        (fromProvider ? '' : '<div data-shared-field>' + field('共享凭据', '<select data-credential>' + opt('', '暂不配置', selected) + options(creds).map(([v, t]) => opt(v, t, selected)).join('') + '</select>') + '</div>') +
        (fromProvider ? '' : '<div class="de-section-head"><label class="de-check-row"><input type="radio" name="defaultLogin" data-default value="' + ix + '"' + (makeDefault ? ' checked' : '') + '> 默认账号</label><button type="button" class="de-link de-destructive" data-del>移除</button></div>');
      const modeSelect = row.querySelector('[data-mode]');
      const pass = row.querySelector('[data-password]');
      const sharedEl = row.querySelector('[data-shared-field]');
      const showMode = () => {
        const privatePassword = modeSelect.value === 'hostPassword';
        row.querySelector('[data-private-field]').hidden = !privatePassword;
        pass.disabled = !privatePassword;
        if (!privatePassword) pass.value = '';
        if (sharedEl) { sharedEl.hidden = privatePassword; sharedEl.querySelector('select').disabled = privatePassword; }
      };
      modeSelect.onchange = showMode;
      showMode();
      group.append(row);
      const remove = row.querySelector('[data-del]');
      if (remove) {
        remove.onclick = () => {
          pass.value = '';
          accounts.delete(row);
          row.remove();
          if (!group.querySelector('[data-default]:checked')) {
            const first = group.querySelector('[data-default]');
            if (first) first.checked = true;
          }
        };
      }
    }
    existing.forEach((v, i) => addLogin(v, v.id === h.defaultIdentityId || (!h.defaultIdentityId && i === 0)));
    if (fromProvider && !existing.length) {
      group.textContent = '来源尚未提供登录账号。请先在来源插件中配置账号。';
    }
    if (!fromProvider) on(body, 'add-login', () => addLogin(null, !group.children.length));
    if (!h) addLogin(null, true);
  }

  function hostDetail(id) {
    const ds = data();
    const h = host(id);
    if (!h) { feedback('目标主机已不存在', true); return; }
    const st = hostStatusInfo(h, ds);
    const ready = hostReady(h, ds);
    const liveConns = arr(ds.connections).filter(c => c.hostId === id && c.state !== 'closed' && c.online !== false);
    const liveTerms = arr(ds.terminals).filter(t => t.hostId === id && !t.managedConnectionId && !t.shared && t.state !== 'closed' && t.online !== false && !t.closed);
    const grants = arr(ds.grants).filter(g => g.hostId === id);
    const mode = ds.nodeModes?.[id] || ds.modes?.[id] || 'ask';
    const ws = ds.workspaceBindings?.[h.envId] || [];

    const identitiesHtml = arr(h.identities).length
      ? '<ul class="de-list">' + arr(h.identities).map(i => {
        const authDesc = i.authMode === 'hostPassword' ? '本机专属密码' : (i.credentialId ? '共享凭据 · ' + label(ds.credentials, i.credentialId) : '未关联凭据');
        return '<li><div><strong>' + e(i.user) + '</strong>' + (i.id === h.defaultIdentityId ? ' · <span class="de-dim">默认</span>' : '') +
          '<small>' + e(authDesc) + '</small></div>' +
          (ready ? link('connect-id', i.id, '以此账号连接') : '') + '</li>';
      }).join('') + '</ul>'
      : '<p class="de-note">尚未配置登录账号。</p>';

    const body = dialog('主机详情 · ' + h.name,
      '<dl class="de-kv">' +
        '<dt>所属环境</dt><dd>' + e(label(ds.environments, h.envId)) + '</dd>' +
        '<dt>地址端口</dt><dd><code>' + e(h.address) + ':' + e(h.port) + '</code></dd>' +
        '<dt>类型与来源</dt><dd>' + e(h.kind === 'physical' ? '物理机' : '虚拟机') + ' · ' + e(!h.source || h.source === 'manual' ? '手工维护' : label(ds.providers, h.source)) + '</dd>' +
        '<dt>终端类型</dt><dd>' + terminalLabel(h.terminalType) + (h.sourceTerminalType ? ' · 本地指定' : '') +
          (h.terminalType === 'vrp' ? '<small class="de-note"> ' + vrpNotice + '</small>' : '') + '</dd>' +
        '<dt>连接状态</dt><dd><span class="' + st.cls + '">' + e(st.text) + '</span></dd>' +
        '<dt>主机指纹</dt><dd><code>' + e(h.hostKey || '尚未保存') + '</code></dd>' +
        '<dt>对话授权模式</dt><dd>' + e(modes[mode] || mode) + ' · 已授权 ' + e(grants.length) + ' 项 · 活跃连接 ' + e(liveConns.length + liveTerms.length) + ' 个</dd>' +
        (h.terminalType !== 'vrp' && h.elevation ? '<dt>切换身份配置</dt><dd><code>' + e(h.elevation.command || ('su - ' + h.elevation.user)) + '</code> → ' + e(h.elevation.user) + '</dd>' : '') +
        (ws.length ? '<dt>绑定工作区</dt><dd>' + e(ws.map(w => ws.some(other => other.id !== w.id && other.name === w.name)
          ? w.name + '（' + w.id + '）' : w.name).join('、')) + '</dd>' : '') +
      '</dl>' +
      '<hr class="de-sep"><h3>登录账号</h3>' + identitiesHtml +
      '<div class="de-form-foot">' +
        action('edit', h.source && h.source !== 'manual' ? '登录设置' : '编辑主机') +
        action('trust', '核对指纹') +
        action('access', '节点授权') +
        action('delete', '删除', 'de-danger') +
        (ready ? action('connect', '打开终端', 'de-primary') : '') +
      '</div>',
      true
    );
    on(body, 'edit', () => hostForm(h));
    on(body, 'trust', () => { closeDialog(); trust(h); });
    on(body, 'access', () => accessHost(h.id));
    on(body, 'delete', () => deleteAsset('host', h.id));
    on(body, 'connect', () => { closeDialog(); go('terminal', { initialHostId: h.id }); });
    rows(body, { 'connect-id': identityId => { closeDialog(); go('terminal', { initialHostId: h.id, initialIdentityId: identityId }); } });
  }

  async function trust(h) {
    if (!h) throw Error('环境资产中没有找到该主机。');
    const approved = await reviewHostKey(main, api, h, { signal: getViewSignal?.() });
    if (approved) { await refresh(); feedback('主机指纹已保存'); }
  }

  function inventoryIn() {
    let preview = '';
    const body = bindForm(
      '导入环境资产',
      '<div class="de-grid">' +
        field('格式', select('format', [['json', 'JSON（结构化清单）'], ['csv', 'CSV（逗号分隔表）']], 'json')) +
        field('读取本地文件', '<input type="file" data-picker accept=".csv,.json,application/json,text/csv">') +
      '</div>' +
      field('清单内容', textarea('text', '', 'rows="7" required spellcheck="false" class="de-mono"'), '可先导出清单作为模板。密码和授权不随清单迁移，主机指纹在首次登录时确认。') +
      '<div data-preview hidden></div>',
      '预览变更',
      async (v, form) => {
        const stamp = v.format + '\n' + v.text;
        if (preview !== stamp) {
          const result = await api('inventory.import', { format: v.format, text: v.text, preview: true });
          const box = form.querySelector('[data-preview]');
          box.hidden = false;
          const kindName = { host: '主机', environment: '环境' };
          const changeName = { created: '新增', updated: '更新', unchanged: '无变化', create: '新增', update: '更新', none: '无变化' };
          const changes = arr(result?.changes);
          box.innerHTML = '<h3>导入预览</h3><p>新增 ' + e(result?.created ?? 0) + ' · 更新 ' + e(result?.updated ?? 0) + ' · 无变化 ' + e(result?.unchanged ?? 0) + '</p>' +
            (changes.length ? table(['类型', '名称', '变更'], changes.slice(0, 60).map(row => [e(kindName[row.kind] || row.kind), e(row.name || row.id), e(changeName[row.action] || row.action)]), '') : '') +
            (changes.length > 60 ? '<p class="de-note">仅显示前 60 项；上方统计包含全部变更。</p>' : '') +
            arr(result?.warnings).map(w => '<p class="de-note">' + e(w) + '</p>').join('');
          preview = stamp;
          form.querySelector('[type=submit]').textContent = '确认导入';
          return;
        }
        await api('inventory.import', { format: v.format, text: v.text, preview: false });
        await saved('环境资产已导入');
      },
      true
    );
    const form = body.querySelector('form');
    const invalidate = () => { preview = ''; body.querySelector('[data-preview]').hidden = true; body.querySelector('[type=submit]').textContent = '预览变更'; };
    form.elements.text.oninput = invalidate;
    form.elements.format.onchange = invalidate;
    body.querySelector('[data-picker]').onchange = async ev => {
      try {
        const file = ev.target.files[0];
        if (!file) return;
        if (file.size > 5 * 1024 * 1024) throw Error('清单超过 5 MiB，请分批导入');
        const content = await file.text();
        form.elements.text.value = content;
        form.elements.format.value = file.name.toLowerCase().endsWith('.csv') ? 'csv' : 'json';
        invalidate();
      } catch (ex) { report(ex); }
    };
  }

  function inventoryOut() {
    bindForm('导出环境资产', field('清单格式', select('format', [['json', 'JSON（结构化清单）'], ['csv', 'CSV（逗号分隔表）']], 'json')), '导出文件', async v => {
      const result = await api('inventory.export', { format: v.format });
      const text = typeof result === 'string' ? result : result?.text;
      if (typeof text !== 'string') throw Error('导出未返回可下载的清单');
      saveFile(text, 'dsh-inventory.' + v.format, v.format === 'csv' ? 'text/csv;charset=utf-8' : 'application/json');
      closeDialog();
    });
  }

  // Only explicit changes are submitted. Never replace an environment's full set.
  const pendingLinks = new Map();
  let writingLinks = false;
  let linkErrors = [];
  let unboundOnly = false;
  const linkKey = (envId, id) => JSON.stringify([envId, id]);
  const wsName = w => w.name === w.path ? w.path?.split(/[\\/]/).filter(Boolean).at(-1) || w.id : w.name || w.id;
  const wsPaths = w => Array.isArray(w.paths) ? w.paths : w.path ? [w.path] : [];
  const wsSnapshot = w => ({name:w.name, path:w.path, paths:wsPaths(w), available:w.available !== false});
  function wsLabel(w, number = w.id) {
    const paths = wsPaths(w);
    const id = wsName(w) === w.id ? '' : '<span class="de-ws-id" title="工作区编号 ' + e(w.id) + '">编号 <bdi>' + e(number) + '</bdi></span>';
    const directories = paths.map((path, index) => '<small>' +
      (paths.length === 1 ? '' : index === 0 ? '主目录　' : '附加目录　') + '<bdi>' + e(path) + '</bdi></small>').join('');
    return '<span class="de-ws-name"><strong><bdi>' + e(wsName(w)) + '</bdi></strong>' + id +
      (w.available === false ? '<small>已从宿主移除</small>' : directories) + '</span>';
  }

  async function describeLinks(envId) {
    const result = await api('workspace.describe', {envId});
    if (result?.envId !== envId || !Array.isArray(result.bound) || !Array.isArray(result.choices))
      throw Error('未取得当前环境的工作区绑定');
    return result;
  }

  function reviewLinks(discard = false) {
    if (writingLinks || !pendingLinks.size) return;
    const changes = Array.from(pendingLinks.values());
    const groups = new Map();
    for (const item of changes) {
      if (!groups.has(item.envId)) groups.set(item.envId, []);
      groups.get(item.envId).push(item);
    }
    let html = '<p>涉及 ' + groups.size + ' 个环境，共 ' + changes.length + ' 项变更。</p>';
    for (const [id, items] of groups) {
      html += '<h3>' + e(matches(data().environments, id)?.name || items[0].envName) + '</h3><ul class="de-list">' +
        items.map(item => '<li><span class="de-ws-tag '+(item.add?'de-ws-add':'de-ws-del')+'">' +
          (item.add?'绑定':'解除') + '</span>' + wsLabel(item.w) + '</li>').join('') + '</ul>';
    }
    const removing = changes.some(x => !x.add);
    if (!discard && removing) html += '<p class="de-error-text">解除后，对应工作区的对话将失去该环境的访问权限，相关对话连接会断开。其他绑定和环境资产保留。</p>';
    bindForm(discard ? '撤销所有未保存的修改？' : '核对绑定变更', html,
      discard ? '全部撤销' : removing ? '确认变更并解除绑定' : '确认绑定', async () => {
        if (writingLinks) return;
        closeDialog();
        linkErrors = [];
        if (discard) { pendingLinks.clear(); assets(); return; }
        writingLinks = true;
        let completed = 0;
        try {
          assets();
          for (const [envId, items] of groups) {
            let state;
            try { state = await describeLinks(envId); }
            catch (error) { linkErrors.push(items[0].envName + ' · ' + error.message); continue; }
            // Confirm additions before removals, and skip already-applied changes on retry.
            for (const item of items.sort((a,b) => Number(b.add)-Number(a.add))) {
              const workspaceId = item.w.id;
              try {
                const bound = matches(state.bound, workspaceId);
                if (Boolean(bound) !== item.add) {
                  const target = bound || matches(state.choices, workspaceId);
                  const expected = wsSnapshot(item.w);
                  if (!target || JSON.stringify(wsSnapshot(target)) !== JSON.stringify(expected))
                    throw Error('工作区已变化，请撤销该项后重新选择');
                  // Updated hosts recheck the reviewed snapshot at the point of mutation.
                  const args = {envId,workspaceId};
                  if (Array.isArray(item.w.paths)) args.expectedWorkspace = expected;
                  const next = await api(item.add?'workspace.bind':'workspace.unbind', args);
                  if (next?.envId !== envId || !Array.isArray(next.bound) || !Array.isArray(next.choices) ||
                      Boolean(matches(next.bound, workspaceId)) !== item.add) throw Error('保存结果未确认，请刷新后核对');
                  state = next;
                }
                pendingLinks.delete(linkKey(envId, workspaceId));
                completed++;
              } catch (error) {
                linkErrors.push(item.envName + ' / ' + wsName(item.w) + '（' + workspaceId + '） · ' + error.message);
              }
            }
          }
        } finally {
          writingLinks = false;
          try { await refresh(); } catch (error) {
            if (main.querySelector('.de-bind')) assets();
            report(error);
            return;
          }
          feedback('已确认 ' + completed + ' 项' + (pendingLinks.size ? '，还有 ' + pendingLinks.size + ' 项待核对' : '，绑定已更新'));
        }
      });
  }

  function environmentWorkspaces(panel, envs, currentEnv) {
    const ds = data();
    if (!envs.length) { panel.innerHTML = '<p class="de-note">请先新增环境，再为其绑定工作区。</p>'; return; }
    if (currentEnv) { envQuery = ''; unboundOnly = false; }
    const counts = new Map();
    for (const h of arr(ds.hosts)) counts.set(h.envId, (counts.get(h.envId)||0)+1);
    const summaries = new Map(envs.map(env => [env.id, arr(ds.workspaceBindings?.[env.id]).length]));
    let selected = currentEnv || matches(envs, workspaceEnvId) || envs[0];
    let serial = 0;
    panel.innerHTML = '<div class="de-bind">' +
      '<aside><div class="de-section-head"><strong>环境 · '+envs.length+'</strong>'+action('only', '仅看未绑定','de-sm')+'</div>' +
      '<input type="search" data-env-search aria-label="搜索环境" placeholder="搜索环境名称" value="'+e(envQuery)+'">' +
      '<div data-env-list></div></aside><section data-ws-box></section>' +
      '<footer><div data-summary aria-live="polite"></div>'+action('discard','撤销全部')+action('review','检查并保存','de-primary')+'</footer></div>';
    const find = sel => panel.querySelector(sel);
    const list = find('[data-env-list]'), box = find('[data-ws-box]');
    const visible = () => envs.filter(v => (!unboundOnly || !summaries.get(v.id)) && v.name.toLowerCase().includes(envQuery.trim().toLowerCase()));
    function left() {
      find('[data-action=only]').textContent = unboundOnly ? '显示全部' : '仅看未绑定';
      list.innerHTML = visible().map(env => '<button type="button" class="de-ws-env" data-key="'+e(env.id)+'" aria-pressed="'+(selected?.id===env.id)+'">' +
        '<svg width="18" height="18" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><rect x="2" y="3" width="16" height="6" rx="2"/><rect x="2" y="11" width="16" height="6" rx="2"/><path d="M5 6h2m-2 8h2"/></svg><span>'+e(env.name)+'<small>' +
        (counts.get(env.id)||0)+' 台主机 · '+(!ds.workspaceAvailable?'宿主未连接':summaries.get(env.id)?'已绑定 '+summaries.get(env.id)+' 个':'未绑定')+'</small></span>' +
        (Array.from(pendingLinks.values()).some(d=>d.envId===env.id)?'<b title="待提交">●</b>':'')+'</button>').join('') || '<p class="de-note">没有匹配的环境</p>';
      for (const b of list.querySelectorAll('button')) b.onclick = () => {
        const env = matches(envs,b.dataset.key);
        if (currentEnv && env.id !== currentEnv.id) { workspaceEnvId = env.id; setScope(env.id); return; }
        load(env);
      };
    }
    function footer() {
      if (!pendingLinks.size) {
        linkErrors = [];
        panel.querySelector('[data-link-error]')?.remove();
      }
      const items = Array.from(pendingLinks.values()), adds = items.filter(d=>d.add).length;
      find('[data-summary]').innerHTML = writingLinks ? '正在逐项保存…' : items.length ?
        new Set(items.map(d=>d.envId)).size+' 个环境　<span class="de-ws-tag de-ws-add">新增 '+adds+'</span> <span class="de-ws-tag de-ws-del">解除 '+(items.length-adds)+'</span>' :
        '切换环境会保留未保存的选择';
      for (const b of panel.querySelectorAll('footer button')) b.disabled = writingLinks || !items.length;
    }
    async function load(env) {
      const version = ++serial;
      selected = env;
      left();
      if (!env) { box.innerHTML = '<p class="de-note">请清除筛选或选择环境。</p>'; return; }
      workspaceEnvId = env.id;
      const providers = arr(ds.providers).filter(p=>arr(p.environmentIds).includes(env.id)).map(p=>p.name||p.id);
      box.innerHTML = '<div class="de-section-head"><h2>'+e(env.name)+'</h2><div class="de-actions">' +
        action('scope','查看主机','de-sm')+action('edit','改名','de-sm')+action('remove','删除','de-sm de-danger')+'</div></div>' +
        '<small>覆盖该环境全部 '+(counts.get(env.id)||0)+' 台主机'+(providers.length?' · 可用来源 '+e(providers.join('、')):'')+'</small>' +
        '<div data-bind-content></div><small>绑定按工作区编号生效。同名或共用目录的工作区需分别绑定。对话仍须遵循主机授权与命令审批规则。</small>';
      on(box,'scope',()=>{assetTab='hosts';setScope(env.id);});
      on(box,'edit',()=>environmentForm(env));
      on(box,'remove',()=>deleteAsset('environment',env.id));
      const body = find('[data-bind-content]');
      body.innerHTML = '<p class="de-note">'+(ds.workspaceAvailable?'正在读取工作区…':'请在已连接工作区的 DSH 中管理绑定。')+'</p>';
      if (!ds.workspaceAvailable || writingLinks) return;
      let state;
      try { state = await describeLinks(env.id); }
      catch (err) {
        body.innerHTML = '<p class="de-error-text">'+e(err.message)+'</p>'+action('retry','重试');
        on(body,'retry',()=>load(env)); return;
      }
      if (serial !== version || !main.contains(panel)) return;
      const bound = new Set(state.bound.map(w=>w.id));
      const all = [...state.bound,...state.choices.filter(w=>!bound.has(w.id))];
      // Keep labels unambiguous even when the search hides another matching prefix.
      const prefixes = new Map();
      for (const {id} of all) {
        const prefix = id.slice(0,8);
        prefixes.set(prefix, (prefixes.get(prefix) || 0) + 1);
      }
      summaries.set(env.id,bound.size);
      left();
      body.innerHTML = (state.migrationPending ? '<div class="de-ws-pending" role="status">无法确认旧绑定的工作区，未自动授权。请勾选正确的工作区，再点击「检查并保存」。</div>' : '') +
        '<div class="de-section-head"><div class="de-actions">'+
        ['全部 '+all.length,'已绑定 '+bound.size,'未绑定 '+(all.length-bound.size)].map((t,i)=>action('filter'+i,t,'de-sm')).join('')+
        '</div><input type="search" aria-label="搜索工作区名称、目录或编号" placeholder="搜索名称、目录或编号"></div><div class="de-bind-rows"></div>';
      const query = body.querySelector('input'), area = body.querySelector('.de-bind-rows');
      const searchable = text => text.toLowerCase().replaceAll('\\','/');
      let filter = 0;
      function render() {
        const q = searchable(query.value.trim());
        const shown = all.filter(w=>(!filter || (filter===1)===bound.has(w.id)) &&
          (!q || [w.name,w.id,...wsPaths(w)].some(v=>v && searchable(v).includes(q))));
        body.querySelectorAll('button').forEach((b,i)=>b.setAttribute('aria-pressed',String(filter===i)));
        area.innerHTML = shown.map(w=>{
          const change = pendingLinks.get(linkKey(env.id,w.id)), was = bound.has(w.id);
          const checked = change?.add ?? was;
          const prefix = w.id.slice(0,8);
          const number = w.id.length > 8 && prefixes.get(prefix) === 1 ? prefix+'…' : w.id;
          return '<label><input type="checkbox" '+(checked?'checked':'')+'><svg width="19" height="19" viewBox="0 0 22 22" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="M2 5h7l2 2h9v11H2zM2 10h18"/></svg>'+wsLabel(w,number)+
            '<span class="de-ws-tag '+(change?checked?'de-ws-add':'de-ws-del':was?'de-ok':'')+'">'+
            (change?checked?'待绑定':'待解除':was?'已绑定':'未绑定')+'</span></label>';
        }).join('') || '<p class="de-note">'+(all.length?'没有符合筛选条件的工作区。':'暂无工作区，请先在 DSH 中创建工作区。')+'</p>';
        area.querySelectorAll('input').forEach((input,i)=>input.onchange=()=>{
          const w=shown[i], key=linkKey(env.id,w.id);
          if (input.checked===bound.has(w.id)) pendingLinks.delete(key);
          else pendingLinks.set(key,{envId:env.id,envName:env.name,w,add:input.checked});
          const y=area.scrollTop;
          render(); area.scrollTop=y; area.querySelectorAll('input')[i]?.focus({preventScroll:true});
          left(); footer();
        });
      }
      query.oninput=render;
      body.querySelectorAll('button').forEach((b,i)=>b.onclick=()=>{filter=i;render();area.scrollTop=0;});
      render();
    }
    function filterEnvs() {
      const options=visible();
      if (currentEnv && options.includes(currentEnv) && !selected) { load(currentEnv); return; }
      if (options.includes(selected)) left();
      else load(currentEnv ? null : options[0]);
    }
    find('[data-env-search]').oninput=ev=>{envQuery=ev.target.value;filterEnvs();};
    on(panel,'only',()=>{unboundOnly=!unboundOnly;filterEnvs();});
    on(panel,'discard',()=>reviewLinks(true));
    on(panel,'review',()=>reviewLinks());
    if (linkErrors.length && pendingLinks.size) {
      const error=document.createElement('div');
      error.className='de-error-text'; error.setAttribute('role','alert');
      error.dataset.linkError=''; error.textContent=linkErrors.join('；'); panel.prepend(error);
    }
    footer();
    load(visible().includes(selected)?selected:visible()[0]);
    find('.de-bind').inert=writingLinks;
  }

  const importUI = {
    api, dialog, closeDialog, refresh, feedback, e, action, select, field, on,
    fromFile: inventoryIn,
    targets: () => arr(data().inventory?.targets)
  };

  // ==================== Page 1: 环境资产 (assets) ====================
  function assets() {
    clearCountdown();
    const ds = data();
    const envs = arr(ds.environments);
    const activeScope = scope();
    const currentEnv = activeScope ? matches(envs, activeScope) : null;
    const scopedHosts = arr(ds.hosts).filter(h => !activeScope || h.envId === activeScope);
    const readyCount = scopedHosts.filter(h => hostReady(h, ds) && h.hostKey).length;
    const attentionCount = scopedHosts.length - readyCount;
    const scopedHostIds = new Set(scopedHosts.map(h => h.id));
    const activeConnCount =
      arr(ds.connections).filter(c => scopedHostIds.has(c.hostId) && c.state !== 'closed' && c.online !== false).length +
      arr(ds.terminals).filter(t => scopedHostIds.has(t.hostId) && !t.managedConnectionId && !t.shared && t.state !== 'closed' && t.online !== false && !t.closed).length;

    const subtitle = currentEnv
      ? '当前浏览范围：' + currentEnv.name + ' · 共 ' + scopedHosts.length + ' 台主机'
      : '集中管理全部环境、主机资产、工作区绑定与来源同步。可通过顶部「浏览范围」切换单环境视角。';

    main.innerHTML = '<div class="de-container">' +
      head(currentEnv ? currentEnv.name : '环境资产', subtitle,
        action('env', '新增环境') +
        action('import', '导入资产') +
        action('host', '新增主机', 'de-primary')) +
      '<section class="de-metrics" aria-label="资产概览">' +
        '<div class="de-metric"><div class="de-metric-label">主机总数</div><div class="de-metric-value">' + scopedHosts.length + '</div><div class="de-metric-sub">' + e(currentEnv ? currentEnv.name : envs.length + ' 个环境') + '</div></div>' +
        '<div class="de-metric"><div class="de-metric-label">已核验可连</div><div class="de-metric-value de-ok">' + readyCount + '</div><div class="de-metric-sub">已保存指纹与登录凭据</div></div>' +
        '<div class="de-metric"><div class="de-metric-label">待核验 / 待配置</div><div class="de-metric-value' + (attentionCount ? ' de-warn' : '') + '">' + attentionCount + '</div><div class="de-metric-sub">首次指纹或缺少凭据</div></div>' +
        '<div class="de-metric"><div class="de-metric-label">活跃连接</div><div class="de-metric-value">' + activeConnCount + '</div><div class="de-metric-sub">对话共享与人工终端</div></div>' +
      '</section>' +
      navTabs([['hosts', '主机清单'], ['workspaces', '环境与工作区'], ['sources', '来源与导入']], assetTab) +
      '<div data-assets-panel></div></div>';

    main.querySelectorAll('[data-tab]').forEach(b => {
      b.onclick = () => { assetTab = b.dataset.tab; assets(); };
    });
    on(main, 'env', () => environmentForm());
    on(main, 'import', () => openSourceImport(importUI, { envId: activeScope }));
    on(main, 'host', () => hostForm());

    const panel = main.querySelector('[data-assets-panel]');

    if (assetTab === 'hosts') {
      panel.innerHTML =
        '<div class="de-filter">' +
          '<input data-search type="search" placeholder="搜索名称、地址、环境、来源或终端类型" aria-label="搜索主机" value="' + e(hostQuery) + '">' +
          select('stateFilter', [['all', '全部状态'], ['ready', '已核验可连'], ['attention', '待核验或配置'], ['manual', '仅手工维护'], ['provider', '仅来源导入']], hostStateFilter, 'aria-label="按状态筛选"') +
          (currentEnv ? action('env-edit', '改名此环境', 'de-sm') + action('env-delete', '删除此环境', 'de-danger de-sm') : '') +
        '</div>' +
        '<div data-host-table></div>' +
        '<details class="de-asset-tools"><summary>资产工具（文件导入导出、全局首次指纹策略）</summary><div class="de-actions">' +
          action('in', '从文件导入（JSON / CSV）', 'de-sm') +
          action('out', '导出资产文件', 'de-sm') +
          action('first-use-trust', '全局首次指纹：' + (ds.firstUseTrust ? '自动信任' : '人工核验'), 'de-sm') +
        '</div></details>';

      const fill = () => {
        const q = hostQuery.trim().toLowerCase();
        const list = scopedHosts.filter(h => {
          const st = hostStatusInfo(h, ds);
          if (hostStateFilter === 'ready' && st.key !== 'ready') return false;
          if (hostStateFilter === 'attention' && st.key === 'ready') return false;
          if (hostStateFilter === 'manual' && h.source && h.source !== 'manual') return false;
          if (hostStateFilter === 'provider' && (!h.source || h.source === 'manual')) return false;
          if (!q) return true;
          const hay = [h.name, h.address, String(h.port), terminalLabel(h.terminalType), h.terminalType === 'vrp' ? '交换机' : '', label(envs, h.envId), !h.source || h.source === 'manual' ? '手工维护' : label(ds.providers, h.source)].join(' ').toLowerCase();
          return hay.includes(q);
        });
        const part = panel.querySelector('[data-host-table]');
        part.innerHTML = table(
          ['主机', '地址端口', '所属环境', '类型', '登录状态', '操作'],
          list.map(h => {
            const ready = hostReady(h, ds);
            const st = hostStatusInfo(h, ds);
            const srcLabel = !h.source || h.source === 'manual' ? '手工维护' : label(ds.providers, h.source);
            return [
              '<strong>' + e(h.name) + '</strong><small>' + e(srcLabel) + ' · ' + e(arr(h.identities).length) + ' 个账号</small>',
              '<code>' + e(h.address) + ':' + e(h.port) + '</code>',
              e(label(envs, h.envId)),
              (h.kind === 'physical' ? '物理机' : '虚拟机') + '<small>' + terminalLabel(h.terminalType) + '</small>',
              '<span class="' + st.cls + '">' + e(st.text) + '</span>',
              '<div class="de-row-actions">' +
                (ready ? link('login', h.id, '连接') : '') +
                link('detail', h.id, '详情') +
                link('trust', h.id, '核对指纹') +
                link('access', h.id, '节点授权') +
                link('edit', h.id, h.source && h.source !== 'manual' ? '登录设置' : '编辑') +
                link('delete', h.id, '删除', 'de-destructive') +
              '</div>'
            ];
          }),
          scopedHosts.length ? '没有匹配筛选条件的主机。' : '当前范围尚无主机。点击右上角「新增主机」或「导入资产」开始配置。'
        );
        rows(part, {
          login: id => go('terminal', { initialHostId: id }),
          detail: id => hostDetail(id),
          edit: id => hostForm(host(id)),
          trust: id => trust(host(id)),
          access: id => accessHost(id),
          delete: id => deleteAsset('host', id)
        });
      };
      fill();
      panel.querySelector('[data-search]').oninput = ev => { hostQuery = ev.target.value; fill(); };
      panel.querySelector('[name=stateFilter]').onchange = ev => { hostStateFilter = ev.target.value; fill(); };
      on(panel, 'in', inventoryIn);
      on(panel, 'out', inventoryOut);
      if (currentEnv) {
        on(panel, 'env-edit', () => environmentForm(currentEnv));
        on(panel, 'env-delete', () => deleteAsset('environment', currentEnv.id));
      }
      on(panel, 'first-use-trust', () => {
        const enabled = !ds.firstUseTrust;
        confirm(
          '首次连接指纹策略',
          enabled
            ? '允许 AI 会话访问已登记节点时，自动记录尚未保存的首次服务器指纹。不额外弹出指纹确认；原节点授权仍生效。首次密钥没有独立验证，建议仅在可信网络中使用。后续指纹不一致必须人工核验。'
            : '恢复首次指纹人工核验。已经保存的指纹不变，后续仍严格核对。',
          enabled ? '启用首次自动信任' : '恢复人工核验',
          async () => { await api('host.key.firstUse', { enabled }); await saved('首次指纹策略已保存'); }
        );
      });
      return;
    }

    if (assetTab === 'workspaces') {
      main.querySelector('.de-metrics').hidden = true;
      environmentWorkspaces(panel, envs, currentEnv);
      return;
    }

    // assetTab === 'sources'
    const allTargets = arr(ds.inventory?.targets).filter(t => !activeScope || t.envId === activeScope);
    panel.innerHTML =
      '<div class="de-box">' +
        '<div class="de-section-head"><div><h2>来源与导入</h2><p class="de-note">重新导入和清空严格按（来源 × 环境）隔离，不影响手工登记主机或其他来源的节点。</p></div>' +
          action('providers-go', '管理插件接入', 'de-sm') +
        '</div>' +
        '<div data-src-table style="margin-top:12px"></div>' +
      '</div>';
    on(panel, 'providers-go', () => go('manage', { tab: 'providers' }));
    const srcPart = panel.querySelector('[data-src-table]');
    srcPart.innerHTML = table(
      ['来源插件', '目标环境', '本来源主机数', '环境版本', '接入状态', '操作'],
      allTargets.map(t => {
        const count = arr(ds.hosts).filter(h => h.envId === t.envId && h.source === t.source).length;
        const stText = !t.connected ? '来源离线' : !t.pull ? '由来源插件推送' : !t.mapped ? '未配置采集范围' : '支持重新导入';
        const stCls = !t.connected ? 'de-state-err' : !t.mapped ? 'de-state-warn' : 'de-state-ok';
        const rowKey = t.source + '\n' + t.envId;
        return [
          '<strong>' + e(t.sourceName) + '</strong>',
          e(t.envName || label(envs, t.envId)),
          '<span class="de-tabular">' + count + '</span>',
          '<code>' + e(t.version || '—') + '</code>',
          '<span class="' + stCls + '">' + e(stText) + '</span>',
          '<div class="de-row-actions">' +
            (t.connected && t.pull && t.mapped ? link('pull', rowKey, '预览并导入') : '') +
            link('history', rowKey, '导入记录') +
            link('clear', rowKey, '清空本来源', 'de-destructive') +
          '</div>'
        ];
      }),
      '当前范围暂无已授权写入的资产来源。可在「治理与配置 → 插件接入」中配置来源插件。'
    );
    const parseKey = k => { const i = k.indexOf('\n'); return [k.slice(0, i), k.slice(i + 1)]; };
    rows(srcPart, {
      pull: k => { const [source, envId] = parseKey(k); openSourceImport(importUI, { source, envId }); },
      clear: k => { const [source, envId] = parseKey(k); openSourceImport(importUI, { source, envId, mode: 'clear' }); },
      history: async k => {
        const [source, envId] = parseKey(k);
        const list = await api('import.history', { source, envId });
        if (!panel.isConnected) return;
        const statusMap = { preview: '待确认', committed: '已提交', failed: '失败', expired: '预览已过期', collecting: '正在采集', interrupted: '采集中断', cancelled: '已取消' };
        const body = dialog('导入记录 · ' + label(envs, envId), table(
          ['请求编号', '状态', '结果', '操作'],
          list.map(r => [
            '<code>' + e(r.requestId) + '</code>',
            e(statusMap[r.status] || r.status),
            e(r.message || (r.version != null ? '环境版本 ' + r.version : '—')),
            link('inspect', r.requestId, '查看或恢复')
          ]),
          '此来源在该环境暂无逐环境导入记录。'
        ), true);
        rows(body, { inspect: resume => openSourceImport(importUI, { source, envId, resume }) });
      }
    });
  }

  // ==================== Node Access Dialog ====================
  function accessHost(id) {
    const ds = data();
    const h = host(id);
    if (!h) throw Error('主机已不存在');
    const mode = ds.nodeModes?.[id] || ds.modes?.[id] || 'ask';
    const grants = arr(ds.grants).filter(g => g.hostId === id);
    const except = arr(ds.exceptions).filter(g => g.hostId === id);
    const pending = arr(ds.pending).filter(r => r.hostId === id);
    const online = g => arr(ds.connections).some(c => c.hostId === id && (c.chatId || c.chat) === (g.chatId || g.chat) && c.identityId === g.identityId && c.state !== 'closed' && c.online !== false);

    const scopeList = (items, key) => items.map((g, i) => {
      const hasScope = h.terminalType !== 'vrp' && key !== 'restore' && g.taskScope?.kind === 'configured-commands';
      const remembered = key !== 'restore' ? Number(g.approvedCommands || 0) : 0;
      const keyboard = h.terminalType !== 'vrp' && key !== 'restore' && keyboardAccessLabel(g.keyboardAccess);
      const scopeLabel = hasScope ? '按配置免审' + (g.taskScope.includeRoot ? '（含管理员）' : '') : keyboard ? '已接入节点' : '仅节点接入';
      const meta = [scopeLabel, keyboard, remembered ? '已记 ' + remembered + ' 条命令' : '', online(g) ? '在线' : '未连接'].filter(Boolean).join(' · ');
      return '<li><div><strong>' + e(chatName(g)) + '</strong><small>' + e(g.user || g.identityId) + ' · ' + (key === 'restore' ? '已撤销' : e(meta)) + '</small></div>' +
        '<div class="de-row-actions">' +
          (hasScope ? link('revokeScope', i, '撤销配置免审') : '') +
          (keyboard ? link('revokeKeyboard', i, resetKeyboardLabel(g.keyboardAccess)) : '') +
          (remembered ? link('revokeCommands', i, '撤销已记命令') : '') +
          (key === 'restore' && mode === 'deny' ? '' : link(key, i, key === 'restore' ? '恢复节点接入' : '撤销节点接入', key === 'restore' ? '' : 'de-destructive')) +
        '</div></li>';
    }).join('');

    const body = dialog('节点授权',
      '<p class="de-node-top"><strong>' + e(h.name) + '</strong> · ' + e(label(ds.environments, h.envId)) + ' · <code>' + e(h.address) + '</code></p>' +
      (h.terminalType === 'vrp' ? '<p class="de-note">华为 VRP · ' + vrpNotice + '</p>' : '') +
      '<h3>对话访问方式</h3><div class="de-rule">' +
        Object.entries(modes).map(([k, t]) => '<label class="de-mode"><input type="radio" name="mode" value="' + k + '"' + (mode === k ? ' checked' : '') + '><span><strong>' + t + '</strong><small>' + modesInfo[k] + '</small></span></label>').join('') +
      '</div><div data-change hidden><p class="de-note" data-impact></p>' + action('save', '确认更改', 'de-primary') + '</div><hr class="de-sep">' +
      '<h3>已授权会话 · ' + new Set(grants.map(g => g.chatId || g.chat)).size + '</h3>' +
      (grants.length ? '<ul class="de-list">' + scopeList(grants, 'revoke') + '</ul>' : '<p class="de-note">暂无已授权会话。</p>') +
      (pending.length ? '<h3>待处理申请</h3><ul class="de-list">' + pending.map(r => '<li><div><strong>' + e(chatName(r)) + '</strong><small>' + e(r.user || r.identityId) + '</small></div>' + link('decide', r.id, '处理') + '</li>').join('') + '</ul>' : '') +
      (except.length ? '<h3>已撤销</h3><ul class="de-list">' + scopeList(except, 'restore') + '</ul>' : ''),
      true
    );

    const chosen = () => body.querySelector('[name=mode]:checked').value;
    body.querySelectorAll('[name=mode]').forEach(r => {
      r.onchange = () => {
        body.querySelector('[data-change]').hidden = chosen() === mode;
        const copy = {
          all: '确认后，符合条件的现有及未来对话可自动使用此节点的默认账号。',
          deny: '确认后，该节点待处理申请失效，受管连接立即断开。',
          ask: '恢复逐会话授权。仅通过「全部授权」获得访问资格的会话，下次访问需要重新申请。'
        };
        body.querySelector('[data-impact]').textContent = copy[chosen()];
      };
    });
    on(body, 'save', async () => {
      await api('access.mode', { hostId: id, mode: chosen() });
      await refresh();
      accessHost(id);
      feedback('节点访问方式已更新');
    });
    const grantChange = (method, row) => {
      if (!row) throw Error('该授权已发生变化，请重新打开节点授权');
      const caption = { restore: '恢复节点接入', revoke: '撤销节点接入', revokeScope: '撤销配置免审', revokeCommands: '撤销已记命令', revokeKeyboard: resetKeyboardLabel(row.keyboardAccess) }[method];
      const impact = {
        restore: '该对话将重新获得此账号的接入权限。',
        revoke: '撤销此账号的接入、免审与已记命令授权，并断开连接。',
        revokeScope: '撤销该对话在此账号上的免审授权。节点接入许可继续有效。',
        revokeKeyboard: keyboardResetNote,
        revokeCommands: '撤销该对话在此账号上记住的单命令复用审批，后续再次执行需重新确认。'
      }[method];
      confirm(caption, chatName(row) + ' · ' + (row.user || row.identityId) + '@' + h.name + '。' + impact, caption, async () => {
        await api('access.' + method, targetBody(row));
        await refresh();
        accessHost(id);
        feedback('授权已更新');
      });
    };
    rows(body, {
      revoke: n => grantChange('revoke', grants[Number(n)]),
      revokeScope: n => grantChange('revokeScope', grants[Number(n)]),
      revokeKeyboard: n => grantChange('revokeKeyboard', grants[Number(n)]),
      revokeCommands: n => grantChange('revokeCommands', grants[Number(n)]),
      restore: n => grantChange('restore', except[Number(n)]),
      decide: key => requestForm(arr(ds.pending).find(r => r.id === key))
    });
  }

  // ==================== Approval Detail Renderer (shared by dialog & split-pane) ====================
  function showRequestAction(row) {
    const value = row.action;
    if (typeof value === 'string') return value;
    if (value?.command) return value.command;
    if (row.command) return row.command;
    return value?.kind === 'connect' ? '接入节点' : [value?.kind, value?.path].filter(Boolean).join(' ') || '接入节点';
  }

  function requestTitle(a) {
    if (a.kind === 'terminal_reply' && a.keyboard === true) return '向前台程序发送这组按键？';
    if (a.kind === 'terminal_reply') return '向当前程序发送这次应答？';
    if (a.kind === 'command_plan') return '允许执行此命令组？';
    if (a.kind === 'elevate' || a.kind === 'switch_root') return '允许在共享终端切换用户？';
    if (a.kind === 'run') return a.rawConfiguration ? '允许返回当前配置原文？' : '允许在共享终端执行？';
    return '允许对话接入节点？';
  }

  function mountRequestCard(container, req, { inDialog = false } = {}) {
    const ds = data();
    const h = host(req.hostId);
    const a = req.action || {};
    const switching = a.kind === 'elevate' || a.kind === 'switch_root';
    const plan = a.kind === 'command_plan';
    const inputKind = a.kind === 'terminal_reply';
    const isKeyboard = inputKind && a.keyboard === true;
    const canAllowKeyboard = isKeyboard && a.allowSessionKeyboard === true;
    const once = a.kind === 'run' || switching || inputKind;
    const proposal = req.scopeOffer || a.scopeOffer;
    const vrp = a.terminalType === 'vrp' || h?.terminalType === 'vrp';
    const raw = vrp && (a.rawConfiguration === true || req.rawConfiguration === true);
    const sensitive = raw || (vrp && (a.redacted === true || req.redacted === true));
    const canRemember = !sensitive && a.kind === 'run' && (req.allowSessionRemember === true || a.allowSessionRemember === true);
    const offer = !vrp && !isKeyboard && proposal?.kind === 'configured-commands' ? proposal : null;
    const needsRoot = switching || (a.expectedUser === 'root' && req.user !== 'root');
    const rootOption = !!(offer?.rootRevision && offer.rootCommand);

    const details = [
      ['当前对话', chatName(req)],
      ['所属环境', label(ds.environments, h?.envId)],
      ['目标节点', (h?.name || req.hostId) + ' · ' + (h?.address || '')],
      ['登录账号', req.user || req.identityId]
    ];
    if (vrp) details.push(['终端类型', '华为 VRP']);
    if (vrp && a.view) details.push(['设备视图', a.view]);
    if (a.approvalReason) details.push(['强制审批原因', a.approvalReason]);
    if (a.riskReview) {
      const levelText = { low: '低风险', high: '存在风险', unknown: '无法确定' }[a.riskReview.level] || '无法确定';
      details.push(['AI 风险评估', levelText + ' · ' + a.riskReview.reason]);
    }
    if (req.startupNotice) details.push(['执行说明', req.startupNotice]);
    if (a.kind === 'connect' && req.grantAccounts) details.push(['可接入账号', req.grantAccounts.join('、') || '账号已变更，请重新申请']);
    if (plan) details.push(['执行账号', a.expectedUser]);
    if (isKeyboard) details.push(['当前账号', a.expectedUser], ['启动命令', a.command], ['前台程序', a.program || '已核验'], ['最近输出', a.prompt || '暂无可见输出']);
    else if (once) details.push(['当前账号', a.expectedUser || req.user || req.identityId], [switching ? '切换目标' : '执行账号', switching ? 'root' : a.expectedUser || req.user || req.identityId]);
    if (inputKind && !isKeyboard) details.push(['当前提示', a.prompt], ['拟发送应答', a.replyLabel]);
    if (offer) details.push(['免审规则文件', offer.configFile]);
    if (offer?.allCommands) details.push(['免审范围', offer.openAll ? '含 ALL：全部命令与应答（未排除项）' : '含 ALL：仅可静态核对的命令']);
    if (a.switchCommand) details.push(['前置切换命令', a.switchCommand]);
    if (req.expiresAt) details.push(['请求有效至', dateText(req.expiresAt) + '（剩余 ' + countdownText(req.expiresAt) + '）']);

    const scopeHint = offer?.openAll
      ? '当前文件包含不限参数的 ALL，覆盖全部未排除命令与应答。'
      : offer?.allCommands
        ? '当前文件包含 ALL，仅覆盖可静态核对的命令。'
        : '';

    const guidance = raw ? vrpRawNotice : sensitive ? vrpRedactionNotice + '请核对命令范围和影响，仅批准本次操作。' : isKeyboard ? keyboardNotice : offer
      ? '按配置授权后，本对话中匹配文件规则的命令免逐条审批。' + scopeHint + '黑白名单和强制审批规则仍生效，可在「治理与配置 → 命令策略」核对文件位置。'
      : canRemember
        ? vrp ? '选择「本会话允许此命令」后，仅能在此连接和用户视图中复用相同查询。接管或重连后需重新授权。' : '选择「本会话允许此命令」后，本对话在同一账号下再次执行完全相同的命令可直接复用此次审批结论。'
        : a.approvalReason
          ? '该命令命中强制人工审批规则，仅支持逐次放行，不可在本会话记住或复用历史结论。'
          : a.kind === 'connect'
            ? (vrp ? vrpNotice : '本次授权允许该对话连接并请求执行命令。')
            : '';

    container.innerHTML =
      (inDialog ? '' : '<div class="de-section-head"><h2>' + e(requestTitle(a)) + '</h2>' +
        (req.expiresAt ? '<span class="de-state-warn de-tabular" data-countdown="' + e(req.expiresAt) + '">剩余 ' + e(countdownText(req.expiresAt)) + '</span>' : '') + '</div>') +
      '<dl class="de-kv">' + details.map(([t, v]) => '<dt>' + e(t) + '</dt><dd>' + e(v) + '</dd>').join('') + '</dl>' +
      (plan ? '<ol aria-label="待授权的命令">' + arr(a.commands).map(command => '<li><pre class="de-code-block de-exact-command">' + e(command) + '</pre></li>').join('') + '</ol><p class="de-note">批准后 5 分钟内，本对话可在此终端按顺序各执行一次。</p>' : '') +
      (isKeyboard ? '<strong>拟发送按键</strong><pre class="de-code-block de-exact-command">' + e(a.replyLabel) + '</pre>'
        : once ? '<pre class="de-code-block de-exact-command">' + e(showRequestAction(req)) + '</pre>' : '') +
      (rootOption ? '<label class="de-mode"><input name="includeRoot" type="checkbox"><span>允许切换到管理员，并以该身份使用免审规则（' + e(offer.rootCommand) + '）</span></label>' : '') +
      (guidance ? '<p class="' + (raw ? 'de-state-warn' : 'de-note') + '">' + e(guidance) + '</p>' : '') +
      '<p class="de-error-text" role="alert" hidden></p>' +
      '<div class="de-form-foot">' +
        (inDialog ? action('later', '稍后处理') : '') +
        (isKeyboard ? action('denyKeyboard', '本连接禁止助手按键') : '') +
        action('no', isKeyboard ? '拒绝本次' : '拒绝', 'de-danger') +
        (canAllowKeyboard ? action('allowKeyboard', '本连接允许助手按键') : '') +
        action('yes', isKeyboard ? '仅发送本次按键' : inputKind ? '发送本次应答' : plan ? '允许此命令组' : switching ? '仅允许本次切换' : raw ? '仅本次返回原文' : once ? '仅允许本次执行' : offer ? '仅允许接入节点' : '允许此对话接入', (offer || canRemember) ? '' : 'de-primary') +
        (canRemember ? action('remember', '本会话允许此命令', offer ? '' : 'de-primary') : '') +
        (offer ? action('scope', '按配置免审', 'de-primary') : '') +
      '</div>';

    if (inDialog) on(container, 'later', closeDialog);
    const rootBox = container.querySelector('[name=includeRoot]');
    const scopeButton = container.querySelector('[data-action=scope]');
    const errBox = container.querySelector('[role=alert]');

    const updateScope = () => {
      if (!scopeButton) return;
      scopeButton.disabled = needsRoot && !rootBox?.checked;
      scopeButton.textContent = (a.kind === 'connect' ? '允许接入并按配置免审' : '按配置免审') + (rootBox?.checked ? '（含管理员）' : '');
    };
    if (rootBox) rootBox.onchange = updateScope;
    updateScope();

    const decide = async (allow, { scopeChoice = false, rememberCommand = false, keyboard } = {}) => {
      if (plan && allow && arr(a.commands).length < 2) throw Error('命令组不完整，请刷新页面。');
      const includeRoot = !!rootBox?.checked;
      const buttons = Array.from(container.querySelectorAll('button'));
      buttons.forEach(b => { b.disabled = true; });
      if (rootBox) rootBox.disabled = true;
      errBox.hidden = true;
      try {
        const decision = await api('access.decide', {
          id: req.id,
          allow,
          ...(plan && allow ? { reviewedPlan: true } : {}),
          ...(scopeChoice ? { scope: offer.kind, includeRoot } : {}),
          ...(keyboard ? { keyboard } : {}),
          ...(rememberCommand ? { rememberCommand: true } : {})
        });
        if (decision.status !== (allow ? 'approved' : 'rejected')) throw Error('这项请求已处理或失效，请刷新查看。');
        const msg = keyboard ? (allow ? '本连接已允许助手按键' : '本连接已禁止助手按键') : scopeChoice
          ? '已授权本对话按配置免审'
          : rememberCommand
            ? '已允许并记住本会话复用此命令'
            : allow
              ? (plan ? '已允许此命令组' : once ? '已允许本次操作' : '已允许对话接入')
              : '已拒绝此次请求';
        if (inDialog) await saved(msg);
        else { await refresh(); feedback(msg); }
      } catch (ex) {
        buttons.forEach(b => { b.disabled = false; });
        if (rootBox) rootBox.disabled = false;
        updateScope();
        errBox.hidden = false;
        errBox.textContent = ex?.message || String(ex);
      }
    };

    on(container, 'yes', () => decide(true));
    on(container, 'no', () => decide(false));
    if (isKeyboard) on(container, 'denyKeyboard', () => decide(false, { keyboard: 'deny' }));
    if (canAllowKeyboard) on(container, 'allowKeyboard', () => decide(true, { keyboard: 'session' }));
    if (canRemember) on(container, 'remember', () => decide(true, { rememberCommand: true }));
    if (scopeButton) on(container, 'scope', () => decide(true, { scopeChoice: true }));
  }

  function requestForm(req) {
    if (!req) { feedback('这项请求已处理或失效'); return; }
    const body = dialog(requestTitle(req.action || {}), '', true);
    mountRequestCard(body, req, { inDialog: true });
  }

  function publish(row) {
    bindForm(
      '发布文件',
      '<p>' + e(chatName(row)) + ' · ' + e(row.user || row.identityId) + '@' + e(host(row.hostId)?.name || row.hostId) + '</p>' +
        field('本地文件', '<input type="file" name="local" required accept=".txt,.log,.json,.csv">', '上传到此对话专用的交换目录。支持文本、日志、JSON 和 CSV，最大 8 MiB；仅可新建文件。'),
      '发布文件',
      async (_v, form) => {
        const file = form.elements.local.files?.[0];
        if (!file || file.size > 8 * 1024 * 1024 || !/[.](txt|log|json|csv)$/i.test(file.name)) {
          throw Error('请选择不超过 8 MiB 的 .txt、.log、.json 或 .csv 文件');
        }
        await api('exchange.publish', { ...targetBody(row), name: file.name, data: await readB64(file) });
        await saved('文件已发布到对话交换目录');
      }
    );
  }

  // ==================== Page 2: 授权中心 (approvals) ====================
  function approvals() {
    clearCountdown();
    const ds = data();
    const activeScope = scope();
    const inScope = hostId => !activeScope || host(hostId)?.envId === activeScope;
    const pendingList = arr(ds.pending).filter(r => inScope(r.hostId));
    const grantsList = arr(ds.grants).filter(g => inScope(g.hostId));
    const exceptionsList = arr(ds.exceptions).filter(g => inScope(g.hostId));
    const connectionsList = arr(ds.connections).filter(c => inScope(c.hostId));
    const resetKeyboard = g => {
      if (!g || !keyboardAccessLabel(g.keyboardAccess)) return;
      const caption = resetKeyboardLabel(g.keyboardAccess);
      confirm(caption, chatName(g) + ' · ' + (g.user || g.identityId) + '@' + (host(g.hostId)?.name || g.hostId) + '。' + keyboardResetNote, caption, async () => {
        await api('access.revokeKeyboard', targetBody(g));
        await saved('键盘权限已恢复为询问');
      });
    };
    const humansList = arr(ds.terminals).filter(t => !t.managedConnectionId && !t.shared && inScope(t.hostId));
    const liveConnCount = connectionsList.filter(c => c.state !== 'closed' && c.online !== false).length +
      humansList.filter(t => t.state !== 'closed' && t.online !== false && !t.closed).length;

    main.innerHTML = '<div class="de-container">' +
      head('授权中心', '统一审批对话接入与命令执行请求，查看生效许可与活跃会话连接。', action('refresh', '刷新')) +
      '<section class="de-metrics de-metrics-3" aria-label="授权概览">' +
        '<div class="de-metric"><div class="de-metric-label">待处理申请</div><div class="de-metric-value' + (pendingList.length ? ' de-warn' : '') + '">' + pendingList.length + '</div><div class="de-metric-sub">等待人工核对放行</div></div>' +
        '<div class="de-metric"><div class="de-metric-label">生效许可</div><div class="de-metric-value de-ok">' + grantsList.length + '</div><div class="de-metric-sub">已撤销例外 ' + exceptionsList.length + ' 项</div></div>' +
        '<div class="de-metric"><div class="de-metric-label">活跃会话连接</div><div class="de-metric-value">' + liveConnCount + '</div><div class="de-metric-sub">对话连接与人工终端</div></div>' +
      '</section>' +
      navTabs([
        ['pending', '待处理 (' + pendingList.length + ')'],
        ['grants', '生效许可 (' + grantsList.length + ')'],
        ['connections', '会话连接 (' + liveConnCount + ')']
      ], approvalTab) +
      '<div data-approval-panel></div></div>';

    on(main, 'refresh', refresh);
    main.querySelectorAll('[data-tab]').forEach(b => {
      b.onclick = () => { approvalTab = b.dataset.tab; approvals(); };
    });
    const panel = main.querySelector('[data-approval-panel]');

    if (approvalTab === 'pending') {
      if (!pendingList.length) {
        panel.innerHTML = '<div class="de-box de-empty"><strong>当前没有待处理的授权申请</strong><p>当对话请求接入节点、执行高风险命令或发送交互应答时，将实时出现在这里。</p></div>';
        return;
      }
      if (!pendingList.some(r => r.id === selectedPendingId)) selectedPendingId = pendingList[0].id;
      const selected = pendingList.find(r => r.id === selectedPendingId) || pendingList[0];

      panel.innerHTML =
        '<div class="de-approval-grid">' +
          '<div class="de-approval-list" role="listbox" aria-label="待审批队列">' +
            pendingList.map(r => {
              const h = host(r.hostId);
              const isSel = r.id === selected.id;
              return '<button type="button" class="de-approval-item' + (isSel ? ' de-selected' : '') + '" data-pick="' + e(r.id) + '" role="option" aria-selected="' + isSel + '">' +
                '<div class="de-approval-item-top"><span>' + e(chatName(r)) + '</span>' +
                  (r.expiresAt ? '<span class="de-state-warn de-tabular" data-countdown="' + e(r.expiresAt) + '">' + e(countdownText(r.expiresAt)) + '</span>' : '<span>' + e(dateText(r.createdAt)) + '</span>') +
                '</div>' +
                '<div class="de-approval-item-cmd">' + e(showRequestAction(r)) + '</div>' +
                '<div class="de-approval-item-meta">' + e(r.user || r.identityId) + '@' + e(h?.name || r.hostId) +
                  (r.action?.keyboard ? ' · 键盘输入' : '') +
                  (r.action?.approvalReason ? ' · 强制审批' : r.allowSessionRemember ? ' · 可本会话复用' : '') +
                '</div>' +
              '</button>';
            }).join('') +
          '</div>' +
          '<section class="de-approval-detail" data-detail></section>' +
        '</div>';

      panel.querySelectorAll('[data-pick]').forEach(b => {
        b.onclick = () => { selectedPendingId = b.dataset.pick; approvals(); };
      });
      mountRequestCard(panel.querySelector('[data-detail]'), selected, { inDialog: false });

      countdownTimer = setInterval(() => {
        if (!panel.isConnected) { clearCountdown(); return; }
        panel.querySelectorAll('[data-countdown]').forEach(node => {
          const ts = node.dataset.countdown;
          node.textContent = (node.closest('.de-approval-detail') ? '剩余 ' : '') + countdownText(ts);
        });
      }, 1000);
      getViewSignal?.()?.addEventListener('abort', clearCountdown, { once: true });
      return;
    }

    if (approvalTab === 'grants') {
      const online = g => arr(ds.connections).some(c => c.hostId === g.hostId && (c.chatId || c.chat) === (g.chatId || g.chat) && c.identityId === g.identityId && c.state !== 'closed' && c.online !== false);
      panel.innerHTML =
        '<div class="de-filter"><input data-grant-search type="search" placeholder="搜索对话、主机或登录账号" aria-label="搜索生效许可" value="' + e(grantQuery) + '"></div>' +
        '<div data-grants-table></div>' +
        (exceptionsList.length ? '<h3 style="margin-top:18px">已撤销访问例外</h3><div data-except-table></div>' : '');

      const fillGrants = () => {
        const q = grantQuery.trim().toLowerCase();
        const filtered = grantsList.filter(g => !q || (chatName(g) + ' ' + (host(g.hostId)?.name || g.hostId) + ' ' + (g.user || g.identityId)).toLowerCase().includes(q));
        const gt = panel.querySelector('[data-grants-table]');
        gt.innerHTML = table(
          ['对话', '节点与账号', '权限范围', '已记单命令', '状态', '操作'],
          filtered.map((g, i) => {
            const vrp = host(g.hostId)?.terminalType === 'vrp';
            const hasScope = !vrp && g.taskScope?.kind === 'configured-commands';
            const remembered = Number(g.approvedCommands || 0);
            const keyboard = !vrp && keyboardAccessLabel(g.keyboardAccess);
            const scopeText = hasScope ? '按配置免审' + (g.taskScope.includeRoot ? '（含管理员）' : '') : keyboard ? '已接入节点' : '仅节点接入';
            return [
              '<strong>' + e(chatName(g)) + '</strong>',
              e(g.user || g.identityId) + '@' + e(host(g.hostId)?.name || g.hostId),
              e(scopeText) + (keyboard ? '<br>' + e(keyboard) : ''),
              remembered ? '<span class="de-tabular">' + remembered + ' 条</span>' : '<span class="de-dim">0</span>',
              online(g) ? '<span class="de-state-ok">在线</span>' : '<span class="de-state-muted">离线</span>',
              '<div class="de-row-actions">' +
                (hasScope ? link('revokeScope', i, '撤销免审') : '') +
                (keyboard ? link('revokeKeyboard', i, resetKeyboardLabel(g.keyboardAccess)) : '') +
                (remembered ? link('revokeCommands', i, '撤销已记命令') : '') +
                link('node', g.hostId, '节点授权') +
                link('revoke', i, '撤销接入', 'de-destructive') +
              '</div>'
            ];
          }),
          grantsList.length ? '没有匹配的生效许可。' : '当前范围暂无生效的对话授权。'
        );
        rows(gt, {
          node: id => accessHost(id),
          revoke: n => {
            const g = filtered[Number(n)];
            if (!g) return;
            confirm('撤销节点接入', '撤销 ' + chatName(g) + ' 对 ' + (host(g.hostId)?.name || g.hostId) + ' 的全部接入与免审授权并断开连接？', '撤销接入', async () => {
              await api('access.revoke', targetBody(g));
              await saved('已撤销节点接入');
            });
          },
          revokeScope: n => {
            const g = filtered[Number(n)];
            if (!g) return;
            confirm('撤销配置免审', '撤销 ' + chatName(g) + ' 的按配置免审授权？节点接入许可仍保留。', '撤销免审', async () => {
              await api('access.revokeScope', targetBody(g));
              await saved('已撤销配置免审');
            });
          },
          revokeKeyboard: n => resetKeyboard(filtered[Number(n)]),
          revokeCommands: n => {
            const g = filtered[Number(n)];
            if (!g) return;
            confirm('撤销已记命令', '清除 ' + chatName(g) + ' 在该账号上记住的单命令复用审批？', '撤销已记命令', async () => {
              await api('access.revokeCommands', targetBody(g));
              await saved('已撤销已记命令');
            });
          }
        });

        const et = panel.querySelector('[data-except-table]');
        if (et) {
          et.innerHTML = table(
            ['对话', '节点与账号', '操作'],
            exceptionsList.map((g, i) => [
              e(chatName(g)),
              e(g.user || g.identityId) + '@' + e(host(g.hostId)?.name || g.hostId),
              link('restore', i, '恢复节点接入')
            ]),
            ''
          );
          rows(et, {
            restore: n => {
              const g = exceptionsList[Number(n)];
              if (!g) return;
              confirm('恢复节点接入', '恢复 ' + chatName(g) + ' 对 ' + (host(g.hostId)?.name || g.hostId) + ' 的接入权限？', '恢复接入', async () => {
                await api('access.restore', targetBody(g));
                await saved('已恢复节点接入');
              });
            }
          });
        }
      };
      fillGrants();
      panel.querySelector('[data-grant-search]').oninput = ev => { grantQuery = ev.target.value; fillGrants(); };
      return;
    }

    // approvalTab === 'connections'
    const stateName = c => c.online === false || c.state === 'closed'
      ? '已断开'
      : c.state === 'connecting'
        ? '连接中'
        : c.controlMode === 'manual'
          ? '人工接管'
          : c.awaitingInitialPrompt
            ? '等待登录提示符'
            : ({ editing: '输入未完成', busy: '执行中', private: '认证中', starting: '正在初始化' }[c.terminalState] || '已连接');

    panel.innerHTML =
      '<div class="de-section-head" style="margin-bottom:10px"><h2>对话共享连接</h2></div>' +
      '<div data-ai-conns></div>' +
      '<div class="de-section-head" style="margin:20px 0 10px"><h2>人工终端</h2>' + action('open-term', '打开远程终端', 'de-sm') + '</div>' +
      '<div data-human-terms></div>';

    on(panel, 'open-term', () => go('terminal'));

    const aiBox = panel.querySelector('[data-ai-conns]');
    const connectionGrants = connectionsList.map(c => grantsList.find(g =>
      (c.chatId || c.chat) === (g.chatId || g.chat) && c.hostId === g.hostId && c.identityId === g.identityId));
    aiBox.innerHTML = table(
      ['对话', '目标节点', '当前执行账号', '状态', '操作'],
      connectionsList.map((c, i) => {
        const id = c.connectionId || c.id;
        const connected = c.state !== 'closed' && c.state !== 'connecting' && c.online !== false;
        const vrp = c.terminalType === 'vrp' || host(c.hostId)?.terminalType === 'vrp';
        const access = connected && !vrp && connectionGrants[i]?.keyboardAccess;
        const keyboard = keyboardAccessLabel(access);
        return [
          '<strong>' + e(chatName(c)) + '</strong>',
          e(c.user || c.identityId) + '@' + e(host(c.hostId)?.name || c.hostName || c.hostId),
          '<code>' + e(c.effectiveUser || (vrp && c.user) || '待核验') + '</code>' +
            (vrp ? '<small>华为 VRP ' + e(c.view) + '</small>' : ''),
          '<span class="' + (connected ? 'de-state-ok' : 'de-state-muted') + '">' + e(stateName(c)) + '</span>' +
            (keyboard ? '<br>' + e(keyboard) : '') +
            (vrp && connected && ['password', 'confirm', 'incomplete_output'].includes(c.devicePrompt) ? '<small class="de-state-warn">等待人工处理</small>' : ''),
          '<div class="de-row-actions">' +
            (connected ? link('attach', id, '打开共享终端') : '') +
            (keyboard ? link('revokeKeyboard', i, resetKeyboardLabel(access)) : '') +
            link('node', i, '节点授权') +
            (connected && !vrp ? link('publish', i, '发布文件') : '') +
            (connected ? link('end', i, '断开', 'de-destructive') : '') +
          '</div>'
        ];
      }),
      '当前范围暂无对话共享连接。'
    );
    rows(aiBox, {
      attach: id => go('terminal', { sharedConnection: id }),
      node: n => accessHost(connectionsList[Number(n)].hostId),
      revokeKeyboard: n => resetKeyboard(connectionGrants[Number(n)]),
      publish: n => publish(connectionsList[Number(n)]),
      end: n => {
        const c = connectionsList[Number(n)];
        confirm('断开对话连接', chatName(c) + ' · ' + (c.user || c.identityId) + '@' + (host(c.hostId)?.name || c.hostId) + '。该对话仍保留访问授权。', '断开', async () => {
          await api('connection.release', { ...targetBody(c), id: c.id || c.connectionId });
          await saved('对话连接已断开');
        });
      }
    });

    const humanBox = panel.querySelector('[data-human-terms]');
    humanBox.innerHTML = table(
      ['主机', '登录账号', '当前账号', '状态', '建立时间', '操作'],
      humansList.map(t => {
        const ended = t.online === false || t.closed || t.state === 'closed';
        return [
          '<strong>' + e(host(t.hostId)?.name || t.hostName || t.hostId) + '</strong>' +
            (t.terminalType === 'vrp' ? '<small>华为 VRP ' + e(t.view) + '</small>' : ''),
          e(t.user || t.identityId),
          '<code>' + e(t.effectiveUser || '待核验') + '</code>',
          '<span class="' + (ended ? 'de-state-muted' : 'de-state-ok') + '">' + e(ended ? '已结束' : t.state === 'connecting' ? '连接中' : '已连接') + '</span>',
          '<span class="de-tabular">' + e(dateText(t.startedAt || t.createdAt)) + '</span>',
          ended ? '—' : '<div class="de-row-actions">' + link('attach', t.id, '打开') + link('end', t.id, '结束', 'de-destructive') + '</div>'
        ];
      }),
      '当前范围暂无人工终端。'
    );
    rows(humanBox, {
      attach: id => go('terminal', { initialSessionId: id }),
      end: id => confirm('结束人工终端', '将关闭此远程终端，正在该终端中运行的交互程序可能退出。', '结束终端', async () => {
        await api('terminal.close', { id });
        await saved('人工终端已结束');
      })
    });
  }

  // ==================== Page 3: 操作审计 (audit) ====================
  function vrpAuditNote(details) {
    if (details.terminalType !== 'vrp') return '';
    if (details.rawConfiguration) return (details.autoApprovedDisplay ? '普通 display 免审 · ' : '') + '当前配置原文（未脱敏）';
    if (details.redacted) return '敏感查询已脱敏';
    if (details.autoApprovedDiagnostic) return '普通诊断免审';
    return details.autoApprovedDisplay ? '普通 display 免审' : '';
  }

  function audit() {
    clearCountdown();
    const ds = data();
    const activeScope = scope();
    const list = arr(ds.audit);
    const labels = {
      'approval.requested': '发起授权申请', 'approval.approved': '批准申请', 'approval.denied': '拒绝申请',
      'approval.rejected': '拒绝申请', 'approval.expired': '申请过期', 'approval.cancelled': '申请已取消',
      'approval.consumed': '处理获准请求', 'grant.revoked': '撤销会话授权', 'grant.restored': '恢复会话授权',
      'scope.granted': '授予配置免审权限', 'scope.revoked': '撤销配置免审权限',
      'command-approval.granted': '授予单命令会话复用', 'command-approval.revoked': '撤销单命令会话复用',
      'node.policy': '变更节点策略', 'node.changed': '节点配置变化', 'node.removed': '节点移除', 'session.closed': '会话结束'
    };
    const actors = { system: '系统', user: '操作者', tool: '对话工具' };

    main.innerHTML = '<div class="de-container">' +
      head('操作审计', '记录环境变更、主机指纹核验、会话审批、免审授权与文件传输轨迹。', action('refresh', '刷新')) +
      '<div class="de-filter">' +
        '<input data-audit-search type="search" placeholder="搜索命令、主机、对话或操作类型" aria-label="搜索审计记录" value="' + e(auditQuery) + '">' +
        select('actorFilter', [['all', '全部操作者'], ['操作者', '操作者'], ['tool', '对话工具'], ['system', '系统']], auditActor, 'aria-label="按操作者筛选"') +
      '</div>' +
      '<div data-audit-table></div></div>';

    on(main, 'refresh', refresh);

    const fill = () => {
      const q = auditQuery.trim().toLowerCase();
      const filtered = list.filter(r => {
        const d = r.details || {};
        if (activeScope && d.hostId && host(d.hostId)?.envId !== activeScope) return false;
        if (activeScope && d.envId && d.envId !== activeScope) return false;
        if (auditActor !== 'all') {
          const normalized = r.actor === 'user' ? '操作者' : r.actor;
          if (normalized !== auditActor) return false;
        }
        const event = r.event || r.action;
        const info = [
          d.chatId && chatName(d),
          d.hostId && (host(d.hostId)?.name || d.hostId),
          d.user || d.identityId,
          d.effectiveUser && ('执行账号 ' + d.effectiveUser),
          d.mode && (modes[d.mode] || d.mode),
          d.command, d.path, d.scope,
          d.kind === 'configured-commands' ? '按配置免审' : d.kind === 'host-read' ? '旧版主机排查' : d.kind === 'network-read' ? '旧版网络排查' : '',
          vrpAuditNote(d),
          d.reusedApproval && '复用本会话人工审批',
          d.wholeCommand && (d.uncheckedCommand ? '免审 ALL 整行（未静态核对）' : '免审 ALL 整行'),
          d.includeRoot && '含管理员',
          d.source && (d.name || label(ds.providers, d.source)),
          d.status || d.result,
          d.previousFingerprint && ('原指纹 ' + d.previousFingerprint),
          d.fingerprint && ('指纹 ' + d.fingerprint),
          event === '修改首次指纹信任策略' && (d.enabled ? '启用' : '关闭'),
          d.level && ({ low: '低风险', high: '存在风险', unknown: '无法确定' }[d.level] || d.level),
          d.reason
        ].filter(Boolean).join(' · ');
        if (!q) return true;
        return ((labels[event] || event) + ' ' + info + ' ' + (actors[r.actor] || r.actor || '')).toLowerCase().includes(q);
      });

      main.querySelector('[data-audit-table]').innerHTML = table(
        ['时间', '操作者', '操作类型', '详情'],
        filtered.map(r => {
          const d = r.details || {};
          const event = r.event || r.action;
          const info = [
            d.chatId && chatName(d),
            d.hostId && (host(d.hostId)?.name || d.hostId),
            d.user || d.identityId,
            d.effectiveUser && ('执行账号 ' + d.effectiveUser),
            d.mode && (modes[d.mode] || d.mode),
            d.command, d.path, d.scope,
            d.kind === 'configured-commands' ? '按配置免审' : d.kind === 'host-read' ? '旧版主机排查' : d.kind === 'network-read' ? '旧版网络排查' : '',
            vrpAuditNote(d),
            d.reusedApproval && '复用本会话人工审批',
            d.wholeCommand && (d.uncheckedCommand ? '免审 ALL 整行（未静态核对）' : '免审 ALL 整行'),
            d.includeRoot && '含管理员',
            d.source && (d.name || label(ds.providers, d.source)),
            d.status || d.result,
            d.previousFingerprint && ('原指纹 ' + d.previousFingerprint),
            d.fingerprint && ('指纹 ' + d.fingerprint),
            event === '修改首次指纹信任策略' && (d.enabled ? '启用' : '关闭'),
            d.level && ({ low: '低风险', high: '存在风险', unknown: '无法确定' }[d.level] || d.level),
            d.reason
          ].filter(Boolean);
          return [
            '<span class="de-tabular">' + e(dateText(r.at || r.time)) + '</span>',
            e(actors[r.actor] || r.actor || '—'),
            '<strong>' + e(labels[event] || event) + '</strong>',
            e(info.join(' · ') || d.id || '—')
          ];
        }),
        list.length ? '没有匹配的审计记录。' : '暂无审计记录。'
      );
    };
    fill();
    main.querySelector('[data-audit-search]').oninput = ev => { auditQuery = ev.target.value; fill(); };
    main.querySelector('[name=actorFilter]').onchange = ev => { auditActor = ev.target.value; fill(); };
  }

  // ==================== Page 4: 治理与配置 (manage) ====================
  function shortcutsForm(item) {
    bindForm(
      item ? '编辑快捷命令' : '新增快捷命令',
      field('名称', input('name', item?.name, 'required')) +
        field('作用范围', select('scope', scopeOptions(), item?.scope || 'global')) +
        field('命令', input('command', item?.command, 'required spellcheck="false" class="de-mono"'), '快捷命令仍须满足目标主机的命令策略。'),
      '保存',
      async v => {
        await api('shortcut.put', { shortcut: { ...(item ? { id: item.id } : {}), name: v.name.trim(), command: v.command.trim(), scope: v.scope } });
        await saved('快捷命令已保存');
      }
    );
  }

  function providerForm(source) {
    const ds = data();
    const envs = arr(ds.environments);
    if (!envs.length) {
      const b = dialog('配置接入插件', '<p>先创建允许该插件写入的环境。</p><div class="de-form-foot">' + action('go', '创建环境', 'de-primary') + '</div>');
      on(b, 'go', () => { closeDialog(); go('assets'); });
      return;
    }
    const maps = Object.entries(source?.credentialMap || {});
    const discovered = arr(ds.inventory?.discovered).filter(p => !arr(ds.providers).some(v => v.id === p.id));
    const body = bindForm(
      '配置接入插件',
      (source ? '' : field('显示名称', input('name', '', 'maxlength="120" placeholder="默认使用来源标识"'))) +
        field('来源插件标识', input('id', source?.id, 'required spellcheck="false" autocomplete="off"' + (source ? ' readonly' : '')),
          discovered.length ? '从下方已连接的来源中选择，或填写稳定标识。' : '来源插件接入时使用的稳定标识。') +
        (source || !discovered.length ? '' : field('已连接的来源', select('discovered', [['', '请选择'], ...options(discovered)], ''))) +
        '<div class="de-fields-title">允许写入的环境</div><div class="de-actions">' +
        envs.map(h => '<label class="de-check-row"><input type="checkbox" name="env" value="' + e(h.id) + '"' + (source?.environmentIds?.includes(h.id) ? ' checked' : '') + '> ' + e(h.name) + '</label>').join('') +
        '</div>' +
        '<div class="de-section-head"><h3>凭据引用映射</h3>' + action('row', '添加映射', 'de-sm') + '</div><div data-mapping></div>' +
        '<p class="de-note">接入插件提交外部引用，由管理员关联对应凭据。主机指纹、会话授权和命令策略由管理员维护。</p>',
      '保存设置',
      async (v, form) => {
        const environmentIds = new FormData(form).getAll('env').map(String);
        if (!environmentIds.length) throw Error('请选择至少一个环境');
        const entries = Array.from(form.querySelectorAll('[data-alias-row]')).map(el => [el.querySelector('input').value.trim(), el.querySelector('select').value]);
        if (entries.some(([a, b]) => !a || !b) || new Set(entries.map(x => x[0])).size !== entries.length) throw Error('每个映射需要唯一别名并选择有效凭据');
        await api('provider.configure', {
          provider: { id: v.id.trim(), ...(!source && v.name.trim() ? { name: v.name.trim() } : {}), environmentIds, credentialMap: Object.fromEntries(entries) },
          expectedVersion: source?.configVersion ?? null
        });
        await saved('插件接入范围已保存');
      },
      true
    );
    const list = body.querySelector('[data-mapping]');
    function add(a = '', v = '') {
      const row = document.createElement('div');
      row.className = 'de-list-row';
      row.dataset.aliasRow = '';
      row.innerHTML = '<div class="de-grid" style="flex:1">' + field('外部引用', input('alias', a, 'required')) + field('本地凭据', select('ref', [['', '请选择'], ...options(ds.credentials)], v, 'required')) + '</div><button type="button" class="de-link de-destructive">移除</button>';
      list.append(row);
      row.querySelector('button').onclick = () => row.remove();
    }
    const picker = body.querySelector('[name=discovered]');
    if (picker) {
      picker.onchange = () => {
        const p = matches(discovered, picker.value);
        if (p) { body.querySelector('[name=id]').value = p.id; body.querySelector('[name=name]').value = p.name || p.id; }
      };
    }
    maps.forEach(([a, v]) => add(a, v));
    on(body, 'row', () => add());
  }

  function renderPolicySandboxResult(result) {
    const allowed = result.allowed;
    const forced = !!result.approval?.required;
    const settings = result.settings || {};
    const ex = result.exemption || {};
    if (result.terminalType === 'vrp') {
      const raw = result.rawConfiguration === true;
      const sensitive = result.redacted === true || result.category === 'sensitive' || (result.category === 'configuration' && !raw);
      const manual = forced || sensitive || (raw && result.approval?.autoApproveDisplay !== true);
      const automatic = result.approval?.autoApproveDiagnostic === true ? '普通诊断'
        : result.approval?.autoApproveDisplay === true ? '普通 display 查询' : '';
      const summary = !allowed ? '拒绝执行' : manual ? '每次需人工审批'
        : !automatic ? '可按查询策略申请'
        : result.approval.aiReviewEnabled ? '执行前进行独立风险评估，仅低风险免审。高风险或无法确定时需人工审批'
        : automatic + '在连接授权后默认免逐条审批';
      const reason = !allowed ? result.reason : forced ? result.approval.reason || result.reason
        : sensitive || !automatic ? result.reason : '';
      return '<p class="' + (!allowed ? 'de-state-err' : manual ? 'de-state-warn' : 'de-state-ok') + '">华为 VRP · ' + summary + '</p>' +
        (allowed && result.command ? '<strong>拟发送命令</strong><pre class="de-code-block de-exact-command">' + e(result.command) + '</pre>' : '') +
        (reason ? '<p>' + e(reason) + '</p>' : '') +
        (allowed && (raw || sensitive) ? '<p class="de-state-warn">' + (raw ? vrpRawOutput : vrpRedactionNotice) + '</p>' : '') +
        (allowed ? '<p class="de-note">执行前仍需核对会话授权和用户视图。设备是否支持该命令，以实际返回为准。</p>' : '');
    }

    const step1 = allowed
      ? { status: '通过', cls: 'de-state-ok', detail: '未命中黑名单，且满足各层已启用白名单。' }
      : { status: '拦截', cls: 'de-state-err', detail: result.reason || '命中禁止规则或不在白名单内。' };

    const step2 = !allowed
      ? { status: '已终止', cls: 'de-state-muted', detail: '前序步骤已拦截，不进入审批判定。' }
      : (forced || settings.forceAllApproval)
        ? { status: '强制人工审批', cls: 'de-state-warn', detail: result.approval?.reason || '全局已开启全量命令人工审批，禁止免审及会话复用。' }
        : { status: '通过', cls: 'de-state-ok', detail: '未命中强制人工审批规则。' };

    const step3 = !allowed || forced || settings.forceAllApproval
      ? { status: '不可复用', cls: 'de-state-muted', detail: !allowed ? '命令被拦截。' : '强制审批模式下不支持记住或复用历史结论。' }
      : ex.canRemember
        ? { status: '支持方案 A 复用', cls: 'de-state-ok', detail: '命中 ALL 排除项时，首次人工批准勾选「本会话允许此命令」，同会话同账号后续执行相同命令可直接复用。' }
        : { status: '按免审基线判定', cls: 'de-state-muted', detail: '普通规则由下一步免审基线决定。' };

    const step4 = !allowed || forced || settings.forceAllApproval
      ? { status: '跳过', cls: 'de-state-muted', detail: '由前序强制策略决定。' }
      : ex.matched
        ? { status: '命中免审', cls: 'de-state-ok', detail: ex.all ? (ex.openAll ? '命中免审黑名单模式（ALL），不在 ! 排除列表中。' : '命中 ALL（可静态核对命令）。') : '匹配免审批规则文件中的豁免条目。' }
        : ex.excluded
          ? { status: 'ALL 排除项（需首次审批）', cls: 'de-state-warn', detail: '当前处于 ALL 黑名单模式，但此命令被 ! 规则排除，需首次人工审批（支持本会话复用）。' }
          : { status: '未命中免审', cls: 'de-state-warn', detail: ex.status === 'active' ? '未在免审批规则文件中匹配，需人工确认。' : '免审批规则文件未生效或为空，需人工确认。' };

    let finalStatus = '需要人工审批';
    let finalCls = 'de-state-warn';
    let finalDetail = '将向所有者推送审批请求，等待人工确认。';
    if (!allowed) {
      finalStatus = '拒绝执行';
      finalCls = 'de-state-err';
      finalDetail = result.reason || '策略已拦截该命令。';
    } else if (forced || settings.forceAllApproval) {
      finalStatus = '强制人工审批';
      finalCls = 'de-state-warn';
      finalDetail = (settings.aiReviewEnabled ? '启用独立 AI 评估提供风险参考，但最终必须人工逐次批准。' : '每次执行均须人工批准。');
    } else if (ex.matched) {
      finalStatus = settings.aiReviewEnabled ? 'AI 风险评估后免审放行' : '免审直接放行';
      finalCls = 'de-state-ok';
      finalDetail = settings.aiReviewEnabled
        ? '在已获配置免审的对话中，由独立 AI 评估低风险后直接放行；存在风险或不确定时转人工确认。'
        : '在已获配置免审的对话中可直接执行，无需逐条审批。';
    } else if (ex.canRemember) {
      finalStatus = '首次人工审批（可本会话复用）';
      finalCls = 'de-state-warn';
      finalDetail = (settings.aiReviewEnabled ? '附带独立 AI 风险评估结论；' : '') + '首次批准并选择「本会话允许此命令」后，同会话再次执行直接放行。';
    }

    const steps = [
      ['1. 禁止规则与白名单', step1],
      ['2. 强制人工审批规则', step2],
      ['3. 本会话已记命令（方案 A）', step3],
      ['4. 免审基线（ALL / !排除）', step4],
      ['5. 独立 AI 评估与最终裁决', { status: finalStatus, cls: finalCls, detail: finalDetail }]
    ];

    return '<ol class="de-pipeline">' + steps.map(([title, info]) =>
      '<li class="de-pipe-step">' +
        '<div class="de-pipe-step-head"><span>' + e(title) + '</span><span class="' + info.cls + '">' + e(info.status) + '</span></div>' +
        '<div class="de-pipe-step-detail">' + e(info.detail) + '</div>' +
      '</li>'
    ).join('') + '</ol>';
  }

  function manage() {
    clearCountdown();
    const ds = data();
    const scopes = scopeOptions();
    if (!scopes.some(([id]) => id === policyScope)) policyScope = 'global';

    const topAction =
      manageTab === 'quick' ? action('new-shortcut', '新增快捷命令', 'de-primary')
        : manageTab === 'credentials' ? action('new-cred', '新增共享凭据', 'de-primary')
          : manageTab === 'providers' ? action('new-provider', '配置来源插件', 'de-primary')
            : '';

    main.innerHTML = '<div class="de-container">' +
      head('治理与配置', '管理分层命令策略、5 步评估沙箱、快捷命令、共享凭据与资产来源插件。', topAction) +
      navTabs([
        ['policy', '命令策略'],
        ['quick', '快捷命令'],
        ['credentials', '共享凭据'],
        ['providers', '插件接入']
      ], manageTab) +
      '<div data-manage-panel></div></div>';

    main.querySelectorAll('[data-tab]').forEach(b => {
      b.onclick = () => { manageTab = b.dataset.tab; manage(); };
    });
    const panel = main.querySelector('[data-manage-panel]');

    if (manageTab === 'policy') {
      const rule = ds.policies?.[policyScope] || {};
      const config = ds.approvalExemptions;
      const configStatus = { active: '已生效', empty: '无可用免审规则', missing: '文件缺失，配置免审已停用', invalid: '配置无效，配置免审已停用' };
      const defaultHostId = policyScope.startsWith('host:')
        ? policyScope.slice(5)
        : (arr(ds.hosts).find(h => !scope() || h.envId === scope())?.id || arr(ds.hosts)[0]?.id || '');

      panel.innerHTML =
        '<div class="de-sandbox-grid">' +
          '<div>' +
            '<form class="de-box" data-policy-form>' +
              '<div class="de-section-head" style="margin-bottom:12px"><h2>分层命令策略</h2></div>' +
              field('策略作用范围', select('scope', scopes, policyScope)) +
              '<div class="de-grid">' +
                field('黑名单（每行一条）', textarea('deny', arr(rule.deny).join('\n'), 'class="de-mono" rows="5" placeholder="例如 rm -rf /"')) +
                field('白名单（每行一条）', textarea('allow', arr(rule.allow).join('\n'), 'class="de-mono" rows="5" placeholder="留空则仅过滤黑名单"')) +
              '</div>' +
              '<label class="de-check-row"><input type="checkbox" name="allowEnabled" ' + (rule.allowEnabled ? 'checked' : '') + '> 启用此范围的白名单</label>' +
              field('强制人工审批规则（每行一条）', textarea('requireApproval', arr(rule.requireApproval).join('\n'), 'class="de-mono" rows="4" placeholder="例如 systemctl restart *"'),
                '规则逐层叠加。匹配任一范围或无法静态核对时强制人工逐次审批，禁止记住复用。填写大写 ALL 表示任意命令均强制人工审批。') +
              (policyScope === 'global'
                ? '<label class="de-check-row"><input type="checkbox" name="forceAllApproval" ' + (rule.forceAllApproval ? 'checked' : '') + '> 全量命令人工审批（覆盖所有免审与复用）</label>' +
                  '<label class="de-check-row"><input type="checkbox" name="aiReviewEnabled" ' + (rule.aiReviewEnabled ? 'checked' : '') + '> 启用独立 AI 风险评估（跟随当前会话模型）</label>' +
                  '<p class="de-note">独立 AI 评估不会扩大权限。启用后，华为 VRP 普通 display 查询和常规单目标诊断仅低风险免审，高风险或无法确定时需人工确认。Linux 可在免审规则文件中写入 ALL 启用全量评估。</p>'
                : '') +
              '<p class="de-note">命中任一范围的黑名单即拦截（大写 ALL 拦截全部）。已启用且非空的白名单须逐层满足。</p>' +
              '<p class="de-note">华为 VRP 普通 display 查询和常规单目标诊断（ping、tracert）在连接授权后默认免逐条审批。tracert 最大跳数超过 64 时需逐次人工审批。' + vrpConfigNotice + '要逐条审批某类命令，可在交换机主机的强制人工审批规则中填写 <code>display current-configuration</code>、<code>display *</code>、<code>ping</code> 或 <code>tracert</code>，每行一条。白名单仅决定允许执行的范围。</p>' +
              '<div class="de-form-foot"><button type="submit" class="de-btn de-primary">保存策略</button></div>' +
            '</form>' +
            (config
              ? '<section class="de-box" data-exempt-box>' +
                  '<div class="de-section-head"><h3>免审批规则文件（approval-exemptions.sudoers）</h3>' + action('refresh-exemptions', '刷新状态', 'de-sm') + '</div>' +
                  '<p><code data-path style="overflow-wrap:anywhere"></code></p>' +
                  '<p role="status" class="de-note" data-exempt-status></p>' +
                  '<p class="de-note">在宿主机编辑保存后下一次调用立即生效。写入 ALL 进入免审黑名单模式，用 !/绝对路径（含通配符）排除不支持免审的命令；被排除命令仅首次需人工审批并支持同会话复用。强制人工审批规则始终优先。</p>' +
                '</section>'
              : '') +
          '</div>' +
          '<section class="de-box" data-sandbox>' +
            '<h2>命令策略评估沙箱</h2>' +
            '<p class="de-note">使用已保存的策略推演审批结果，不向设备发送命令。华为 VRP 不使用 Linux 免审规则文件。</p>' +
            (arr(ds.hosts).length
              ? '<form data-check-form>' +
                  field('目标主机', select('host', arr(ds.hosts).map(h => [h.id, (h.name || h.address || h.id) + ' · ' + label(ds.environments, h.envId) + (h.terminalType === 'vrp' ? ' · 华为 VRP' : '')]), defaultHostId)) +
                  field('测试命令', input('command', '', 'required maxlength="2048" spellcheck="false" class="de-mono" placeholder="例如 df -h 或 systemctl restart nginx"')) +
                  '<button type="submit" class="de-btn de-primary" style="width:100%">运行策略推演</button>' +
                '</form><div data-sandbox-out></div>'
              : '<p class="de-note">请先添加至少一台主机后再使用策略评估沙箱。</p>') +
          '</section>' +
        '</div>';

      const form = panel.querySelector('[data-policy-form]');
      form.elements.scope.onchange = () => { policyScope = form.elements.scope.value; manage(); };
      form.onsubmit = async ev => {
        ev.preventDefault();
        const btn = form.querySelector('[type=submit]');
        btn.disabled = true;
        try {
          await api('policy.set', {
            scope: policyScope,
            rule: {
              deny: lines(form.elements.deny.value),
              allow: lines(form.elements.allow.value),
              allowEnabled: form.elements.allowEnabled.checked,
              requireApproval: lines(form.elements.requireApproval.value),
              ...(policyScope === 'global' ? {
                forceAllApproval: form.elements.forceAllApproval.checked,
                aiReviewEnabled: form.elements.aiReviewEnabled.checked
              } : {})
            }
          });
          await refresh();
          feedback('命令策略已保存');
        } catch (ex) { report(ex); }
        finally { btn.disabled = false; }
      };

      if (config) {
        const box = panel.querySelector('[data-exempt-box]');
        const showStatus = info => {
          box.querySelector('[data-path]').textContent = info.path;
          box.querySelector('[data-exempt-status]').textContent =
            (configStatus[info.status] || '状态未知') +
            (info.detail ? ' · ' + info.detail : '') +
            (info.all ? (info.openAll ? ' · 含 ALL：全部未排除命令免审（黑名单模式）' : ' · 含 ALL：仅可静态核对的命令免审') : '');
        };
        showStatus(config);
        on(box, 'refresh-exemptions', async () => {
          const snap = await api('snapshot', {});
          if (snap.approvalExemptions) showStatus(snap.approvalExemptions);
          feedback('免审规则文件状态已刷新');
        });
      }

      const checkForm = panel.querySelector('[data-check-form]');
      if (checkForm) {
        const out = panel.querySelector('[data-sandbox-out]');
        const target = checkForm.elements.host;
        const command = checkForm.elements.command;
        target.onchange = () => {
          out.textContent = '';
          command.placeholder = host(target.value)?.terminalType === 'vrp' ? '例如 display version | include VRP' : '例如 df -h 或 systemctl restart nginx';
        };
        target.onchange();
        command.oninput = () => { out.textContent = ''; };
        checkForm.onsubmit = async event => {
          event.preventDefault();
          const btn = checkForm.querySelector('button[type=submit]');
          const args = { hostId: target.value, command: command.value };
          const current = () => args.hostId === target.value && args.command === command.value;
          btn.disabled = true;
          try {
            const result = await api('policy.check', args);
            if (current()) out.innerHTML = renderPolicySandboxResult(result);
          } catch (error) {
            if (current()) out.innerHTML = '<p class="de-error-text" role="alert">' + e(error?.message || String(error)) + '</p>';
          } finally {
            btn.disabled = false;
          }
        };
      }
      return;
    }

    if (manageTab === 'quick') {
      on(main, 'new-shortcut', () => shortcutsForm());
      panel.innerHTML = table(
        ['名称', '命令', '作用范围', '操作'],
        arr(ds.shortcuts).map(s => [
          '<strong>' + e(s.name) + '</strong>',
          '<code>' + e(s.command) + '</code>',
          e(scopes.find(x => x[0] === s.scope)?.[1] || s.scope),
          link('edit', s.id, '编辑')
        ]),
        '暂无快捷命令。点击右上角「新增快捷命令」创建常用排查指令。'
      );
      rows(panel, { edit: id => shortcutsForm(matches(ds.shortcuts, id)) });
      return;
    }

    if (manageTab === 'credentials') {
      on(main, 'new-cred', () => credentialForm());
      const creds = arr(ds.credentials);
      const refHosts = credId => arr(ds.hosts).filter(h => arr(h.identities).some(i => i.credentialId === credId));
      const refProviders = credId => arr(ds.providers).filter(p => Object.values(p.credentialMap || {}).includes(credId));

      panel.innerHTML = table(
        ['凭据名称', '认证方式', '当前版本', '引用追踪', '操作'],
        creds.map(c => {
          const usedHosts = refHosts(c.id);
          const usedProviders = refProviders(c.id);
          const refSummary = usedHosts.length || usedProviders.length
            ? usedHosts.length + ' 台主机' + (usedProviders.length ? ' · ' + usedProviders.length + ' 个来源映射' : '')
            : '未被引用';
          const refNames = usedHosts.slice(0, 3).map(h => h.name).join('、') + (usedHosts.length > 3 ? ' 等' : '');
          return [
            '<strong>' + e(c.name) + '</strong>',
            c.type === 'password' ? '密码' : '私钥',
            '<span class="de-tabular">v' + e(c.revision ?? 1) + '</span>',
            '<span>' + e(refSummary) + '</span>' + (refNames ? '<small>' + e(refNames) + '</small>' : ''),
            link('edit', c.id, '轮换 / 更新')
          ];
        }),
        '暂无共享凭据。可在每台主机单独配置本机密码，或在此添加供多台主机复用的共享密钥/密码。'
      );
      rows(panel, { edit: id => credentialForm(matches(creds, id)) });
      return;
    }

    // manageTab === 'providers'
    on(main, 'new-provider', () => providerForm());
    const list = arr(ds.providers);
    panel.innerHTML = table(
      ['来源插件', '允许写入的环境', '凭据映射数', '旧协议修订', '操作'],
      list.map(s => [
        '<strong>' + e(s.name || s.id) + '</strong>' + (s.name && s.name !== s.id ? '<small>' + e(s.id) + '</small>' : ''),
        e(arr(s.environmentIds).map(k => label(ds.environments, k)).join('、') || '—'),
        '<span class="de-tabular">' + Object.keys(s.credentialMap || {}).length + '</span>',
        '<span class="de-tabular">' + e(s.revision ?? '—') + '</span>',
        '<div class="de-row-actions">' +
          link('config', s.id, '配置') +
          link('rename', s.id, '改名') +
          link('remove', s.id, '删除', 'de-destructive') +
        '</div>'
      ]),
      '暂无已配置的资产来源插件。点击右上角「配置来源插件」接入外部 CMDB 或云资源同步器。'
    );
    rows(panel, {
      config: id => providerForm(matches(list, id)),
      rename: id => {
        const source = matches(list, id);
        bindForm('修改来源名称', field('显示名称', input('name', source.name || id, 'required maxlength="120"'), '来源标识 ' + id + ' 用于绑定上游插件。'), '保存', async v => {
          await api('provider.rename', { id, name: v.name, expectedVersion: source.configVersion });
          await saved('来源名称已更新');
        });
      },
      remove: id => {
        const source = matches(list, id);
        confirm('删除来源插件接入', '删除「' + (source.name || id) + '」后将停止接收其资产同步。已导入的主机将转为手动维护，保留环境、登录设置和会话授权。', '删除接入', async () => {
          await api('provider.delete', { id, expectedVersion: source.configVersion });
          await saved('来源接入已删除');
        });
      }
    });
  }

  const pages = { assets, approvals, audit, manage };

  return {
    verifyHost: id => trust(host(id)),
    inspectHost: id => hostDetail(id),
    accessHost: id => accessHost(id),
    reviewApproval: id => requestForm(arr(data().pending).find(r => r.id === id)),
    setTab(route, tab) {
      if (route === 'assets' && ['hosts', 'workspaces', 'sources'].includes(tab)) assetTab = tab;
      if (route === 'approvals' && ['pending', 'grants', 'connections'].includes(tab)) approvalTab = tab;
      if (route === 'manage' && ['policy', 'quick', 'credentials', 'providers'].includes(tab)) manageTab = tab;
    },
    render(route) {
      const render = pages[route];
      if (!render) throw Error('页面不存在');
      render();
    }
  };
}
