// Owner UI for one source and one environment per operation.
export function openSourceImport(ui, initial = {}) {
  const { api, dialog, closeDialog, refresh, feedback, e, action, select, field, on } = ui;
  const targets = ui.targets();
  let source = initial.source || '';
  let envId = initial.envId || '';
  let mode = initial.mode || 'replace';
  const fixedSource = !!source;
  const fixedEnv = !!envId;
  const candidates = () => targets.filter(t => (!fixedEnv || t.envId === initial.envId) && t.envId !== initial.previous);

  function choose() {
    const all = candidates();
    const sources = [...new Map(all.map(t => [t.source, t.sourceName])).entries()];
    if (!source && sources.length === 1) source = sources[0][0];
    const envs = all.filter(t => t.source === source);
    if (!envId && envs.length === 1 && !initial.previous) envId = envs[0].envId;
    const target = envs.find(t => t.envId === envId);
    const unavailable = !all.length
      ? '暂无可用来源，请在「治理与配置 → 插件接入」配置获准环境。'
      : !target
        ? '请选择来源插件和目标环境。'
        : mode === 'clear'
          ? '仅清理本地资产，云端资源保留。'
          : !target.connected
            ? '来源插件未连接。'
            : !target.pull
              ? '由来源插件主动推送，请到来源插件发起导入。'
              : !target.mapped
                ? '请先到来源插件为此环境配置采集范围。'
                : '将从来源插件读取该环境的当前清单，并在提交前展示差量预览。';

    const box = dialog(
      mode === 'clear' ? '清空本来源资产' : '从来源插件导入',
      field('来源插件', select('source', [['', '请选择来源'], ...sources], source, fixedSource ? 'disabled' : '')) +
        field('目标环境', select('envId', [['', '请选择环境'], ...envs.map(t => [t.envId, t.envName])], envId, fixedEnv || !source ? 'disabled' : '')) +
        (mode === 'clear' ? '' : field('导入方式', select('mode', [['replace', '完整替换（同步该来源在此环境的全部节点）'], ['append', '追加或更新（仅新增和更新，不移除缺失节点）']], mode))) +
        '<p class="de-note" data-hint>' + e(unavailable) + '</p>' +
        '<div class="de-form-foot">' +
          (!initial.source && !initial.mode ? action('file', '从文件导入') : '') +
          action('back', '关闭') +
          action('preview', '预览影响', 'de-primary') +
        '</div>'
    );
    box.querySelector('[name=source]').onchange = ev => { source = ev.target.value; if (!fixedEnv) envId = ''; choose(); };
    box.querySelector('[name=envId]').onchange = ev => { envId = ev.target.value; choose(); };
    const modeInput = box.querySelector('[name=mode]');
    if (modeInput) modeInput.onchange = ev => { mode = ev.target.value; choose(); };
    box.querySelector('[data-action=preview]').disabled = !target || (mode !== 'clear' && (!target.connected || !target.pull || !target.mapped));
    on(box, 'file', ui.fromFile);
    on(box, 'back', closeDialog);
    on(box, 'preview', () => start(target));
  }

  const isOpen = box => box.isConnected && box.closest('dialog')?.open;
  function summary(result) {
    return '新增 ' + result.created + ' 台 · 更新 ' + result.updated + ' 台 · 移除 ' + result.removed + ' 台 · 未变化 ' + result.unchanged + ' 台';
  }
  function statsStrip(result) {
    return '<div class="de-import-stats">' +
      '<div class="de-import-stat"><small>新增</small><strong class="de-state-ok">' + e(result.created ?? 0) + '</strong></div>' +
      '<div class="de-import-stat"><small>更新</small><strong>' + e(result.updated ?? 0) + '</strong></div>' +
      '<div class="de-import-stat"><small>移除</small><strong class="' + ((result.removed || 0) > 0 ? 'de-state-err' : '') + '">' + e(result.removed ?? 0) + '</strong></div>' +
      '<div class="de-import-stat"><small>未变化</small><strong class="de-state-muted">' + e(result.unchanged ?? 0) + '</strong></div>' +
    '</div>';
  }

  function watchClose(box, fn) {
    const dlg = box.closest('dialog');
    const handle = () => { if (!dlg.open) fn(); };
    dlg.addEventListener('close', handle, { once: true });
    return () => dlg.removeEventListener('close', handle);
  }

  async function start(target) {
    const requestId = crypto.randomUUID();
    const args = { source, envId, requestId };
    const box = dialog('正在准备预览', '<p role="status">正在采集 <strong>' + e(target.envName) + '</strong> · ' + e(target.sourceName) + ' 的清单…</p><div class="de-form-foot">' + action('cancel', '取消') + '</div>');
    const cancel = () => api('import.cancel', args).catch(() => {});
    const stop = watchClose(box, cancel);
    on(box, 'cancel', closeDialog);
    try {
      const current = mode === 'clear' ? (await api('import.targets', { source })).find(t => t.envId === envId) : target;
      if (!current) throw Error('目标环境已失效');
      if (!isOpen(box)) return;
      const result = mode === 'clear'
        ? await api('import.preview', { ...args, mode, base: current.base, hosts: [] })
        : await api('import.collect', { ...args, mode });
      if (isOpen(box)) show(target, result);
      else if (result.status === 'preview') await api('import.cancel', { ...args, ticket: result.ticket }).catch(() => {});
    } catch (err) {
      if (isOpen(box)) failed(target, args, err, false);
    } finally {
      stop();
    }
  }

  function failed(target, args, error, uncertain) {
    const details = error.inventoryError;
    const msg = uncertain ? '提交结果待核实，请查询原请求。' : error.message;
    const box = dialog(
      uncertain ? '核实提交结果' : '本环境导入未完成',
      '<p><strong>' + e(target.envName) + '</strong> · ' + e(target.sourceName) + '</p>' +
        '<p class="de-error-text" role="alert">' + e(msg) + '</p>' +
        (details ? '<p class="de-note">' + e(details.nextAction) + '</p>' : '') +
        '<p class="de-note de-mono">请求编号 ' + e(args.requestId) + '</p>' +
        '<div class="de-form-foot">' +
          action('next', '转到其他环境') +
          action('retry', uncertain ? '查询原请求' : '重新预览本环境', 'de-primary') +
        '</div>'
    );
    on(box, 'next', () => openSourceImport(ui, { source, previous: envId }));
    on(box, 'retry', async () => {
      if (!uncertain) {
        const fresh = (await api('import.targets', { source })).find(t => t.envId === envId);
        if (!fresh) throw Error('目标已失效，请重新选择');
        return start(fresh);
      }
      const r = await api('import.status', args);
      if (r.status === 'committed') return success(target, r);
      if (r.status === 'preview') return show(target, r);
      if (r.status === 'collecting') return feedback('仍在采集，请稍后再查');
      failed(target, args, Error(r.message || '原请求未提交或已关闭，请重新预览'), false);
    });
  }

  async function success(target, result) {
    await refresh();
    const box = dialog(
      '资产已更新',
      '<p><strong>' + e(target.envName) + '</strong> · ' + e(target.sourceName) + '</p>' +
        statsStrip(result) +
        '<p class="de-note">' + e(summary(result)) + '</p>' +
        '<div class="de-form-foot">' +
          action('close', '完成') +
          (ui.targets().some(t => t.source === source && t.envId !== envId) ? action('next', '继续导入其他环境', 'de-primary') : '') +
        '</div>'
    );
    on(box, 'close', closeDialog);
    on(box, 'next', () => openSourceImport(ui, { source, previous: envId }));
  }

  function show(target, result) {
    const args = { source, envId, requestId: result.requestId, ticket: result.ticket };
    const names = { create: '新增', update: '更新', unchanged: '未变化', remove: '移除' };
    const tone = { create: 'de-state-ok', update: '', remove: 'de-state-err', unchanged: 'de-state-muted' };
    const changes = (result.changes || []).filter(c => c.action !== 'unchanged');
    const diffRows = changes.slice(0, 60).map(c =>
      '<tr><td><span class="' + (tone[c.action] || '') + '">' + e(names[c.action] || c.action) + '</span></td>' +
      '<td><strong>' + e(c.name) + '</strong></td>' +
      '<td><code>' + e(c.address ? c.address + (c.port ? ':' + c.port : '') : '—') + '</code></td></tr>'
    ).join('');

    const box = dialog(
      '预览资产变更',
      '<p><strong>' + e(target.envName) + '</strong> · ' + e(target.sourceName) + '</p>' +
        statsStrip(result) +
        '<p class="de-note">范围外另有 ' + e(result.outside) + ' 台主机不受影响（含手工登记和其他来源节点）。' +
          (result.removed ? '移除的节点将断开连接并撤销原授权。' : '') + '</p>' +
        (target.legacy && result.mode === 'clear' ? '<p class="de-note">此来源使用旧推送协议。后续向此环境提交旧格式清单时，须先预览再以相同内容提交。</p>' : '') +
        (changes.length
          ? '<div class="de-table-wrap"><table class="de-table"><thead><tr><th>变更</th><th>主机名称</th><th>地址</th></tr></thead><tbody>' + diffRows + '</tbody></table></div>' +
            (changes.length > 60 ? '<p class="de-note">仅展示前 60 项变更，上方统计为完整数量。</p>' : '')
          : '<p class="de-note">本次同步无主机增删改。</p>') +
        '<div class="de-form-foot">' +
          action('cancel', '取消') +
          action('commit', result.mode === 'clear' ? '确认清空 ' + result.removed + ' 台' : '确认提交导入', result.mode === 'clear' ? 'de-danger' : 'de-primary') +
        '</div>',
      true
    );
    const stop = watchClose(box, () => api('import.cancel', args).catch(() => {}));
    on(box, 'cancel', closeDialog);
    on(box, 'commit', async () => {
      stop();
      box.querySelector('[data-action=commit]').disabled = true;
      box.querySelector('[data-action=cancel]').disabled = true;
      try {
        const r = await api('import.commit', args);
        if (isOpen(box)) await success(target, r);
      } catch (err) {
        if (isOpen(box)) failed(target, args, err, !err.inventoryError || err.inventoryError.writeState === 'unknown');
      }
    });
  }

  if (initial.resume) {
    const target = targets.find(t => t.source === source && t.envId === envId);
    if (!target) throw Error('目标环境已失效');
    return api('import.status', { source, envId, requestId: initial.resume }).then(r => {
      if (r.status === 'preview') return show(target, r);
      if (r.status === 'committed') return success(target, r);
      failed(target, { source, envId, requestId: initial.resume }, Error(r.message || '请核对该请求后重新采集'), r.status === 'collecting');
    });
  }
  choose();
}
