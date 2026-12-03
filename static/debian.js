(() => {
  'use strict';

  const TOKEN_KEY = 'gold-vm-manager-token';
  const POLL_MS = 3000;
  let lastData = null;
  let pollError = '';
  let busy = false;

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function currentToken() {
    try {
      return sessionStorage.getItem(TOKEN_KEY) || '';
    } catch (_) {
      return '';
    }
  }

  async function req(path, method = 'GET', body = undefined) {
    const token = currentToken();
    if (!token) throw new Error('尚未连接本机服务');
    const headers = { Authorization: `Bearer ${token}`, Accept: 'application/json' };
    const init = { method, headers, cache: 'no-store', credentials: 'same-origin', redirect: 'error' };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const resp = await fetch(path, init);
    const data = await resp.json();
    if (!resp.ok || data.ok !== true) {
      throw new Error(typeof data.error === 'string' ? data.error : `请求失败（HTTP ${resp.status}）`);
    }
    return data;
  }

  function showNotice(msg, isError = false) {
    const region = document.getElementById('toast-region');
    if (!region) return;
    const item = el('div', `toast${isError ? ' error' : ''}`, msg);
    region.append(item);
    while (region.children.length > 4) region.firstElementChild.remove();
    setTimeout(() => item.remove(), isError ? 9000 : 5000);
  }

  function pill(label, tone = 'warn') {
    const cls = tone === true || tone === 'ready' ? 'ready' : tone === 'err' ? 'err' : 'warn';
    const prefix = cls === 'ready' ? '✓' : cls === 'err' ? '!' : '•';
    return el('span', `debian-pill ${cls}`, `${prefix} ${label}`);
  }

  function btn(label, cls, handler, disabled = false) {
    const b = el('button', cls, label);
    b.type = 'button';
    b.disabled = disabled;
    b.addEventListener('click', handler);
    return b;
  }

  function openModal({ eyebrow, title, description, fields = [], submitLabel = '确认', danger = false, onSubmit }) {
    const dialog = el('dialog', 'modal share-modal');
    const form = el('form', '');
    form.noValidate = true;

    const head = el('div', 'modal-heading');
    const headLeft = el('div', '');
    if (eyebrow) headLeft.append(el('div', 'eyebrow', eyebrow));
    headLeft.append(el('h2', '', title));
    const closeBtn = el('button', 'icon-button', '×');
    closeBtn.type = 'button';
    closeBtn.setAttribute('aria-label', '关闭对话框');
    head.append(headLeft, closeBtn);
    form.append(head);

    if (description) {
      form.append(el('p', danger ? 'write-warning' : 'modal-description', description));
    }

    const inputs = {};
    for (const spec of fields) {
      const wrap = el('div', 'field');
      const label = el('label', '', spec.label);
      const input = el('input', '');
      input.type = spec.type || 'text';
      input.autocomplete = 'off';
      input.spellcheck = false;
      if (spec.placeholder) input.placeholder = spec.placeholder;
      if (spec.value !== undefined && spec.value !== null) input.value = String(spec.value);
      if (spec.min !== undefined) input.min = String(spec.min);
      if (spec.max !== undefined) input.max = String(spec.max);
      if (spec.required !== false) input.required = true;
      wrap.append(label, input);
      if (spec.hint) wrap.append(el('small', '', spec.hint));
      form.append(wrap);
      inputs[spec.name] = input;
    }

    const errorEl = el('p', 'form-error', '');
    errorEl.hidden = true;
    errorEl.setAttribute('role', 'alert');
    form.append(errorEl);

    const footer = el('div', 'modal-footer');
    const cancelBtn = el('button', 'button button-secondary', '取消');
    cancelBtn.type = 'button';
    const submitBtn = el('button', `button ${danger ? 'button-danger' : 'button-primary'}`, submitLabel);
    submitBtn.type = 'submit';
    footer.append(cancelBtn, submitBtn);
    form.append(footer);
    dialog.append(form);
    document.body.append(dialog);

    function close() {
      if (dialog.open) dialog.close();
      dialog.remove();
    }

    closeBtn.addEventListener('click', close);
    cancelBtn.addEventListener('click', close);
    dialog.addEventListener('cancel', (ev) => {
      ev.preventDefault();
      close();
    });

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      errorEl.hidden = true;
      const values = {};
      for (const [k, inp] of Object.entries(inputs)) {
        const raw = inp.value.trim();
        values[k] = inp.type === 'number' ? (raw === '' ? null : Number(raw)) : raw;
      }
      submitBtn.disabled = true;
      try {
        await onSubmit(values);
        close();
      } catch (err) {
        errorEl.textContent = err.message || '操作失败';
        errorEl.hidden = false;
        submitBtn.disabled = false;
      }
    });

    dialog.showModal();
  }

  function openBindVPNModal(vm) {
    const dialog = el('dialog', 'modal share-modal');
    const form = el('form', '');
    form.noValidate = true;

    const head = el('div', 'modal-heading');
    const headLeft = el('div', '');
    headLeft.append(el('div', 'eyebrow', 'ISOLATED VPN POLICY'), el('h2', '', `为「${vm.name}」绑定独立 VPN 节点`));
    const closeBtn = el('button', 'icon-button', '×');
    closeBtn.type = 'button';
    closeBtn.setAttribute('aria-label', '关闭对话框');
    head.append(headLeft, closeBtn);
    form.append(head);

    form.append(el('p', 'modal-description', '提交本机 Clash YAML 绝对路径，由 vpn_store 校验并原子保存 Mihomo 配置与固定端点；启动时由 DebianPacketPolicy 硬锁出口。'));

    const pathField = el('div', 'field');
    pathField.append(el('label', '', '本机 Clash YAML 绝对路径'));
    const pathInput = el('input', '');
    pathInput.placeholder = '/Users/.../node.yaml';
    pathInput.autocomplete = 'off';
    pathInput.spellcheck = false;
    pathField.append(pathInput, el('small', '', '文件仅在本地解析校验，不会上传或暴露凭据'));

    const resolveLabel = el('label', 'checkbox-label');
    const resolveInput = el('input', '');
    resolveInput.type = 'checkbox';
    resolveInput.checked = false;
    resolveLabel.append(resolveInput, el('span', '', '允许在本机进行一次性 DNS 解析，将节点域名固定为公网 IPv4（若节点已是 IP 可不勾选）'));

    const warnBox = el('div', 'write-warning');
    warnBox.hidden = true;
    const warnTitle = el('strong', '', '校验提示：以下配置已自动归一化为安全隔离策略');
    const warnList = el('ul', '');
    const normLabel = el('label', 'checkbox-label');
    const normInput = el('input', '');
    normInput.type = 'checkbox';
    normLabel.append(normInput, el('span', '', '我已知晓上述策略替换，确认绑定此节点配置'));
    warnBox.append(warnTitle, warnList, normLabel);

    const errorEl = el('p', 'form-error', '');
    errorEl.hidden = true;
    errorEl.setAttribute('role', 'alert');

    const footer = el('div', 'modal-footer');
    const cancelBtn = el('button', 'button button-secondary', '取消');
    cancelBtn.type = 'button';
    const submitBtn = el('button', 'button button-primary', '校验并绑定');
    submitBtn.type = 'submit';
    footer.append(cancelBtn, submitBtn);

    form.append(pathField, resolveLabel, warnBox, errorEl, footer);
    dialog.append(form);
    document.body.append(dialog);

    let pendingTicket = null;

    function close() {
      if (dialog.open) dialog.close();
      dialog.remove();
    }

    closeBtn.addEventListener('click', close);
    cancelBtn.addEventListener('click', close);
    pathInput.addEventListener('input', () => {
      pendingTicket = null;
      warnBox.hidden = true;
      normInput.checked = false;
    });
    resolveInput.addEventListener('change', () => {
      pendingTicket = null;
      warnBox.hidden = true;
      normInput.checked = false;
    });
    dialog.addEventListener('cancel', (ev) => {
      ev.preventDefault();
      close();
    });

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      errorEl.hidden = true;
      const p = pathInput.value.trim();
      if (!p) {
        errorEl.textContent = '请填写 Clash YAML 绝对路径';
        errorEl.hidden = false;
        return;
      }
      submitBtn.disabled = true;
      try {
        if (!pendingTicket) {
          const validated = await req('/api/preinstall/vpn/validate', 'POST', {
            submission: { input_mode: 'yaml_path', path: p },
            allow_resolve: Boolean(resolveInput.checked),
          });
          const warnings = validated.summary?.warnings || [];
          if (validated.summary?.normalization_required && warnings.length) {
            pendingTicket = validated.configuration_id;
            warnList.replaceChildren();
            for (const w of warnings) warnList.append(el('li', '', w));
            warnBox.hidden = false;
            submitBtn.textContent = '确认并绑定';
            submitBtn.disabled = false;
            return;
          }
          pendingTicket = validated.configuration_id;
        } else if (!normInput.checked) {
          errorEl.textContent = '请先勾选确认上方归一化策略替换提示';
          errorEl.hidden = false;
          submitBtn.disabled = false;
          return;
        }

        await req(`/api/debian/vms/${encodeURIComponent(vm.name)}/vpn`, 'POST', {
          vpn_configuration_id: pendingTicket,
        });
        showNotice(`已为「${vm.name}」原子绑定独立 VPN 节点并启用硬锁`);
        await refresh();
        close();
      } catch (err) {
        errorEl.textContent = err.message || '绑定 VPN 节点失败';
        errorEl.hidden = false;
        submitBtn.disabled = false;
      }
    });

    dialog.showModal();
  }

  function openSharesModal(vm) {
    const dialog = el('dialog', 'modal share-modal');
    const form = el('form', '');
    form.noValidate = true;

    const head = el('div', 'modal-heading');
    const headLeft = el('div', '');
    headLeft.append(el('div', 'eyebrow', 'VIRTIOFS SHARED DIRECTORIES'), el('h2', '', `「${vm.name}」共享目录`));
    const closeBtn = el('button', 'icon-button', '×');
    closeBtn.type = 'button';
    closeBtn.setAttribute('aria-label', '关闭对话框');
    head.append(headLeft, closeBtn);
    form.append(head);

    form.append(el('p', 'modal-description', '通过 VirtioFS 挂载到 Debian 客机 /mnt/shared/<名称>。不会创建或删除宿主机原目录；变更在下次启动时生效。若宿主机目录已移走，可直接移除失效条目。'));

    const draft = (Array.isArray(vm.shares) ? vm.shares : []).map((s) => ({
      id: s.id || undefined,
      name: s.name,
      path: s.path,
      read_only: Boolean(s.read_only),
      enabled: s.enabled !== false,
      invalid: Boolean(s.invalid),
      invalid_reason: s.invalid_reason || '',
    }));
    const originalRW = new Set(
      draft.filter((s) => s.enabled && !s.read_only && !s.invalid).map((s) => `${s.path}\0${s.name}`),
    );

    const listEl = el('div', 'debian-share-list');
    const writeWarn = el('div', 'write-warning');
    writeWarn.hidden = true;
    writeWarn.append(
      el('strong', '', '读写权限允许 Debian 客机修改或删除宿主机目录内的文件'),
      el('p', '', '请勿共享密钥目录、系统目录或虚拟机镜像目录。'),
    );
    const ackLabel = el('label', 'checkbox-label');
    const ackInput = el('input', '');
    ackInput.type = 'checkbox';
    ackLabel.append(ackInput, el('span', '', '我了解风险，明确允许客机写入新增的读写共享目录'));
    writeWarn.append(ackLabel);

    function needsWriteAck() {
      return draft.some((s) => s.enabled && !s.read_only && !originalRW.has(`${s.path}\0${s.name}`));
    }

    function renderDraft() {
      listEl.replaceChildren();
      if (!draft.length) {
        listEl.append(el('p', 'form-note', '当前未配置任何宿主共享目录（零共享默认最安全）。'));
      } else {
        draft.forEach((item, idx) => {
          const row = el('div', 'debian-share-row');
          const info = el('div', 'debian-share-info');
          const suffix = item.invalid ? '（宿主机路径已失效，请移除）' : (item.enabled ? '' : '（已停用）');
          info.append(
            el('strong', '', `${item.name} · ${item.read_only ? '只读' : '读写'}${suffix}`),
            el('span', 'debian-share-path', `${item.path} → /mnt/shared/${item.name}`),
          );
          const rowActions = el('div', 'debian-share-row-actions');
          if (!item.invalid) {
            rowActions.append(
              btn(item.read_only ? '改为读写' : '改为只读', 'button button-secondary', () => {
                item.read_only = !item.read_only;
                renderDraft();
              }),
              btn(item.enabled ? '停用' : '启用', 'button button-secondary', () => {
                item.enabled = !item.enabled;
                renderDraft();
              }),
            );
          }
          rowActions.append(
            btn('移除', 'button button-secondary', () => {
              draft.splice(idx, 1);
              renderDraft();
            }),
          );
          row.append(info, rowActions);
          listEl.append(row);
        });
      }
      const needAck = needsWriteAck();
      writeWarn.hidden = !needAck;
      if (!needAck) ackInput.checked = false;
    }

    const addSection = el('div', 'debian-share-add');
    const nameField = el('div', 'field');
    nameField.append(el('label', '', '新增共享名称'));
    const nameInput = el('input', '');
    nameInput.placeholder = '例如 project';
    nameInput.autocomplete = 'off';
    nameField.append(nameInput);

    const pathField = el('div', 'field');
    pathField.append(el('label', '', '宿主机绝对路径'));
    const pathInput = el('input', '');
    pathInput.placeholder = '/Users/你的用户名/Projects';
    pathInput.autocomplete = 'off';
    pathInput.spellcheck = false;
    pathField.append(pathInput);

    const modeField = el('div', 'field');
    modeField.append(el('label', '', '访问权限'));
    const modeSelect = el('select', '');
    const optRo = el('option', '', '只读 · 客机仅可查看');
    optRo.value = 'ro';
    const optRw = el('option', '', '读写 · 客机可修改宿主机文件');
    optRw.value = 'rw';
    modeSelect.append(optRo, optRw);
    modeField.append(modeSelect);

    const addError = el('p', 'form-error', '');
    addError.hidden = true;

    const addBtn = btn('添加到列表', 'button button-secondary', () => {
      addError.hidden = true;
      const n = nameInput.value.trim();
      const p = pathInput.value.trim();
      if (!n || !p) {
        addError.textContent = '请先填写共享名称和宿主机绝对路径';
        addError.hidden = false;
        return;
      }
      draft.push({ name: n, path: p, read_only: modeSelect.value !== 'rw', enabled: true, invalid: false });
      nameInput.value = '';
      pathInput.value = '';
      modeSelect.value = 'ro';
      renderDraft();
    });

    addSection.append(nameField, pathField, modeField, addError, addBtn);

    const errorEl = el('p', 'form-error', '');
    errorEl.hidden = true;
    errorEl.setAttribute('role', 'alert');

    const footer = el('div', 'modal-footer');
    const cancelBtn = el('button', 'button button-secondary', '取消');
    cancelBtn.type = 'button';
    const saveBtn = el('button', 'button button-primary', '保存共享配置');
    saveBtn.type = 'submit';
    footer.append(cancelBtn, saveBtn);

    form.append(listEl, addSection, writeWarn, errorEl, footer);
    dialog.append(form);
    document.body.append(dialog);
    renderDraft();

    function close() {
      if (dialog.open) dialog.close();
      dialog.remove();
    }

    closeBtn.addEventListener('click', close);
    cancelBtn.addEventListener('click', close);
    dialog.addEventListener('cancel', (ev) => {
      ev.preventDefault();
      close();
    });

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      errorEl.hidden = true;
      if (draft.some((s) => s.invalid)) {
        errorEl.textContent = '请先移除已失效的宿主机目录再保存';
        errorEl.hidden = false;
        return;
      }
      if (needsWriteAck() && !ackInput.checked) {
        errorEl.textContent = '请先勾选读写风险确认后再保存';
        errorEl.hidden = false;
        return;
      }
      saveBtn.disabled = true;
      try {
        const sharesPayload = draft.map((s) => {
          const item = { name: s.name, path: s.path, read_only: s.read_only, enabled: s.enabled };
          if (s.id) item.id = s.id;
          return item;
        });
        const res = await req(`/api/debian/vms/${encodeURIComponent(vm.name)}/shares`, 'POST', {
          shares: sharesPayload,
          acknowledge_write: needsWriteAck() ? ackInput.checked : false,
        });
        showNotice(res.message || '已保存 Debian 共享目录配置');
        await refresh();
        close();
      } catch (err) {
        errorEl.textContent = err.message || '保存共享目录失败';
        errorEl.hidden = false;
        saveBtn.disabled = false;
      }
    });

    dialog.showModal();
  }

  async function refresh() {
    if (!currentToken()) return;
    try {
      lastData = await req('/api/debian/state');
      pollError = '';
      render();
    } catch (err) {
      pollError = err.message || '无法刷新 Debian 引擎状态';
      render();
    }
  }

  async function handlePrepareTools() {
    if (busy) return;
    busy = true;
    render();
    try {
      await req('/api/debian/golden/prepare', 'POST', {
        mode: 'ensure-tools',
        download_mihomo: true,
        download_gvproxy: true,
      });
      showNotice('已编译 GoldDebianVM、验签 Red Hat gvproxy 并校验 Linux ARM64 Mihomo');
      await refresh();
    } catch (err) {
      showNotice(err.message, true);
    } finally {
      busy = false;
      render();
    }
  }

  function handleBuildGolden() {
    openModal({
      eyebrow: 'ONE-CLICK DEBIAN SETUP',
      title: '一键初始化 Debian 13 环境',
      description: '自动编译原生引擎、验签 Red Hat gvproxy、下载校验 Mihomo 核心与官方 Debian 13 镜像，并在隔离环境中装好桌面、Chromium、Claude Desktop 与 CLI（首次约 4 分钟，以后新建 VM 仅需 0.01 秒）。',
      fields: [
        { name: 'disk_gib', label: '母镜像虚拟磁盘容量（GiB）', type: 'number', value: 16, min: 12, max: 64, hint: '默认 16 GiB（稀疏占用仅约 3–4 GiB）' },
        { name: 'proxy_port', label: '本机回环代理端口（可选，用于加速下载）', type: 'number', value: '', min: 1024, max: 65535, required: false, placeholder: '留空直连，或填如 7897', hint: '仅在初始化下载时使用；正式运行 VM 走每台独立的 Mihomo + 防泄漏硬锁' },
      ],
      submitLabel: '开始一键初始化',
      onSubmit: async (v) => {
        const body = { disk_gib: v.disk_gib || 16 };
        if (v.proxy_port !== null && !Number.isNaN(v.proxy_port)) {
          body.proxy_port = v.proxy_port;
        }
        await req('/api/debian/golden/build', 'POST', body);
        showNotice('已启动一键初始化 Debian 13 环境，下方将实时显示进度');
        await refresh();
      },
    });
  }

  function handleImportGolden() {
    openModal({
      eyebrow: 'DEBIAN 13 GOLDEN TEMPLATE',
      title: '导入 Debian 13 母镜像',
      description: '通过 APFS 写时复制（cp -c）发布新代际母镜像，不改动原文件；失败保留上一代完好模板。',
      fields: [
        { name: 'disk_path', label: '母镜像 disk.raw 绝对路径', placeholder: '/Users/.../golden-vm/disk.raw' },
        { name: 'efi_path', label: 'EFI 变量 efi-vars.bin 绝对路径', placeholder: '/Users/.../golden-vm/efi-vars.bin' },
      ],
      submitLabel: '导入母镜像',
      onSubmit: async (v) => {
        if (!v.disk_path || !v.efi_path) throw new Error('请填写 disk.raw 和 efi-vars.bin 的绝对路径');
        await req('/api/debian/golden/prepare', 'POST', { mode: 'import', disk_path: v.disk_path, efi_path: v.efi_path });
        showNotice('已通过 APFS 秒级写时复制发布新代际 Debian 13 母镜像');
        await refresh();
      },
    });
  }

  function handleCreateVM() {
    openModal({
      eyebrow: 'NATIVE APPLE VIRTUALIZATION',
      title: '新建 Debian 13 轻量虚拟机',
      description: '从当前母镜像代际通过 APFS 秒级克隆（零 Tart），含独立 MAC、回环 VNC 端口与独立虚拟磁盘。',
      fields: [
        { name: 'name', label: '虚拟机名称', placeholder: '例如 deb-work-1', hint: '支持字母、数字、中文、短横线或下划线' },
        { name: 'cpus', label: 'CPU（vCPU）', type: 'number', value: 4, min: 2, max: 16 },
        { name: 'memory_gib', label: '内存（GiB）', type: 'number', value: 4, min: 2, max: 64 },
      ],
      submitLabel: '秒级克隆创建',
      onSubmit: async (v) => {
        if (!v.name) throw new Error('请输入虚拟机名称');
        await req('/api/debian/vms/create', 'POST', { name: v.name, cpus: v.cpus, memory_gib: v.memory_gib });
        showNotice(`已秒级克隆新建 Debian VM「${v.name}」`);
        await refresh();
      },
    });
  }

  async function handleAction(vm, action, extra = {}) {
    busy = true;
    render();
    try {
      const res = await req(`/api/debian/vms/${encodeURIComponent(vm.name)}/action`, 'POST', { action, ...extra });
      showNotice(res.message || `已执行 ${action}`);
      await refresh();
    } catch (err) {
      showNotice(err.message, true);
    } finally {
      busy = false;
      render();
    }
  }

  function handleForceStop(vm) {
    openModal({
      eyebrow: 'PLEASE CONFIRM',
      title: `强制停止「${vm.name}」`,
      description: '强制停止可能导致虚拟机内未保存的数据丢失。建议优先使用「正常关机」。',
      submitLabel: '确认强制停止',
      danger: true,
      onSubmit: async () => {
        await handleAction(vm, 'force-stop', { confirm_name: vm.name });
      },
    });
  }

  function handleDelete(vm) {
    openModal({
      eyebrow: 'PERMANENT DELETE',
      title: `永久删除「${vm.name}」`,
      description: '不可撤销：将永久删除该 Debian 虚拟机的磁盘、EFI 状态与独立配置，不会删除宿主共享原目录。',
      submitLabel: '永久删除 VM',
      danger: true,
      onSubmit: async () => {
        await req(`/api/debian/vms/${encodeURIComponent(vm.name)}/delete`, 'POST', {
          confirm_name: vm.name,
          acknowledge_erase: true,
        });
        showNotice(`已永久删除 Debian VM「${vm.name}」`);
        await refresh();
      },
    });
  }

  function renderBuildBanner(section, build) {
    let banner = document.getElementById('debian-build-banner');
    if (!build || (!build.active && build.phase === 'completed')) {
      if (banner) banner.remove();
      return;
    }
    if (!banner) {
      banner = el('div', 'debian-build-banner');
      banner.id = 'debian-build-banner';
      const list = document.getElementById('debian-vm-list');
      section.insertBefore(banner, list);
    }
    const isErr = build.phase === 'failed' || build.phase === 'interrupted';
    banner.className = `debian-build-banner${isErr ? ' error' : ''}`;
    banner.replaceChildren();

    const head = el('div', 'debian-build-head');
    head.append(
      el('span', '', isErr ? 'Debian 13 母镜像构建未完成' : `正在构建 Debian 13 母镜像（${build.progress ?? 0}%）`),
      pill(build.phase || 'running', isErr ? 'err' : 'warn'),
    );
    const prog = el('progress', 'debian-progress');
    prog.max = 100;
    prog.value = Number(build.progress || 0);
    const msg = el('p', 'debian-build-msg', build.message || '');
    banner.append(head, prog, msg);
  }

  function stateChip(vm) {
    if (vm.state === 'running') return pill(vm.vnc_ready ? '运行中 · VNC 就绪' : '运行中 · 桌面启动中', 'ready');
    if (vm.state === 'starting') return pill('启动中', 'warn');
    if (vm.state === 'stopping') return pill('正在正常关机', 'warn');
    if (vm.state === 'unknown') return pill('状态异常 · 已锁定', 'err');
    return pill('已关机', 'warn');
  }

  function networkSummary(vm) {
    const rt = vm.network?.runtime_mode;
    if (rt === 'protected') return '本次运行：独立 VPN 硬锁';
    if (rt === 'offline') return '本次运行：纯离线沙箱（无外网）';
    return vm.vpn_configured ? '下次启动：独立 VPN 硬锁' : '下次启动：离线沙箱（未绑 VPN）';
  }

  function render() {
    const section = document.getElementById('debian-section');
    const bar = document.getElementById('debian-engine-bar');
    const list = document.getElementById('debian-vm-list');
    if (!section || !bar || !list) return;

    const wasMoreOpen = Boolean(bar.querySelector('.debian-more-menu')?.open);
    bar.replaceChildren();
    list.replaceChildren();

    const stale = Boolean(pollError);
    if (!lastData) {
      if (stale) bar.append(pill(`连接异常：${pollError}`, 'err'));
      return;
    }

    const eng = lastData.engine || {};
    const build = lastData.golden_build || null;
    const building = Boolean(build && build.active);

    const pills = el('div', 'debian-pills');
    pills.append(
      pill('零 Tart 原生 VZ', 'ready'),
      pill(eng.helper_ready ? 'GoldDebianVM 已就绪' : 'GoldDebianVM 待编译', eng.helper_ready),
      pill(eng.gvproxy_ready ? 'Red Hat gvproxy 已验签' : '缺少已验签 gvproxy', eng.gvproxy_ready),
      pill(eng.mihomo_ready ? `Mihomo ${eng.mihomo_version || ''}` : 'Mihomo 待校验', eng.mihomo_ready),
      pill(
        eng.golden_ready
          ? `母镜像就绪（${eng.template?.allocated_mib ?? '—'} MiB）`
          : 'Debian 13 母镜像未导入',
        eng.golden_ready,
      ),
    );
    if (stale) pills.append(pill(`状态同步中断：${pollError}`, 'err'));

    const actions = el('div', 'debian-actions-bar');
    if (!eng.golden_ready) {
      actions.append(
        btn('一键初始化 Debian 环境', 'button button-primary', handleBuildGolden, busy || building || stale),
      );
    } else {
      actions.append(
        btn('新建 Debian 虚拟机', 'button button-primary', handleCreateVM, busy || stale),
      );
    }

    const more = el('details', 'debian-more-menu');
    more.open = wasMoreOpen;
    more.append(el('summary', 'button button-secondary', '高级 ▾'));
    const morePanel = el('div', 'debian-more-panel');
    if (eng.golden_ready) {
      morePanel.append(
        btn('重新构建母镜像', 'button button-secondary', () => { more.open = false; handleBuildGolden(); }, busy || building || stale),
      );
    }
    morePanel.append(
      btn('导入现成母镜像', 'button button-secondary', () => { more.open = false; handleImportGolden(); }, busy || building || stale),
      btn('校验引擎与 Mihomo', 'button button-secondary', () => { more.open = false; handlePrepareTools(); }, busy || building || stale),
    );
    more.append(morePanel);
    actions.append(more);
    bar.append(pills, actions);

    renderBuildBanner(section, build);

    const vms = Array.isArray(lastData.vms) ? lastData.vms : [];
    if (!vms.length) {
      list.append(el('div', 'debian-empty', eng.golden_ready
        ? '点击上方「新建 Debian 虚拟机」即可 0.01 秒创建第一台独立小电脑；创建后这里会出现它的卡片，直接点 启动 / 打开桌面 / 正常关机 / 绑定独立 VPN / 共享目录。'
        : '首次使用请点击上方「一键初始化 Debian 环境」（全自动配齐引擎、Mihomo 与母镜像）；完成后新建虚拟机，卡片上就会直接出现 启动、关机、打开桌面 等操作按钮。'));
      return;
    }

    for (const vm of vms) {
      const card = el('article', 'debian-card');
      const head = el('div', 'debian-card-head');
      head.append(el('h3', 'debian-card-title', vm.name), stateChip(vm));

      const counters = vm.network?.packet_counters || {};
      const dropped = (counters['out.dropped'] || 0) + (counters['in.dropped'] || 0);
      const allowed = (counters['out.allowed'] || 0) + (counters['in.allowed'] || 0);
      const isActive = vm.state === 'running' || vm.state === 'starting' || vm.state === 'stopping';
      const meta = el('div', 'debian-meta');
      meta.append(
        el('span', '', `${vm.cpu} vCPU · ${vm.memory_gib} GiB RAM`),
        el('span', '', `磁盘实占 ${vm.allocated_mib} MiB / ${vm.disk_gib} GiB`),
        el('span', '', `VNC 127.0.0.1:${vm.vnc_port}`),
        el('span', '', networkSummary(vm)),
      );
      if (isActive) {
        meta.append(el('span', '', `防火墙：放行 ${allowed} / 拦截 ${dropped}`));
      }

      const shares = Array.isArray(vm.shares) ? vm.shares : [];
      const sharesPreview = el('div', 'debian-shares-preview');
      if (shares.length) {
        for (const s of shares) {
          if (s.invalid) {
            sharesPreview.append(el('span', 'debian-share-chip invalid', `⚠ ${s.name} (路径失效)`));
          } else {
            const modeLabel = s.read_only ? '只读' : '读写';
            const stateSuffix = s.enabled === false ? '·停用' : '';
            sharesPreview.append(
              el('span', `debian-share-chip${s.read_only ? '' : ' rw'}`, `📁 ${s.name} (${modeLabel}${stateSuffix})`),
            );
          }
        }
      }

      const row = el('div', 'debian-card-actions');
      const disabledCommon = busy || stale;
      if (vm.state === 'stopped') {
        row.append(
          btn(
            vm.vpn_configured ? '受保护启动' : '离线沙箱启动',
            'button button-primary',
            () => handleAction(vm, 'start', { network_mode: vm.vpn_configured ? 'protected' : 'offline' }),
            disabledCommon,
          ),
          btn('绑定独立 VPN', 'button button-secondary', () => openBindVPNModal(vm), disabledCommon),
          btn('共享目录', 'button button-secondary', () => openSharesModal(vm), disabledCommon),
          btn('删除', 'button button-secondary', () => handleDelete(vm), disabledCommon),
        );
      } else if (vm.state === 'unknown') {
        row.append(
          btn('共享目录', 'button button-secondary', () => openSharesModal(vm), disabledCommon),
        );
      } else {
        row.append(
          btn('打开桌面 (VNC)', 'button button-primary', () => handleAction(vm, 'open-vnc'), disabledCommon || vm.state !== 'running'),
          btn('复制 VNC 密码', 'button button-secondary', () => handleAction(vm, 'copy-vnc-password'), disabledCommon || vm.state !== 'running'),
          btn('共享目录', 'button button-secondary', () => openSharesModal(vm), disabledCommon),
          btn('正常关机', 'button button-secondary', () => handleAction(vm, 'shutdown'), disabledCommon || vm.state === 'starting'),
          btn('强制停止', 'button button-secondary', () => handleForceStop(vm), disabledCommon),
        );
      }

      card.append(head, meta);
      if (vm.last_error) card.append(el('p', 'debian-card-error', vm.last_error));
      if (shares.length) card.append(sharesPreview);
      card.append(row);
      list.append(card);
    }
  }

  window.addEventListener('DOMContentLoaded', () => {
    refresh();
    setInterval(refresh, POLL_MS);
  });
})();
