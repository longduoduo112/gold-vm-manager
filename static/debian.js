(() => {
  'use strict';

  const TOKEN_KEY = 'gold-vm-manager-token';
  const POLL_MS = 4000;
  let lastData = null;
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

  function pill(label, ok) {
    return el('span', `debian-pill ${ok ? 'ready' : 'warn'}`, `${ok ? '✓' : '•'} ${label}`);
  }

  function btn(label, cls, handler, disabled = false) {
    const b = el('button', cls, label);
    b.type = 'button';
    b.disabled = disabled;
    b.addEventListener('click', handler);
    return b;
  }

  // Reusable in-app <dialog> modal (avoids window.prompt / window.confirm per API_CONTRACT.md).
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
      if (spec.value !== undefined) input.value = String(spec.value);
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
        values[k] = inp.type === 'number' ? Number(inp.value) : inp.value.trim();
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

  async function refresh() {
    if (!currentToken()) return;
    try {
      lastData = await req('/api/debian/state');
      render();
    } catch (_) {
      // Main connection banner reports auth/disconnect issues.
    }
  }

  async function handlePrepareTools() {
    if (busy) return;
    busy = true;
    render();
    try {
      await req('/api/debian/golden/prepare', 'POST', { mode: 'ensure-tools', download_mihomo: true });
      showNotice('已编译 GoldDebianVM 原生引擎并校验 Linux ARM64 Mihomo 核心');
      await refresh();
    } catch (err) {
      showNotice(err.message, true);
    } finally {
      busy = false;
      render();
    }
  }

  function handleImportGolden() {
    openModal({
      eyebrow: 'DEBIAN 13 GOLDEN TEMPLATE',
      title: '导入 Debian 13 母镜像',
      description: '通过 APFS 写时复制（cp -c）导入已构建好的 disk.raw 与 efi-vars.bin，不改动原文件。',
      fields: [
        { name: 'disk_path', label: '母镜像 disk.raw 绝对路径', placeholder: '/Users/.../golden-vm/disk.raw' },
        { name: 'efi_path', label: 'EFI 变量 efi-vars.bin 绝对路径', placeholder: '/Users/.../golden-vm/efi-vars.bin' },
      ],
      submitLabel: '导入母镜像',
      onSubmit: async (v) => {
        if (!v.disk_path || !v.efi_path) throw new Error('请填写 disk.raw 和 efi-vars.bin 的绝对路径');
        await req('/api/debian/golden/prepare', 'POST', { mode: 'import', disk_path: v.disk_path, efi_path: v.efi_path });
        showNotice('已通过 APFS 秒级写时复制导入 Debian 13 母镜像');
        await refresh();
      },
    });
  }

  function handleCreateVM() {
    openModal({
      eyebrow: 'NATIVE APPLE VIRTUALIZATION',
      title: '新建 Debian 13 轻量虚拟机',
      description: '从母镜像通过 APFS 秒级克隆（零 Tart），含独立 MAC、回环 VNC 端口与独立虚拟磁盘。',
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

  function handleBindVPN(vm) {
    openModal({
      eyebrow: 'ISOLATED VPN POLICY',
      title: `为「${vm.name}」绑定独立 VPN 节点`,
      description: '提交本机 Clash YAML 绝对路径，由 vpn_store 校验并提取节点 IP:Port；启动时由 PacketPolicy 硬锁出口，绝不借用宿主机代理。',
      fields: [
        { name: 'path', label: '本机 Clash YAML 绝对路径', placeholder: '/Users/.../node.yaml', hint: '文件仅在本地解析校验，不会上传或暴露凭据' },
      ],
      submitLabel: '校验并绑定',
      onSubmit: async (v) => {
        if (!v.path) throw new Error('请填写 Clash YAML 绝对路径');
        const validated = await req('/api/preinstall/vpn/validate', 'POST', {
          submission: { input_mode: 'yaml_path', path: v.path },
          allow_resolve: true,
        });
        await req(`/api/debian/vms/${encodeURIComponent(vm.name)}/vpn`, 'POST', {
          vpn_configuration_id: validated.configuration_id,
        });
        showNotice(`已为「${vm.name}」绑定独立 VPN 节点并启用 PacketPolicy 硬锁`);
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

  function render() {
    const bar = document.getElementById('debian-engine-bar');
    const list = document.getElementById('debian-vm-list');
    if (!bar || !list || !lastData) return;

    bar.replaceChildren();
    list.replaceChildren();

    const eng = lastData.engine || {};
    const pills = el('div', 'debian-pills');
    pills.append(
      pill('零 Tart 原生 VZ', true),
      pill(eng.helper_ready ? 'GoldDebianVM 已就绪' : 'GoldDebianVM 待编译', eng.helper_ready),
      pill(eng.gvproxy_ready ? 'gvproxy 已就绪' : '缺少 gvproxy', eng.gvproxy_ready),
      pill(eng.mihomo_ready ? `Mihomo ${eng.mihomo_version || ''}` : 'Mihomo 待下载校验', eng.mihomo_ready),
      pill(
        eng.golden_ready
          ? `母镜像就绪（${eng.template?.allocated_mib ?? '—'} MiB）`
          : 'Debian 13 母镜像未导入',
        eng.golden_ready,
      ),
    );

    const actions = el('div', 'debian-actions-bar');
    actions.append(
      btn('准备引擎与 Mihomo', 'button button-secondary', handlePrepareTools, busy),
      btn('导入母镜像', 'button button-secondary', handleImportGolden, busy),
      btn('新建 Debian VM', 'button button-primary', handleCreateVM, busy || !eng.golden_ready),
    );
    bar.append(pills, actions);

    const vms = Array.isArray(lastData.vms) ? lastData.vms : [];
    if (!vms.length) {
      list.append(el('div', 'debian-empty', eng.golden_ready
        ? '尚未创建 Debian 13 轻量虚拟机。点击「新建 Debian VM」即可通过 APFS 秒级克隆启动（实占 ~3 GiB 磁盘、约 700 MiB 内存）。'
        : '请先点击「导入母镜像」或运行 debian_builder.py 构建 Debian 13 + Claude Desktop 母镜像。'));
      return;
    }

    for (const vm of vms) {
      const card = el('article', 'debian-card');
      const head = el('div', 'debian-card-head');
      head.append(
        el('h3', 'debian-card-title', vm.name),
        pill(vm.state === 'running' ? (vm.vnc_ready ? '运行中 · VNC 就绪' : '启动中') : '已关机', vm.state === 'running'),
      );

      const counters = vm.network?.packet_counters || {};
      const dropped = (counters['out.dropped'] || 0) + (counters['in.dropped'] || 0);
      const allowed = (counters['out.allowed'] || 0) + (counters['in.allowed'] || 0);
      const meta = el('div', 'debian-meta');
      meta.append(
        el('span', '', `${vm.cpu} vCPU · ${vm.memory_gib} GiB RAM`),
        el('span', '', `磁盘实占 ${vm.allocated_mib} MiB / ${vm.disk_gib} GiB`),
        el('span', '', `VNC 127.0.0.1:${vm.vnc_port}`),
        el('span', '', vm.vpn_configured ? '独立 VPN + PacketPolicy 硬锁' : '离线沙箱（未绑定 VPN）'),
      );
      if (vm.state === 'running') {
        meta.append(el('span', '', `防火墙：放行 ${allowed} / 拦截 ${dropped}`));
      }

      const row = el('div', 'debian-card-actions');
      if (vm.state !== 'running') {
        row.append(
          btn(
            vm.vpn_configured ? '受保护启动' : '离线沙箱启动',
            'button button-primary',
            () => handleAction(vm, 'start', { network_mode: vm.vpn_configured ? 'protected' : 'offline' }),
            busy,
          ),
          btn('绑定独立 VPN', 'button button-secondary', () => handleBindVPN(vm), busy),
          btn('删除', 'button button-secondary', () => handleDelete(vm), busy),
        );
      } else {
        row.append(
          btn('打开桌面 (VNC)', 'button button-primary', () => handleAction(vm, 'open-vnc'), busy),
          btn('正常关机', 'button button-secondary', () => handleAction(vm, 'shutdown'), busy),
          btn('强制停止', 'button button-secondary', () => handleForceStop(vm), busy),
        );
      }

      card.append(head, meta, row);
      list.append(card);
    }
  }

  window.addEventListener('DOMContentLoaded', () => {
    refresh();
    setInterval(refresh, POLL_MS);
  });
})();
