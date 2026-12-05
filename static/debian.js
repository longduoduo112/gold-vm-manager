(() => {
  'use strict';

  const TOKEN_KEY = 'gold-vm-manager-token';
  const POLL_MS = 3000;
  const DEFAULT_TIMEOUT_MS = 30000;
  const STOPPING_HINT_MS = 15000;
  let lastData = null;
  let pollError = '';
  let busy = false;
  let refreshInFlight = null;
  let refreshSeq = 0;
  let navSig = '';
  let selectedDebian = null;
  let barSig = '';
  let listSig = '';
  const cardSigs = new Map();
  const stoppingSince = new Map();
  let returnFocusKey = '';

  // Builder phase codes from debian_builder.py / debian_engine.py, in plain words.
  const PHASES = {
    queued: '正在排队',
    preparing_tools: '正在准备组件',
    compiling_engine: '正在编译虚拟机引擎',
    downloading_debian: '正在下载系统',
    extracting_disk: '正在解压系统盘',
    installing_desktop_claude: '正在安装桌面、浏览器和 Claude',
    importing_golden: '正在保存系统模板',
    cancelling: '正在取消',
    cancelled: '已取消',
    completed: '已完成',
    failed: '没有完成',
    interrupted: '被中断了',
  };

  // Backend error codes that have a clearer next step for the user.
  const ERROR_HINTS = {
    vpn_required: '这台电脑还没设置代理节点。可以先设置代理节点，或者离线启动。',
    gvproxy_missing: '运行环境缺少网络组件。点「高级 → 检查运行环境」修复后再试。',
    mihomo_missing: '运行环境缺少代理组件。点「高级 → 检查运行环境」修复后再试。',
    unknown_state: '这台电脑状态异常，已暂时锁定。请复制错误信息发给开发者。',
    orphaned_state: '这台电脑存在残留进程，请先点击「强制停止残留进程」清理。',
    fake_ip_dns_detected: '本机代理/TUN 开启了 Fake-IP。请点「重新准备」，填入代理软件的 HTTP 端口（如 7897 / 7890）后再开始。',
    proxy_preflight_failed: '本机代理端口测试未通过。请确认代理软件已启动，且填的是 HTTP/混合端口（不是 SOCKS 端口）。',
    golden_build_timeout: '下载或安装耗时超过上限。请点「重新准备」，填写本机代理软件的 HTTP 端口（如 7897 / 7890）或选择国内镜像源后重试。',
    golden_build_stalled: '准备过程长时间无网络或安装进展。请点「重新准备」，检查代理端口与节点连通性后重试。',
    debian_download_failed: 'Debian 13 系统镜像下载失败。请点「重新准备」，尝试切换国内镜像源（如中科大/南大）或填写代理端口后重试。',
    debian_disk_write_failed: '写入本地磁盘缓存失败，请检查 Mac 剩余磁盘空间后重试。',
  };

  const BUILD_PROXY_STORAGE_KEY = 'gold-debian-build-proxy-port';
  const BUILD_MIRROR_STORAGE_KEY = 'gold-debian-build-mirror';
  const DEBIAN_MIRROR_OPTIONS = [
    { value: 'official', label: '官方源（默认，deb.debian.org）' },
    { value: 'ustc', label: '中科大镜像（USTC · APT 与系统镜像均支持）' },
    { value: 'nju', label: '南京大学镜像（NJU · APT 与系统镜像均支持）' },
    { value: 'sjtu', label: '上海交大镜像（SJTU · APT 与系统镜像均支持）' },
    { value: 'tuna', label: '清华大学镜像（TUNA · APT 镜像，系统镜像经中科大/官方）' },
    { value: 'aliyun', label: '阿里云镜像（Aliyun · APT 镜像，系统镜像经中科大/官方）' },
  ];
  const DEBIAN_MIRROR_KEYS = new Set(DEBIAN_MIRROR_OPTIONS.map((o) => o.value));

  function savedBuildMirror() {
    try {
      const raw = window.localStorage?.getItem(BUILD_MIRROR_STORAGE_KEY) || '';
      return DEBIAN_MIRROR_KEYS.has(raw) ? raw : 'official';
    } catch {
      return 'official';
    }
  }

  function saveBuildMirror(mirror) {
    try {
      const key = DEBIAN_MIRROR_KEYS.has(mirror) ? mirror : 'official';
      window.localStorage?.setItem(BUILD_MIRROR_STORAGE_KEY, key);
    } catch {
      // Ignore storage failures in restricted webviews.
    }
  }

  function savedBuildProxyPort() {
    try {
      const raw = window.localStorage?.getItem(BUILD_PROXY_STORAGE_KEY) || '';
      const num = Number(raw);
      return Number.isInteger(num) && num >= 1024 && num <= 65535 ? String(num) : '';
    } catch {
      return '';
    }
  }

  function saveBuildProxyPort(port) {
    try {
      if (Number.isInteger(port) && port >= 1024 && port <= 65535) {
        window.localStorage?.setItem(BUILD_PROXY_STORAGE_KEY, String(port));
      } else {
        window.localStorage?.removeItem(BUILD_PROXY_STORAGE_KEY);
      }
    } catch {
      // Ignore storage failures in restricted webviews.
    }
  }

  // Same translations as preinstall.js (not exported there).
  const WARNINGS = {
    'Uploaded routing rules were replaced by MATCH,PROXY.': '原路由规则将替换为固定的代理路由。',
    'Uploaded DNS settings were replaced by tunneled guest DNS.': '原 DNS 设置将替换为经代理访问的客机 DNS。',
    'Uploaded TUN settings were replaced by owned guest TUN settings.': '原 TUN 设置将替换为受控客机 TUN。',
    'Uploaded proxy groups were replaced by the owned PROXY selector.': '原代理组将替换为受控的 PROXY 选择器。',
    'Uploaded controller settings and credentials were not adopted.': '不会沿用原控制接口或其凭据。',
    'Uploaded general settings were replaced by owned guest policy.': '原通用设置将替换为固定保护策略。',
    'Domain endpoints were pinned to validated public IPv4 addresses.': '域名已显式解析并固定为经过校验的公网 IPv4。',
    'Submitted node names were replaced by generated private identifiers.': '节点名称将替换为中性私有编号。',
  };

  // ---------- small helpers ----------

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function currentToken() {
    try {
      if (typeof window.__goldGetToken === 'function') {
        const mem = window.__goldGetToken();
        if (mem) return mem;
      }
    } catch (_) { /* ignore */ }
    try {
      return sessionStorage.getItem(TOKEN_KEY) || '';
    } catch (_) {
      return '';
    }
  }

  async function req(path, method = 'GET', body = undefined, { timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    const token = currentToken();
    if (!token) throw new Error('还没连上本机服务');
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const headers = { Authorization: `Bearer ${token}`, Accept: 'application/json' };
      const init = { method, headers, signal: controller.signal, cache: 'no-store', credentials: 'same-origin', redirect: 'error' };
      if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(body);
      }
      const resp = await fetch(path, init);
      let data = {};
      try {
        data = await resp.json();
      } catch (_) {
        data = {};
      }
      if (!resp.ok || data.ok !== true) {
        if (resp.status === 401 || resp.status === 403) {
          window.dispatchEvent(new CustomEvent('gold-auth-error', { detail: { status: resp.status } }));
          const authErr = new Error('访问被拒绝，请重新连接本机服务或重新配置访问令牌。');
          authErr.code = data.code || 'unauthorized';
          authErr.status = resp.status;
          throw authErr;
        }
        const fallback = typeof data.error === 'string' ? data.error : `请求失败（HTTP ${resp.status}）`;
        const hint = typeof data.code === 'string' && Object.hasOwn(ERROR_HINTS, data.code) ? ERROR_HINTS[data.code] : '';
        const err = new Error(hint || fallback);
        err.code = data.code;
        err.status = resp.status;
        throw err;
      }
      return data;
    } catch (err) {
      if (err && err.name === 'AbortError') {
        const timeoutErr = new Error('请求等待超时。操作可能已被服务接收，请先刷新状态核对，不要盲目重复操作。');
        timeoutErr.code = 'timeout';
        throw timeoutErr;
      }
      if (err instanceof TypeError) {
        throw new Error('无法连接本机服务，请确认管理器仍在运行。');
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  function showNotice(msg, isError = false) {
    const region = document.getElementById('toast-region');
    if (!region) return;
    const item = el('div', `toast${isError ? ' error' : ''}`, msg);
    region.append(item);
    while (region.children.length > 4) region.firstElementChild.remove();
    setTimeout(() => item.remove(), isError ? 9000 : 5000);
  }

  // Every interactive node rendered here gets a stable key, so focus and open menus
  // survive a re-render (the old 3-second full rebuild dropped focus to <body>).
  function btn(label, cls, handler, { disabled = false, key = '', title = '' } = {}) {
    const b = el('button', cls, label);
    b.type = 'button';
    b.disabled = disabled;
    if (key) b.dataset.dk = key;
    if (title) b.title = title;
    b.addEventListener('click', handler);
    return b;
  }

  function findByKey(key) {
    if (!key) return null;
    return document.querySelector(`[data-dk="${CSS.escape(key)}"]`);
  }

  // '_' is doubled first so "a b" (a_20b) and "a_20b" (a__20b) can't share an ID.
  function slug(name) {
    return encodeURIComponent(String(name)).replace(/_/g, '__').replace(/%/g, '_');
  }

  // Keys are namespaced so a VM called "engine" or "nav" can't collide with fixed keys.
  function vk(name, part) {
    return `vm:${JSON.stringify(String(name))}:${part}`;
  }

  // Cards are no longer rebuilt on every poll, so a click handler must not trust the VM object it
  // was built with: dialogs (shares, proxy) need the newest copy, including fields the card doesn't show.
  function latestVM(vm) {
    const list = Array.isArray(lastData?.vms) ? lastData.vms : [];
    return list.find((v) => v.name === vm.name) || vm;
  }

  // Put focus back only if it was lost (sits on <body>); skip hidden or disabled targets.
  function restoreFocus(key, fallback = '') {
    const active = document.activeElement;
    if (active && active !== document.body) return;
    for (const k of [key, fallback]) {
      const n = findByKey(k);
      if (n && !n.disabled && n.getClientRects().length) {
        n.focus({ preventScroll: true });
        return;
      }
    }
  }

  function gib(mib) {
    const n = Number(mib);
    if (!Number.isFinite(n)) return '—';
    return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} GiB`;
  }

  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) { /* fall back below */ }
    try {
      const ta = el('textarea', 'debian-offscreen');
      ta.value = text;
      ta.setAttribute('readonly', '');
      document.body.append(ta);
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      return ok;
    } catch (_) {
      return false;
    }
  }

  function engineFlags() {
    const eng = lastData?.engine || {};
    const missing = [];
    if (!eng.helper_ready) missing.push('虚拟机引擎');
    if (!eng.gvproxy_ready) missing.push('网络组件');
    if (!eng.mihomo_ready) missing.push('代理组件');
    const build = lastData?.golden_build || null;
    return {
      eng,
      build,
      building: Boolean(build && build.active),
      goldenReady: Boolean(eng.golden_ready),
      missing,
    };
  }

  // ---------- dialogs ----------

  function buildDialogShell(title, description, danger = false) {
    const opener = document.activeElement;
    // Opened from a "⋯"/"高级" menu item: the item is hidden once the menu folds, so return to the toggle.
    const openerKey = returnFocusKey || opener?.dataset?.dk || '';
    returnFocusKey = '';
    const dialog = el('dialog', 'modal share-modal debian-modal');
    const form = el('form', '');
    form.noValidate = true;
    const head = el('div', 'modal-heading');
    head.append(el('h2', '', title));
    const closeBtn = el('button', 'icon-button', '×');
    closeBtn.type = 'button';
    closeBtn.setAttribute('aria-label', '关闭对话框');
    head.append(closeBtn);
    form.append(head);
    if (description) form.append(el('p', danger ? 'write-warning' : 'modal-description', description));
    dialog.append(form);
    document.body.append(dialog);

    function close() {
      if (dialog.open) dialog.close();
      dialog.remove();
      const byKey = openerKey ? findByKey(openerKey) : null;
      const back = (byKey && byKey.getClientRects().length) ? byKey : ((opener && document.body.contains(opener)) ? opener : null);
      if (back && typeof back.focus === 'function') back.focus();
    }
    closeBtn.addEventListener('click', close);
    dialog.addEventListener('cancel', (ev) => {
      ev.preventDefault();
      close();
    });
    return { dialog, form, close };
  }

  function fieldNode(spec) {
    const wrap = el('div', 'field');
    const label = el('label', '', spec.label);
    const id = `debian-f-${spec.name}-${Math.random().toString(36).slice(2, 8)}`;
    label.htmlFor = id;
    let input;
    if (spec.type === 'select') {
      input = document.createElement('select');
      input.id = id;
      for (const optSpec of (spec.options || [])) {
        const opt = document.createElement('option');
        opt.value = String(optSpec.value);
        opt.textContent = String(optSpec.label);
        input.append(opt);
      }
      if (spec.value !== undefined && spec.value !== null) input.value = String(spec.value);
    } else {
      input = el('input', '');
      input.id = id;
      input.type = spec.type || 'text';
      input.autocomplete = 'off';
      input.spellcheck = false;
      if (spec.placeholder) input.placeholder = spec.placeholder;
      if (spec.value !== undefined && spec.value !== null) input.value = String(spec.value);
      if (spec.min !== undefined) input.min = String(spec.min);
      if (spec.max !== undefined) input.max = String(spec.max);
      if (spec.required !== false) input.required = true;
    }
    wrap.append(label, input);
    if (spec.hint) wrap.append(el('small', '', spec.hint));
    return { wrap, input };
  }

  function readValues(inputs) {
    const values = {};
    for (const [k, inp] of Object.entries(inputs)) {
      const raw = inp.value.trim();
      values[k] = inp.type === 'number' ? (raw === '' ? null : Number(raw)) : raw;
    }
    return values;
  }

  function openModal({ title, description, fields = [], advanced = [], submitLabel = '确认', danger = false, extra = null, onSubmit }) {
    const { dialog, form, close } = buildDialogShell(title, description, danger);
    const inputs = {};
    for (const spec of fields) {
      const { wrap, input } = fieldNode(spec);
      form.append(wrap);
      inputs[spec.name] = input;
    }
    if (advanced.length) {
      const more = el('details', 'debian-modal-advanced');
      more.append(el('summary', '', '高级设置'));
      for (const spec of advanced) {
        const { wrap, input } = fieldNode(spec);
        more.append(wrap);
        inputs[spec.name] = input;
      }
      form.append(more);
    }
    const errorEl = el('p', 'form-error', '');
    errorEl.hidden = true;
    errorEl.setAttribute('role', 'alert');
    form.append(errorEl);

    const footer = el('div', 'modal-footer');
    const cancelBtn = el('button', 'button button-secondary', '取消');
    cancelBtn.type = 'button';
    cancelBtn.addEventListener('click', close);
    footer.append(cancelBtn);
    if (extra) {
      const extraBtn = el('button', 'button button-secondary', extra.label);
      extraBtn.type = 'button';
      extraBtn.addEventListener('click', () => {
        close();
        extra.onClick();
      });
      footer.append(extraBtn);
    }
    const submitBtn = el('button', `button ${danger ? 'button-danger' : 'button-primary'}`, submitLabel);
    submitBtn.type = 'submit';
    footer.append(submitBtn);
    form.append(footer);

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      errorEl.hidden = true;
      submitBtn.disabled = true;
      try {
        await onSubmit(readValues(inputs));
        close();
      } catch (err) {
        errorEl.textContent = err.message || '操作失败';
        errorEl.hidden = false;
        submitBtn.disabled = false;
      }
    });
    dialog.showModal();
  }

  // ---------- engine (runtime environment) actions ----------

  function handlePrepareTools() {
    return withBusy(async () => {
      const body = {
        mode: 'ensure-tools',
        download_mihomo: true,
        download_gvproxy: true,
      };
      const savedPort = Number(savedBuildProxyPort());
      if (Number.isInteger(savedPort) && savedPort >= 1024 && savedPort <= 65535) {
        body.proxy_port = savedPort;
      }
      await req('/api/debian/golden/prepare', 'POST', body, { timeoutMs: 180000 });
      showNotice('运行环境检查完成');
    });
  }

  function handleBuildGolden() {
    const rebuild = engineFlags().goldenReady;
    openModal({
      title: rebuild ? '重新准备运行环境' : '准备运行环境',
      description: rebuild
        ? '重新下载并安装一遍系统模板，通常几分钟，取决于网速。'
        : '第一次使用要下载并安装 Debian 系统、桌面、Chromium 浏览器和 Claude，通常几分钟，取决于网速。准备好以后，新建一台电脑只要几秒。',
      fields: [
        {
          name: 'mirror',
          label: 'Debian 软件源与系统镜像下载源',
          type: 'select',
          value: savedBuildMirror(),
          options: DEBIAN_MIRROR_OPTIONS,
          hint: '国内网络推荐选「中科大」或「南京大学」加速；仅影响 Debian 系统与软件包下载（所有文件均严格核验官方 GPG 签名或 SHA-256；所选镜像站——选清华/阿里云时系统镜像还包括中科大——会看到本次构建的下载请求，失败自动回退官方源；Claude 始终从官方源下载）。',
        },
        { name: 'proxy_port', label: '下载时用的本机代理端口（可选，国内或开了 Clash/Surge 时推荐填写）', type: 'number', value: savedBuildProxyPort(), min: 1024, max: 65535, required: false, placeholder: '例如 7897 或 7890', hint: '填写你 Mac 上代理软件的 HTTP/混合端口（不要填 SOCKS 端口）。只在准备时用，不影响电脑运行时的网络。' },
      ],
      advanced: [
        { name: 'disk_gib', label: '系统模板磁盘容量（GiB）', type: 'number', value: 16, min: 12, max: 64, hint: '默认 16。实际只占用写进去的部分（通常 3–4 GiB）。' },
      ],
      submitLabel: '开始准备',
      onSubmit: async (v) => {
        const body = { disk_gib: v.disk_gib || 16 };
        const mirror = DEBIAN_MIRROR_KEYS.has(v.mirror) ? v.mirror : 'official';
        saveBuildMirror(mirror);
        if (mirror !== 'official') body.mirror = mirror;
        if (v.proxy_port !== null && !Number.isNaN(v.proxy_port)) {
          body.proxy_port = v.proxy_port;
          saveBuildProxyPort(v.proxy_port);
        } else {
          saveBuildProxyPort(null);
        }
        await req('/api/debian/golden/build', 'POST', body, { timeoutMs: 60000 });
        showNotice('已开始准备运行环境，进度会显示在页面上');
        await refresh(true);
      },
    });
  }

  function handleCancelGoldenBuild() {
    openModal({
      title: '取消准备运行环境？',
      description: '将中止当前的系统模板构建任务。已有的电脑和之前准备好的模板不受影响。',
      submitLabel: '取消构建',
      danger: true,
      onSubmit: async () => {
        await req('/api/debian/golden/cancel', 'POST', {}, { timeoutMs: 30000 });
        showNotice('已请求取消构建');
        await refresh(true);
      },
    });
  }

  function handleImportGolden() {
    openModal({
      title: '导入已有的系统模板',
      description: '适合已经在别处准备好系统模板的人。导入时会复制一份，不改动原文件；导入失败时保留现在的模板。',
      fields: [
        { name: 'disk_path', label: '模板磁盘文件（disk.raw）的路径', placeholder: '/Users/你的用户名/…/disk.raw', hint: '在 Finder 里选中文件，按 ⌥⌘C 复制路径。' },
        { name: 'efi_path', label: '启动变量文件（efi-vars.bin）的路径', placeholder: '/Users/你的用户名/…/efi-vars.bin' },
      ],
      submitLabel: '导入',
      onSubmit: async (v) => {
        if (!v.disk_path || !v.efi_path) throw new Error('两个文件的路径都要填');
        await req('/api/debian/golden/prepare', 'POST', { mode: 'import', disk_path: v.disk_path, efi_path: v.efi_path }, { timeoutMs: 180000 });
        showNotice('系统模板已导入');
        await refresh(true);
      },
    });
  }

  // ---------- create ----------

  function suggestName() {
    const taken = new Set((lastData?.vms || []).map((v) => v.name));
    let n = 1;
    while (taken.has(`linux-${n}`)) n += 1;
    return `linux-${n}`;
  }

  function openMacOSFlow(errorEl) {
    const mac = document.getElementById('preinstall-new');
    if (!mac || mac.disabled) {
      const msg = '现在不能新建 macOS 虚拟机，可能还没连上本机服务，或者有任务正在进行。可以展开下方「macOS 虚拟机（兼容）」查看。';
      if (errorEl) {
        errorEl.textContent = msg;
        errorEl.hidden = false;
        return false;
      }
      showNotice(msg, true);
      return false;
    }
    const group = document.getElementById('tart-group');
    if (group) {
      group.hidden = false;
      group.open = true;
    }
    mac.click();
    return true;
  }

  function openCreateModal() {
    const f = engineFlags();
    // The Debian side may be unreadable; creating a macOS VM must still work then.
    const stateError = !lastData ? (pollError || '还没读到轻量电脑的状态') : '';
    const { dialog, form, close } = buildDialogShell('新建电脑', '');

    const typeBox = el('fieldset', 'debian-type-choice');
    typeBox.append(el('legend', '', '类型'));
    const optLinux = el('label', 'debian-type-option');
    const radioLinux = el('input', '');
    radioLinux.type = 'radio';
    radioLinux.name = 'debian-type';
    radioLinux.value = 'linux';
    radioLinux.checked = !stateError;
    radioLinux.disabled = Boolean(stateError);
    let linuxNote = '几秒建好，比 macOS 虚拟机省内存和磁盘';
    if (stateError) linuxNote = `读取轻量电脑的状态失败，暂时不能新建：${stateError}`;
    else if (!f.goldenReady) linuxNote = f.building ? `运行环境还在准备（${f.build?.progress ?? 0}%），好了才能新建` : '第一次要先准备运行环境，通常几分钟';
    const linuxText = el('span', 'debian-type-text');
    linuxText.append(el('strong', '', 'Linux 轻量电脑'), el('span', 'debian-type-badge', '推荐'));
    optLinux.append(radioLinux, linuxText, el('small', '', linuxNote));
    const optMac = el('label', 'debian-type-option');
    const radioMac = el('input', '');
    radioMac.type = 'radio';
    radioMac.name = 'debian-type';
    radioMac.value = 'macos';
    radioMac.checked = Boolean(stateError);
    const macText = el('span', 'debian-type-text');
    macText.append(el('strong', '', 'macOS 虚拟机（兼容）'));
    optMac.append(radioMac, macText, el('small', '', '完整 macOS，要下载约 20 GB，新建要很久'));
    typeBox.append(optLinux, optMac);
    form.append(typeBox);

    const linuxFields = el('div', 'debian-linux-fields');
    const name = fieldNode({ name: 'name', label: '名称', value: suggestName(), hint: '可以改。只能用字母、数字、中文、短横线或下划线。' });
    linuxFields.append(name.wrap);
    const more = el('details', 'debian-modal-advanced');
    more.append(el('summary', '', '高级设置（CPU 4 核 · 内存 4 GiB）'));
    const cpus = fieldNode({ name: 'cpus', label: 'CPU（核）', type: 'number', value: 4, min: 2, max: 16 });
    const mem = fieldNode({ name: 'memory_gib', label: '内存（GiB）', type: 'number', value: 4, min: 2, max: 64 });
    more.append(cpus.wrap, mem.wrap);
    linuxFields.append(more);
    form.append(linuxFields);

    const errorEl = el('p', 'form-error', '');
    errorEl.hidden = true;
    errorEl.setAttribute('role', 'alert');
    form.append(errorEl);

    const footer = el('div', 'modal-footer');
    const cancelBtn = el('button', 'button button-secondary', '取消');
    cancelBtn.type = 'button';
    cancelBtn.addEventListener('click', close);
    const submitBtn = el('button', 'button button-primary', '新建');
    submitBtn.type = 'submit';
    footer.append(cancelBtn, submitBtn);
    form.append(footer);

    function sync() {
      const linux = radioLinux.checked;
      linuxFields.hidden = !linux || !f.goldenReady;
      errorEl.hidden = true;
      if (!linux) submitBtn.textContent = '继续';
      else if (f.goldenReady) submitBtn.textContent = '新建';
      else submitBtn.textContent = f.building ? '运行环境准备中…' : '先准备运行环境';
      submitBtn.disabled = linux && (Boolean(stateError) || (!f.goldenReady && f.building));
    }
    radioLinux.addEventListener('change', sync);
    radioMac.addEventListener('change', sync);
    sync();

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      errorEl.hidden = true;
      if (radioMac.checked) {
        if (openMacOSFlow(errorEl)) close();
        return;
      }
      if (!f.goldenReady) {
        close();
        handleBuildGolden();
        return;
      }
      const v = readValues({ name: name.input, cpus: cpus.input, memory_gib: mem.input });
      if (!v.name) {
        errorEl.textContent = '请填写名称';
        errorEl.hidden = false;
        return;
      }
      submitBtn.disabled = true;
      try {
        await req('/api/debian/vms/create', 'POST', { name: v.name, cpus: v.cpus, memory_gib: v.memory_gib });
        showNotice(`已新建「${v.name}」。点「启动」开机。`);
        close();
        await refresh(true);
        revealCard(v.name);
      } catch (err) {
        errorEl.textContent = err.message || '新建失败';
        errorEl.hidden = false;
        submitBtn.disabled = false;
      }
    });
    dialog.showModal();
    if (f.goldenReady) name.input.select();
  }

  // ---------- per-VM actions ----------

  async function act(vm, action, extra = {}) {
    return req(`/api/debian/vms/${encodeURIComponent(vm.name)}/action`, 'POST', { action, ...extra });
  }

  // Runs one action at a time. Focus goes back where it was afterwards (the buttons are disabled,
  // then rebuilt, while the action runs); if that button is gone or disabled, to the card's "⋯".
  async function withBusy(fn, vm = null) {
    if (busy) {
      showNotice('上一个操作还没完成，请稍等', true);
      return;
    }
    const focusKey = returnFocusKey || document.activeElement?.dataset?.dk || '';
    returnFocusKey = '';
    busy = true;
    render(true);
    try {
      await fn();
    } catch (err) {
      showNotice(err.message || '操作失败', true);
    } finally {
      busy = false;
      await refresh(true);
      render(true);
      restoreFocus(focusKey, vm ? vk(vm.name, 'menu:toggle') : '');
    }
  }

  function startProtected(vm) {
    return withBusy(async () => {
      await act(vm, 'start', { network_mode: 'protected' });
      showNotice(`正在启动「${vm.name}」，经代理节点上网`);
    }, vm);
  }

  function startOffline(vm) {
    return withBusy(async () => {
      await act(vm, 'start', { network_mode: 'offline' });
      showNotice(`正在离线启动「${vm.name}」，这次不能上网`);
    }, vm);
  }

  function handleStart(vm) {
    if (vm.vpn_configured) {
      startProtected(vm);
      return;
    }
    openModal({
      title: `离线启动「${vm.name}」？`,
      description: '这台电脑还没设置代理节点，启动后不能上网。需要上网的话，先设置代理节点。',
      submitLabel: '离线启动',
      extra: { label: '设置代理节点', onClick: () => openBindVPNModal(vm) },
      onSubmit: async () => {
        startOffline(vm);
      },
    });
  }

  const revealedPasswords = new Map();
  const revealTimers = new Map();

  function hideRevealedPassword(name) {
    revealedPasswords.delete(name);
    const t = revealTimers.get(name);
    if (t) {
      clearTimeout(t);
      revealTimers.delete(name);
    }
  }

  function handleTogglePassword(vm) {
    if (revealedPasswords.has(vm.name)) {
      hideRevealedPassword(vm.name);
      render();
      return;
    }
    return withBusy(async () => {
      const res = await act(vm, 'reveal-vnc-password');
      if (res && typeof res.password === 'string' && res.password) {
        hideRevealedPassword(vm.name);
        revealedPasswords.set(vm.name, res.password);
        revealTimers.set(vm.name, setTimeout(() => {
          hideRevealedPassword(vm.name);
          render();
        }, 60000));
        render();
      }
    }, vm);
  }

  function handleCopyPassword(vm) {
    return withBusy(async () => {
      await act(vm, 'copy-vnc-password');
      showNotice('登录密码已复制');
    }, vm);
  }

  function handleOpenDesktop(vm) {
    return withBusy(async () => {
      const result = await act(vm, 'open-vnc');
      showNotice(result.message);
    }, vm);
  }

  function handleShutdown(vm) {
    return withBusy(async () => {
      await act(vm, 'shutdown');
      showNotice(`已请求「${vm.name}」关机。如果很久没反应，可以在「⋯」里强制停止。`);
    }, vm);
  }

  function isStartingReservation(vm) {
    return vm.state === 'starting' && (vm.can_force_stop === false || (Object.hasOwn(vm, 'launcher_pid') && !vm.launcher_pid));
  }

  function isStoppingProlonged(vm) {
    if (vm.state !== 'stopping') return false;
    const since = stoppingSince.get(vm.name);
    return typeof since === 'number' && (Date.now() - since) >= STOPPING_HINT_MS;
  }

  function handleForceStop(vm) {
    if (isStartingReservation(vm)) {
      showNotice('这台电脑刚发起启动，主控进程尚未就绪，请等待几秒后再尝试强制停止。', true);
      return;
    }
    openModal({
      title: `强制停止「${vm.name}」？`,
      description: '相当于直接拔电源，电脑里没保存的内容会丢。先试「关机」，很久没反应再用这个。',
      submitLabel: '强制停止',
      danger: true,
      onSubmit: async () => {
        try {
          await act(vm, 'force-stop', { confirm_name: vm.name });
        } catch (err) {
          if (err && err.code === 'wrong_state' && vm.state === 'starting') {
            throw new Error('这台电脑刚发起启动，主控进程尚未就绪，请等待几秒后刷新重试。');
          }
          throw err;
        }
        showNotice(`正在强制停止「${vm.name}」`);
        await refresh(true);
      },
    });
  }

  function handleRecover(vm) {
    openModal({
      title: `强制停止「${vm.name}」的残留进程？`,
      description: '将强制终止这台电脑残留的虚拟机与网络进程并释放运行锁，电脑里未保存的内容可能会丢失。清理完成后即可恢复正常操作。',
      submitLabel: '强制停止残留进程',
      danger: true,
      onSubmit: async () => {
        await act(vm, 'recover', { confirm_name: vm.name });
        showNotice(`已强制停止「${vm.name}」的残留进程`);
        await refresh(true);
      },
    });
  }

  function handleDelete(vm) {
    openModal({
      title: `删除「${vm.name}」？`,
      description: '会永久删除这台电脑里的所有内容，不能恢复。共享进去的 Mac 文件夹不会被删除。',
      submitLabel: '永久删除',
      danger: true,
      onSubmit: async () => {
        await req(`/api/debian/vms/${encodeURIComponent(vm.name)}/delete`, 'POST', {
          confirm_name: vm.name,
          acknowledge_erase: true,
        });
        hideRevealedPassword(vm.name);
        showNotice(`已删除「${vm.name}」`);
        await refresh(true);
      },
    });
  }

  async function handleCopyError(vm) {
    const text = `电脑：${vm.name}\n状态：${vm.state}\n错误：${vm.last_error || '（没有错误信息）'}`;
    const ok = await copyText(text);
    showNotice(ok ? '错误信息已复制' : '没能复制，请手动选中卡片上的错误文字复制', !ok);
  }

  function openBindVPNModal(vm) {
    const { dialog, form, close } = buildDialogShell(
      `为「${vm.name}」设置代理节点`,
      '选择 Clash 配置文件（.yaml）。经代理启动时，虚拟机会通过代理查询出口时区（ipapi.co 或 ipwho.is），并自动设置 Debian 系统时区。节点断开时，虚拟机也会断网。',
    );

    const path = fieldNode({
      name: 'path',
      label: '配置文件路径',
      placeholder: '/Users/你的用户名/Downloads/clash.yaml',
      hint: '在 Finder 里选中文件，按 ⌥⌘C 复制路径，再粘贴到这里。文件只在本机检查，不会上传。',
    });
    const pathInput = path.input;

    const resolveLabel = el('label', 'checkbox-label');
    const resolveInput = el('input', '');
    resolveInput.type = 'checkbox';
    resolveLabel.append(resolveInput, el('span', '', '配置里的节点地址是域名（不是 IP）时勾选：在本机解析一次，把它固定成 IP'));

    const warnBox = el('div', 'write-warning');
    warnBox.hidden = true;
    const warnList = el('ul', '');
    const normLabel = el('label', 'checkbox-label');
    const normInput = el('input', '');
    normInput.type = 'checkbox';
    normLabel.append(normInput, el('span', '', '我知道这些设置会被替换，继续保存'));
    warnBox.append(el('strong', '', '为了保证只走代理，下面这些设置会被替换：'), warnList, normLabel);

    const errorEl = el('p', 'form-error', '');
    errorEl.hidden = true;
    errorEl.setAttribute('role', 'alert');

    const footer = el('div', 'modal-footer');
    const cancelBtn = el('button', 'button button-secondary', '取消');
    cancelBtn.type = 'button';
    cancelBtn.addEventListener('click', close);
    const submitBtn = el('button', 'button button-primary', '检查并保存');
    submitBtn.type = 'submit';
    footer.append(cancelBtn, submitBtn);

    form.append(path.wrap, resolveLabel, warnBox, errorEl, footer);

    let pendingTicket = null;
    let pendingNormalization = false;
    function resetTicket() {
      pendingTicket = null;
      pendingNormalization = false;
      warnBox.hidden = true;
      normInput.checked = false;
      submitBtn.textContent = '检查并保存';
    }
    pathInput.addEventListener('input', resetTicket);
    resolveInput.addEventListener('change', resetTicket);

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      errorEl.hidden = true;
      const p = pathInput.value.trim();
      if (!p) {
        errorEl.textContent = '请填写配置文件路径';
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
          pendingTicket = validated.configuration_id;
          pendingNormalization = Boolean(validated.summary?.normalization_required);
          if (pendingNormalization && warnings.length) {
            warnList.replaceChildren();
            for (const w of warnings.slice(0, 32)) {
              const translated = typeof w === 'string' && Object.hasOwn(WARNINGS, w) ? WARNINGS[w] : '另有固定策略变更，请重新核对配置文件。';
              warnList.append(el('li', '', translated));
            }
            warnBox.hidden = false;
            submitBtn.textContent = '确认并保存';
            submitBtn.disabled = false;
            return;
          }
        } else if (!normInput.checked) {
          errorEl.textContent = '请先勾选上面的确认';
          errorEl.hidden = false;
          submitBtn.disabled = false;
          return;
        }
        const ticket = pendingTicket;
        const bindBody = pendingNormalization
          ? { vpn_configuration_id: ticket, acknowledge_normalization: true }
          : { vpn_configuration_id: ticket };
        try {
          await req(`/api/debian/vms/${encodeURIComponent(vm.name)}/vpn`, 'POST', bindBody);
        } catch (bindErr) {
          resetTicket();
          throw bindErr;
        }
        showNotice(`已为「${vm.name}」设置代理节点，下次启动生效`);
        close();
        await refresh(true);
      } catch (err) {
        errorEl.textContent = err.message || '设置代理节点失败';
        errorEl.hidden = false;
        submitBtn.disabled = false;
      }
    });
    dialog.showModal();
    pathInput.focus();
  }

  function openSharesModal(vm) {
    const { dialog, form, close } = buildDialogShell(
      `「${vm.name}」的共享文件夹`,
      '把 Mac 上的文件夹共享给这台电脑，在电脑里的位置是 /mnt/shared/<名称>。不会在 Mac 上新建或删除文件夹；改动下次启动时生效。',
    );

    const draft = (Array.isArray(vm.shares) ? vm.shares : []).map((s) => ({
      id: s.id || undefined,
      name: s.name,
      path: s.path,
      read_only: Boolean(s.read_only),
      enabled: s.enabled !== false,
      invalid: Boolean(s.invalid),
    }));
    const snapshot = (list) => JSON.stringify(list.map((s) => [s.name, s.path, s.read_only, s.enabled]));
    const original = snapshot(draft);
    const originalRW = new Set(draft.filter((s) => s.enabled && !s.read_only && !s.invalid).map((s) => `${s.path}\0${s.name}`));

    const listEl = el('div', 'debian-share-list');
    const writeWarn = el('div', 'write-warning');
    writeWarn.hidden = true;
    const ackLabel = el('label', 'checkbox-label');
    const ackInput = el('input', '');
    ackInput.type = 'checkbox';
    ackLabel.append(ackInput, el('span', '', '我明白风险，允许这台电脑写入新加的读写文件夹'));
    writeWarn.append(
      el('strong', '', '读写权限下，这台电脑可以修改和删除这个 Mac 文件夹里的文件'),
      el('p', '', '不要共享放密钥、系统文件或虚拟机镜像的文件夹。'),
      ackLabel,
    );

    const dirtyNote = el('p', 'form-note debian-dirty-note', '有还没保存的更改');
    dirtyNote.hidden = true;
    const errorEl = el('p', 'form-error', '');
    errorEl.hidden = true;
    errorEl.setAttribute('role', 'alert');
    const footer = el('div', 'modal-footer');
    const cancelBtn = el('button', 'button button-secondary', '取消');
    cancelBtn.type = 'button';
    cancelBtn.addEventListener('click', close);
    const saveBtn = el('button', 'button button-primary', '保存');
    saveBtn.type = 'submit';
    footer.append(cancelBtn, saveBtn);

    function needsWriteAck() {
      return draft.some((s) => s.enabled && !s.read_only && !originalRW.has(`${s.path}\0${s.name}`));
    }

    function renderDraft() {
      listEl.replaceChildren();
      if (!draft.length) {
        listEl.append(el('p', 'form-note', '还没有共享任何文件夹。'));
      }
      draft.forEach((item, idx) => {
        const row = el('div', `debian-share-row${item.invalid ? ' invalid' : ''}`);
        const info = el('div', 'debian-share-info');
        const suffix = item.invalid ? ' · Mac 上的文件夹不见了，请移除' : (item.enabled ? '' : ' · 已停用');
        info.append(
          el('strong', '', `${item.name} · ${item.read_only ? '只读' : '读写'}${suffix}`),
          el('span', 'debian-share-path', `${item.path} → /mnt/shared/${item.name}`),
        );
        const rowActions = el('div', 'debian-share-row-actions');
        if (!item.invalid) {
          rowActions.append(
            btn(item.read_only ? '改为读写' : '改为只读', 'button button-secondary', () => { item.read_only = !item.read_only; renderDraft(); }),
            btn(item.enabled ? '停用' : '启用', 'button button-secondary', () => { item.enabled = !item.enabled; renderDraft(); }),
          );
        }
        rowActions.append(btn('移除', 'button button-secondary', () => { draft.splice(idx, 1); renderDraft(); }));
        row.append(info, rowActions);
        listEl.append(row);
      });
      const needAck = needsWriteAck();
      writeWarn.hidden = !needAck;
      if (!needAck) ackInput.checked = false;
      const dirty = snapshot(draft) !== original;
      dirtyNote.hidden = !dirty;
      saveBtn.disabled = !dirty;
      saveBtn.textContent = dirty ? '保存更改' : '保存';
    }

    const addSection = el('div', 'debian-share-add');
    addSection.append(el('h3', '', '加一个文件夹'));
    const pathF = fieldNode({ name: 'share-path', label: 'Mac 上的文件夹路径', placeholder: '/Users/你的用户名/Projects/app', required: false, hint: '在 Finder 里选中文件夹，按 ⌥⌘C 复制路径。' });
    const nameF = fieldNode({ name: 'share-name', label: '名称（留空就用文件夹名）', placeholder: '例如 project', required: false });
    const modeField = el('div', 'field');
    const modeLabel = el('label', '', '权限');
    const modeSelect = el('select', '');
    modeSelect.id = `debian-share-mode-${Math.random().toString(36).slice(2, 8)}`;
    modeLabel.htmlFor = modeSelect.id;
    const optRo = el('option', '', '只读：电脑里只能看');
    optRo.value = 'ro';
    const optRw = el('option', '', '读写：电脑里能修改和删除 Mac 上的文件');
    optRw.value = 'rw';
    modeSelect.append(optRo, optRw);
    modeField.append(modeLabel, modeSelect);
    const addError = el('p', 'form-error', '');
    addError.hidden = true;
    const addBtn = btn('加入列表', 'button button-secondary', () => {
      addError.hidden = true;
      const p = pathF.input.value.trim();
      let n = nameF.input.value.trim();
      if (!p) {
        addError.textContent = '请先填写文件夹路径';
        addError.hidden = false;
        return;
      }
      if (!n) {
        n = (p.replace(/\/+$/, '').split('/').pop() || '')
          .replace(/[^A-Za-z0-9_-]+/g, '-')
          .replace(/^[^A-Za-z0-9]+|-+$/g, '')
          .slice(0, 40);
      }
      if (!n) {
        addError.textContent = '文件夹名不含可用的英文字母或数字，请手动填写英文名称（仅支持 A-Z、a-z、0-9、-、_）';
        addError.hidden = false;
        return;
      }
      draft.push({ name: n, path: p, read_only: modeSelect.value !== 'rw', enabled: true, invalid: false });
      pathF.input.value = '';
      nameF.input.value = '';
      modeSelect.value = 'ro';
      renderDraft();
    });
    addSection.append(pathF.wrap, nameF.wrap, modeField, addError, addBtn);

    form.append(listEl, addSection, writeWarn, dirtyNote, errorEl, footer);
    renderDraft();

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      errorEl.hidden = true;
      if (draft.some((s) => s.invalid)) {
        errorEl.textContent = '请先移除已经不见了的文件夹，再保存';
        errorEl.hidden = false;
        return;
      }
      if (needsWriteAck() && !ackInput.checked) {
        errorEl.textContent = '请先勾选读写风险确认';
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
        await req(`/api/debian/vms/${encodeURIComponent(vm.name)}/shares`, 'POST', {
          shares: sharesPayload,
          acknowledge_write: needsWriteAck() ? ackInput.checked : false,
        });
        showNotice('共享文件夹已保存，下次启动生效');
        close();
        await refresh(true);
      } catch (err) {
        errorEl.textContent = err.message || '保存失败';
        errorEl.hidden = false;
        saveBtn.disabled = false;
      }
    });
    dialog.showModal();
  }

  // ---------- rendering ----------

  function chipFor(vm) {
    if (vm.state === 'running') return el('span', 'chip running', vm.vnc_ready ? '运行中' : '运行中 · 桌面还在启动');
    if (vm.state === 'starting') return el('span', 'chip suspended', '正在启动');
    if (vm.state === 'stopping') return el('span', 'chip suspended', '正在关机');
    if (vm.state === 'orphaned') return el('span', 'chip missing', '有残留进程');
    if (vm.state === 'unknown') return el('span', 'chip missing', '出错了');
    return el('span', 'chip', '已关机');
  }

  // Packet counters are deliberately not shown: the launcher rewrites them every 3 s, they count
  // dropped packets in both directions (not "connections"), and showing them forced a card rebuild.
  function networkLine(vm) {
    const line = el('p', 'debian-card-line');
    const active = vm.state === 'running' || vm.state === 'starting' || vm.state === 'stopping';
    const rt = vm.network?.runtime_mode;
    if (active && rt === 'offline') {
      line.append(el('span', 'debian-line-label', '网络'), el('span', '', '离线（这次启动没有联网）'));
      return line;
    }
    if ((active && rt === 'protected') || (!active && vm.vpn_configured)) {
      line.append(el('span', 'debian-line-label', '网络'), el('span', '', '经代理节点'));
      return line;
    }
    line.classList.add('is-warn');
    line.append(el('span', 'debian-line-label', '网络'), el('span', '', '未设置，启动后不能上网'));
    if (vm.state === 'stopped') {
      line.append(btn('设置代理节点', 'text-button', () => openBindVPNModal(latestVM(vm)), { disabled: busy, key: vk(vm.name, 'net-inline') }));
    }
    return line;
  }

  function passwordLine(vm) {
    if (vm.state === 'unknown' || vm.state === 'orphaned') return null;
    const shown = revealedPasswords.get(vm.name) || '';
    const line = el('p', 'debian-card-line debian-password-line');
    line.append(el('span', 'debian-line-label', '密码'));
    line.append(el('code', 'debian-password-value', shown || '••••••••'));
    line.append(btn(shown ? '隐藏' : '显示密码', 'text-button', () => handleTogglePassword(latestVM(vm)), {
      disabled: busy || Boolean(pollError),
      key: vk(vm.name, 'pw-toggle'),
    }));
    line.append(btn('一键复制', 'text-button', () => handleCopyPassword(latestVM(vm)), {
      disabled: busy || Boolean(pollError),
      key: vk(vm.name, 'pw-copy'),
    }));
    return line;
  }

  function sharesLine(vm) {
    const shares = Array.isArray(vm.shares) ? vm.shares : [];
    if (!shares.length) return null;
    const line = el('p', 'debian-card-line');
    line.append(el('span', 'debian-line-label', '共享'));
    const wrap = el('span', 'debian-share-chips');
    for (const s of shares) {
      if (s.invalid) wrap.append(el('span', 'debian-share-chip invalid', `${s.name}（文件夹不见了）`));
      else wrap.append(el('span', `debian-share-chip${s.read_only ? '' : ' rw'}`, `${s.name}（${s.read_only ? '只读' : '读写'}${s.enabled === false ? ' · 已停用' : ''}）`));
    }
    line.append(wrap);
    return line;
  }

  // A menu item that opens a dialog (or starts a busy action) hands focus back to the menu's
  // toggle afterwards: the item itself is hidden once the menu folds.
  function runFromMenu(menu, toggleKey, onClick) {
    menu.open = false;
    returnFocusKey = toggleKey;
    onClick();
    setTimeout(() => { returnFocusKey = ''; }, 0);
  }

  function menuFor(vm, items) {
    const key = vk(vm.name, 'menu');
    const toggleKey = vk(vm.name, 'menu:toggle');
    const menu = el('details', 'debian-menu');
    menu.dataset.dk = key;
    const summary = el('summary', 'button button-secondary debian-menu-toggle', '⋯');
    summary.setAttribute('aria-label', `「${vm.name}」的更多操作`);
    summary.dataset.dk = toggleKey;
    const panel = el('div', 'debian-menu-panel');
    panel.setAttribute('role', 'menu');
    let lastDanger = null;
    for (const it of items) {
      if (it.danger && lastDanger === false) panel.append(el('hr', 'debian-menu-sep'));
      const b = btn(it.label, `debian-menu-item${it.danger ? ' danger' : ''}`, () => runFromMenu(menu, toggleKey, it.onClick),
        { disabled: it.disabled || busy, key: vk(vm.name, `menu:item:${it.label}`), title: it.title || '' });
      b.setAttribute('role', 'menuitem');
      panel.append(b);
      lastDanger = Boolean(it.danger);
    }
    menu.append(summary, panel);
    return menu;
  }

  function actionsFor(vm) {
    const row = el('div', 'debian-card-actions');
    const k = (a) => vk(vm.name, a);
    const dis = busy || Boolean(pollError);
    const shareItem = { label: '共享文件夹', onClick: () => openSharesModal(latestVM(vm)) };
    const inReservation = isStartingReservation(vm);
    const forceItem = {
      label: '强制停止',
      danger: true,
      disabled: inReservation,
      title: inReservation ? '虚拟机刚发起启动，请等待几秒后再尝试强制停止' : '',
      onClick: () => handleForceStop(latestVM(vm)),
    };

    if (vm.state === 'stopped') {
      row.append(btn('启动', 'button button-primary', () => handleStart(latestVM(vm)), { disabled: dis, key: k('primary') }));
      row.append(menuFor(vm, [
        { label: vm.vpn_configured ? '更换代理节点' : '设置代理节点', onClick: () => openBindVPNModal(latestVM(vm)) },
        shareItem,
        { label: '删除', danger: true, onClick: () => handleDelete(latestVM(vm)) },
      ]));
    } else if (vm.state === 'running') {
      row.append(btn('打开桌面', 'button button-primary', () => handleOpenDesktop(latestVM(vm)), { disabled: dis, key: k('primary') }));
      row.append(btn('关机', 'button button-secondary', () => handleShutdown(latestVM(vm)), { disabled: dis, key: k('shutdown') }));
      row.append(menuFor(vm, [
        shareItem,
        forceItem,
      ]));
    } else if (vm.state === 'starting' || vm.state === 'stopping') {
      row.append(btn(vm.state === 'starting' ? '正在启动…' : '正在关机…', 'button button-primary', () => {}, { disabled: true, key: k('primary') }));
      if (vm.state === 'stopping' && isStoppingProlonged(vm)) {
        row.append(btn('重试关机', 'button button-secondary', () => handleShutdown(latestVM(vm)), { disabled: dis, key: k('shutdown') }));
      }
      row.append(menuFor(vm, vm.state === 'starting' ? [shareItem, forceItem] : [forceItem]));
    } else if (vm.state === 'orphaned') {
      row.append(btn('强制停止残留进程', 'button button-danger', () => handleRecover(latestVM(vm)), { disabled: dis, key: k('primary') }));
      row.append(menuFor(vm, [
        { label: '复制错误信息', onClick: () => handleCopyError(latestVM(vm)) },
        shareItem,
      ]));
    } else {
      // 'unknown': the backend refuses start, delete and force-stop in this state.
      row.append(btn('复制错误信息', 'button button-primary', () => handleCopyError(latestVM(vm)), { key: k('primary') }));
      row.append(menuFor(vm, [shareItem]));
    }
    return row;
  }

  // Only the fields a card actually shows. Anything else in /api/debian/state (packet counters,
  // flows, VNC ports …) must not trigger a rebuild, or buttons get replaced under the pointer.
  function cardModel(vm) {
    const shares = Array.isArray(vm.shares) ? vm.shares : [];
    return JSON.stringify([
      vm.name, vm.state, Boolean(vm.vnc_ready), vm.cpu, vm.memory_gib, gib(vm.allocated_mib),
      Boolean(vm.vpn_configured), vm.network?.runtime_mode || null,
      shares.map((s) => [s.id || null, s.name, s.path, Boolean(s.read_only), s.enabled !== false, Boolean(s.invalid)]),
      vm.last_error || null,
      revealedPasswords.get(vm.name) || '',
      isStartingReservation(vm),
      isStoppingProlonged(vm),
    ]);
  }

  function renderCard(vm) {
    const card = el('article', `debian-card${(vm.state === 'unknown' || vm.state === 'orphaned') ? ' is-error' : ''}`);
    card.id = `debian-card-${slug(vm.name)}`;
    card.setAttribute('aria-label', vm.name);

    const head = el('div', 'debian-card-head');
    const titleWrap = el('div', 'debian-card-titles');
    titleWrap.append(el('h3', 'debian-card-title', vm.name), el('span', 'debian-card-tag', 'Linux 轻量'));
    head.append(titleWrap, chipFor(vm));
    card.append(head);

    card.append(el('p', 'debian-card-facts', `${vm.cpu} 核 · ${vm.memory_gib} GiB 内存 · 已用 ${gib(vm.allocated_mib)}`));
    card.append(networkLine(vm));
    const pl = passwordLine(vm);
    if (pl) card.append(pl);
    const sl = sharesLine(vm);
    if (sl) card.append(sl);

    if (vm.state === 'orphaned') {
      const box = el('div', 'debian-card-error');
      box.append(
        el('strong', '', '这台电脑的主控进程已退出，但还有残留进程占用运行锁。'),
        el('span', '', vm.last_error || ''),
        el('span', 'debian-card-error-next', '下一步：点击下方「强制停止残留进程」清理后再启动或删除。'),
      );
      card.append(box);
    } else if (vm.state === 'unknown') {
      const box = el('div', 'debian-card-error');
      box.append(
        el('strong', '', '这台电脑的状态不对劲（可能上次没有正常退出）。为了安全，暂时不能启动或删除。'),
        el('span', '', vm.last_error || ''),
        el('span', 'debian-card-error-next', '下一步：点「复制错误信息」，发到交流群或 GitHub 问题区。'),
      );
      card.append(box);
    } else if (vm.state === 'stopping' && isStoppingProlonged(vm)) {
      const warn = el('p', 'debian-card-line is-warn', '关机耗时较长：可以点「重试关机」，或在「⋯」里选择「强制停止」。');
      card.append(warn);
    } else if (vm.last_error) {
      card.append(el('p', 'debian-card-error', vm.last_error));
    }

    card.append(actionsFor(vm));
    return card;
  }

  function stepItem(num, title, text, state) {
    const li = el('li', `debian-step${state ? ` is-${state}` : ''}`);
    li.append(el('span', 'debian-step-num', state === 'done' ? '✓' : String(num)));
    const body = el('div', 'debian-step-body');
    body.append(el('strong', '', title));
    if (text) body.append(el('p', '', text));
    li.append(body);
    return { li, body };
  }

  function phaseLabel(phase, fallback = '正在准备') {
    return typeof phase === 'string' && Object.hasOwn(PHASES, phase) ? PHASES[phase] : fallback;
  }

  function buildFailed(f) {
    return Boolean(f.build && (f.build.phase === 'failed' || f.build.phase === 'interrupted' || f.build.phase === 'cancelled') && !f.building);
  }

  function buildProgress(f, prefix) {
    const pct = Number(f.build.progress || 0);
    const wrap = el('div', 'debian-build-progress');
    wrap.append(el('p', 'debian-step-progress-label', `${prefix}${phaseLabel(f.build.phase)}…（总体进度 ${pct}%）`));
    const prog = el('progress', 'debian-progress');
    prog.max = 100;
    prog.value = pct;
    wrap.append(prog);
    if (f.build.message) wrap.append(el('p', 'debian-step-progress-label', f.build.message));
    wrap.append(btn('取消构建', 'button button-secondary', handleCancelGoldenBuild, { disabled: busy || Boolean(pollError), key: 'engine:cancel-build' }));
    return wrap;
  }

  function renderSetup(bar, f) {
    const box = el('div', 'debian-setup');
    box.append(el('h2', '', '三步得到一台独立的电脑'));
    const ol = el('ol', 'debian-steps');
    const failed = buildFailed(f);
    const s1 = stepItem(1, '准备运行环境', '自动下载并安装系统、桌面、Chromium 浏览器和 Claude，通常几分钟，取决于网速。', failed ? 'error' : 'current');
    if (f.building) {
      s1.body.append(buildProgress(f, ''));
    } else if (failed) {
      s1.body.append(el('p', 'debian-step-error', `上次准备${phaseLabel(f.build.phase, '未完成')}：${f.build.message || f.build.error || '原因未知'}`));
      const hint = f.build.phase !== 'cancelled' && typeof f.build.error === 'string' && Object.hasOwn(ERROR_HINTS, f.build.error)
        ? ERROR_HINTS[f.build.error]
        : '';
      if (hint) s1.body.append(el('p', 'debian-step-progress-label', `建议：${hint}`));
      s1.body.append(btn('重新准备', 'button button-primary', handleBuildGolden, { disabled: busy || Boolean(pollError), key: 'setup:build' }));
    } else {
      s1.body.append(btn('开始准备', 'button button-primary', handleBuildGolden, { disabled: busy || Boolean(pollError), key: 'setup:build' }));
    }
    ol.append(s1.li);
    ol.append(stepItem(2, '新建第一台电脑', '运行环境准备好以后，几秒就能建好一台。', '').li);
    ol.append(stepItem(3, '打开桌面，登录 Claude', '桌面里已经装好 Chromium 浏览器和 Claude。', '').li);
    box.append(ol);

    const alt = el('p', 'debian-setup-alt');
    alt.append(el('span', '', '需要完整的 macOS？'), btn('新建 macOS 虚拟机（兼容，较慢）', 'text-button', () => openMacOSFlow(null), { key: 'setup:mac' }));
    box.append(alt);
    bar.append(box);
  }

  function renderAdvancedMenu(f) {
    const key = 'engine:menu';
    const toggleKey = `${key}:toggle`;
    const menu = el('details', 'debian-menu debian-engine-menu');
    menu.dataset.dk = key;
    const summary = el('summary', 'button button-secondary debian-menu-toggle', '高级');
    summary.dataset.dk = toggleKey;
    const panel = el('div', 'debian-menu-panel');
    let status = '运行环境：读取失败';
    if (f) {
      const problems = [!f.goldenReady ? '系统模板没准备好' : '', f.missing.length ? `缺${f.missing.join('、')}` : ''].filter(Boolean);
      status = problems.length ? `运行环境：${problems.join('；')}` : '运行环境：正常';
    }
    panel.append(el('p', 'debian-menu-status', status));
    const appVersion = (document.getElementById('app-version')?.textContent || '').trim();
    const versions = [
      appVersion ? `Gold ${appVersion}` : '',
      f?.eng.debian_version ? `Debian ${f.eng.debian_version}` : '',
      f?.eng.mihomo_version ? `代理组件 ${f.eng.mihomo_version}` : '',
    ].filter(Boolean).join(' · ');
    if (versions) panel.append(el('p', 'debian-menu-status muted', versions));
    const dis = busy || Boolean(f?.building);
    const items = [];
    if (f?.goldenReady) items.push(['重新准备运行环境', handleBuildGolden]);
    items.push(['导入已有的系统模板', handleImportGolden], ['检查运行环境', handlePrepareTools]);
    for (const [label, fn] of items) {
      panel.append(btn(label, 'debian-menu-item', () => runFromMenu(menu, toggleKey, fn), { disabled: dis, key: `${key}:${label}` }));
    }
    menu.append(summary, panel);
    return menu;
  }

  function renderSidebar(vms, known) {
    const nav = document.getElementById('debian-navigation');
    const total = document.getElementById('debian-total');
    if (total) total.textContent = known ? String(vms.length).padStart(2, '0') : '—';
    if (!nav) return;
    nav.replaceChildren();
    for (const vm of vms) {
      const selected = vm.name === selectedDebian;
      const item = btn('', selected ? 'nav-vm selected' : 'nav-vm', () => revealCard(vm.name), { key: `nav:${JSON.stringify(String(vm.name))}` });
      item.setAttribute('aria-current', String(selected));
      const dotState = vm.state === 'running' ? 'running' : ((vm.state === 'unknown' || vm.state === 'orphaned') ? 'error' : (vm.state === 'stopped' ? '' : 'suspended'));
      const dot = el('span', `nav-state ${dotState}`);
      dot.setAttribute('aria-hidden', 'true');
      item.append(el('span', 'nav-symbol', '▤'), el('span', 'nav-name', vm.name), dot);
      item.setAttribute('aria-label', `${vm.name}，${chipFor(vm).textContent}`);
      nav.append(item);
    }
  }

  function selectDebian(name) {
    if (name === selectedDebian) return;
    selectedDebian = name;
    window.dispatchEvent(new CustomEvent('debian-selection', { detail: name }));
    renderSidebar(lastData?.vms || [], Boolean(lastData));
  }

  window.addEventListener('macos-selection', () => selectDebian(null));

  function revealCard(name) {
    const card = document.getElementById(`debian-card-${slug(name)}`);
    if (!card) return;
    selectDebian(name);
    const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    card.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'center' });
    card.classList.add('is-highlight');
    setTimeout(() => card.classList.remove('is-highlight'), 1600);
    const primary = card.querySelector('.debian-card-actions .button-primary:not(:disabled)');
    if (primary) primary.focus({ preventScroll: true });
  }

  function syncTopButton() {
    // Creating a macOS VM must not depend on the Debian engine answering.
    const top = document.getElementById('debian-new-top');
    if (top) top.disabled = !currentToken() || busy;
  }

  function renderBar(bar, topMenu, ctx) {
    bar.replaceChildren();
    if (topMenu) topMenu.replaceChildren();
    if (!ctx.token) return;
    if (!lastData) {
      if (pollError) {
        bar.append(el('p', 'debian-engine-alert is-error', `读取轻量电脑的状态失败：${pollError}`));
        if (topMenu) topMenu.append(renderAdvancedMenu(null));
      }
      return;
    }
    const f = ctx.f;
    if (topMenu) topMenu.append(renderAdvancedMenu(f));
    if (pollError) bar.append(el('p', 'debian-engine-alert is-error', `状态同步中断，显示的可能不是最新状态：${pollError}`));

    if (!f.goldenReady && !ctx.vms.length) {
      renderSetup(bar, f);
      return;
    }
    const row = el('div', 'debian-engine-row');
    if (f.building) {
      const msg = el('div', 'debian-engine-alert');
      msg.append(buildProgress(f, f.goldenReady ? '正在重新准备运行环境：' : '正在准备运行环境：'));
      row.append(msg);
    } else if (!f.goldenReady) {
      // Existing computers stay visible even when the template is missing or unreadable.
      const msg = el('div', 'debian-engine-alert is-warn');
      msg.append(el('span', '', buildFailed(f)
        ? `运行环境上次没准备好：${f.build.message || f.build.error || '原因未知'}。已有的电脑照常显示，但暂时不能新建。`
        : '系统模板现在用不了（可能被删除或损坏）。已有的电脑照常显示，但暂时不能新建。'));
      msg.append(btn('准备运行环境', 'button button-secondary', handleBuildGolden, { disabled: busy || Boolean(pollError), key: 'engine:build' }));
      row.append(msg);
    } else if (f.missing.length) {
      const msg = el('div', 'debian-engine-alert is-warn');
      msg.append(el('span', '', `运行环境缺少${f.missing.join('、')}，电脑可能启动不了。`));
      msg.append(btn('检查并修复', 'button button-secondary', handlePrepareTools, { disabled: busy || Boolean(pollError), key: 'engine:fix' }));
      row.append(msg);
    }
    if (row.childElementCount) bar.append(row);
  }

  function renderList(list, ctx, rebuild) {
    if (rebuild) {
      list.replaceChildren();
      cardSigs.clear();
      if (!ctx.token || !lastData) return;
      if (!ctx.vms.length) {
        if (ctx.f.goldenReady) {
          const empty = el('div', 'debian-empty');
          empty.append(
            el('strong', '', '还没有电脑'),
            el('p', '', '几秒就能建好一台。建好后点「启动」，再点「打开桌面」。'),
            btn('新建第一台电脑', 'button button-primary', openCreateModal, { disabled: busy || Boolean(pollError), key: 'empty:create' }),
          );
          list.append(empty);
        }
        return;
      }
      for (const vm of ctx.vms) {
        list.append(renderCard(vm));
        cardSigs.set(vm.name, cardModel(vm));
      }
      return;
    }
    // Same set of computers in the same order: replace only the cards whose visible content changed.
    for (const vm of ctx.vms) {
      const sig = cardModel(vm);
      if (cardSigs.get(vm.name) === sig) continue;
      const old = document.getElementById(`debian-card-${slug(vm.name)}`);
      const fresh = renderCard(vm);
      if (old) old.replaceWith(fresh);
      else list.append(fresh);
      cardSigs.set(vm.name, sig);
    }
  }

  function render(force = false) {
    const bar = document.getElementById('debian-engine-bar');
    const list = document.getElementById('debian-vm-list');
    const topMenu = document.getElementById('debian-topbar-menu');
    if (!bar || !list) return;

    const token = Boolean(currentToken());
    const vms = Array.isArray(lastData?.vms) ? lastData.vms : [];
    if (selectedDebian !== null && !vms.some((vm) => vm.name === selectedDebian)) selectDebian(null);
    const f = lastData ? engineFlags() : null;
    const ctx = { token, vms, f };
    syncTopButton();

    const focusKey = document.activeElement?.dataset?.dk || '';
    const openMenus = new Set([...document.querySelectorAll('details[open][data-dk]')].map((d) => d.dataset.dk));

    const nSig = JSON.stringify([token, Boolean(lastData), vms.map((v) => [v.name, v.state, Boolean(v.vnc_ready)])]);
    if (force || nSig !== navSig) {
      navSig = nSig;
      renderSidebar(vms, token && Boolean(lastData));
    }

    const appVersion = (document.getElementById('app-version')?.textContent || '').trim();
    const bSig = JSON.stringify([token, Boolean(lastData), pollError, busy, appVersion, vms.length > 0, f && [
      f.goldenReady, f.missing, f.building, f.eng.debian_version || '', f.eng.mihomo_version || '',
      f.build ? [f.build.phase, f.build.progress, f.build.message, f.build.error, Boolean(f.build.active)] : null,
    ]]);
    if (force || bSig !== barSig) {
      barSig = bSig;
      renderBar(bar, topMenu, ctx);
    }

    const lSig = JSON.stringify([token, Boolean(lastData), busy, Boolean(pollError), Boolean(f?.goldenReady), vms.map((v) => v.name)]);
    const rebuild = force || lSig !== listSig;
    listSig = lSig;
    renderList(list, ctx, rebuild);

    for (const key of openMenus) {
      const d = findByKey(key);
      if (d && d.tagName === 'DETAILS') d.open = true;
    }
    restoreFocus(focusKey);
    syncTartGroup();
  }

  function syncStoppingTimers(vms) {
    const now = Date.now();
    const activeStopping = new Set();
    for (const vm of vms) {
      if (vm.state === 'stopping') {
        activeStopping.add(vm.name);
        if (!stoppingSince.has(vm.name)) stoppingSince.set(vm.name, now);
      }
    }
    for (const name of stoppingSince.keys()) {
      if (!activeStopping.has(name)) stoppingSince.delete(name);
    }
  }

  async function refresh(force = false) {
    if (!force && document.hidden) return;
    if (refreshInFlight) {
      if (!force) return refreshInFlight;
      await refreshInFlight;
    }
    if (!currentToken()) {
      render();
      return;
    }
    const seq = ++refreshSeq;
    const task = (async () => {
      try {
        const data = await req('/api/debian/state');
        if (seq !== refreshSeq) return;
        lastData = data;
        syncStoppingTimers(Array.isArray(data?.vms) ? data.vms : []);
        pollError = '';
      } catch (err) {
        if (seq !== refreshSeq) return;
        pollError = err.message || '无法刷新状态';
      }
      render();
    })();
    refreshInFlight = task;
    try {
      await task;
    } finally {
      if (refreshInFlight === task) refreshInFlight = null;
    }
  }

  // macOS (Tart) group.
  // - Hidden when there are no macOS VMs, no macOS job banner, and the Debian side answered fine
  //   (if the Debian side fails, the macOS create button must stay reachable).
  // - First data: open only if a macOS VM is running. After the user folds or opens it, their
  //   choice wins; a job banner that newly appears opens it once (banners can stay visible for good).
  let tartDecided = false;
  let tartUserChose = false;
  let lastJobVisible = false;
  function syncTartGroup() {
    const group = document.getElementById('tart-group');
    if (!group) return;
    const navLabel = document.querySelector('.nav-label-secondary');
    const nav = document.getElementById('vm-navigation');
    if (!currentToken()) {
      group.hidden = false;
      if (navLabel) navLabel.hidden = false;
      if (nav) nav.hidden = false;
      if (!tartUserChose) group.open = false;
      return;
    }
    const total = parseInt((document.getElementById('vm-total')?.textContent || '').trim(), 10);
    const running = parseInt((document.getElementById('running-count')?.textContent || '').trim(), 10);
    const jobVisible = ['build-job', 'initialization-job'].some((id) => {
      const n = document.getElementById(id);
      return n && !n.hidden;
    });
    const debianOk = Boolean(lastData) && !pollError;
    group.hidden = debianOk && Number.isFinite(total) && total === 0 && !jobVisible;
    if (navLabel) navLabel.hidden = group.hidden;
    if (nav) nav.hidden = group.hidden;
    if (!tartDecided && Number.isFinite(running)) {
      if (!tartUserChose) group.open = running > 0 || jobVisible;
      tartDecided = true;
    }
    if (jobVisible && !lastJobVisible) group.open = true;
    lastJobVisible = jobVisible;
  }

  function showTartDetail() {
    const group = document.getElementById('tart-group');
    if (!group) return;
    group.hidden = false;
    group.open = true;
    tartDecided = true;
    tartUserChose = true;
    const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    requestAnimationFrame(() => document.getElementById('workspace-detail')?.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' }));
  }

  window.addEventListener('DOMContentLoaded', () => {
    document.getElementById('debian-new-top')?.addEventListener('click', openCreateModal);

    // A macOS VM picked in the sidebar must be visible even if its group is folded (app.js only
    // re-renders the detail panel, which lives inside the <details>).
    document.getElementById('vm-navigation')?.addEventListener('click', (ev) => {
      if (ev.target.closest('.nav-vm')) showTartDetail();
    });
    document.querySelector('#tart-group > summary')?.addEventListener('click', () => {
      tartUserChose = true;
      tartDecided = true;
    });

    // Close any open "⋯" menu on outside click or Escape.
    document.addEventListener('click', (ev) => {
      for (const d of document.querySelectorAll('.debian-menu[open]')) {
        if (!d.contains(ev.target)) d.open = false;
      }
    });
    document.addEventListener('keydown', (ev) => {
      if (ev.key !== 'Escape') return;
      for (const d of document.querySelectorAll('.debian-menu[open]')) {
        d.open = false;
        d.querySelector('summary')?.focus();
      }
    });

    const watch = new MutationObserver(syncTartGroup);
    for (const id of ['vm-total', 'running-count']) {
      const n = document.getElementById(id);
      if (n) watch.observe(n, { childList: true, characterData: true, subtree: true });
    }
    for (const id of ['build-job', 'initialization-job']) {
      const n = document.getElementById(id);
      if (n) watch.observe(n, { attributes: true, attributeFilter: ['hidden'] });
    }
    // app.js fills the version after us; redraw the toolbar menu once it changes.
    const version = document.getElementById('app-version');
    if (version) new MutationObserver(() => render()).observe(version, { childList: true, characterData: true, subtree: true });

    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) refresh();
    });
    window.addEventListener('gold-token-updated', () => {
      refresh(true);
    });

    render(true);
    refresh(true);
    setInterval(() => {
      if (!document.hidden) refresh();
    }, POLL_MS);
  });
})();
