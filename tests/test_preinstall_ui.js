// Pure Node fixture DOM/handler tests. No server, browser, host config, VM or network.
// Run: node --test tests/test_preinstall_ui.js tests/test_offline_ui.js
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const ui = require('../static/preinstall.js');
const root = path.resolve(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'static/preinstall.js'), 'utf8');
const appSource = fs.readFileSync(path.join(root, 'static/app.js'), 'utf8');
const html = fs.readFileSync(path.join(root, 'static/index.html'), 'utf8');
const ID = 'a'.repeat(32);
const JOB_ID = 'b'.repeat(32);
const YAML_PATH = '/Users/operator/Private VPN/clash.yaml';
const UUID = '11111111-2222-4333-8444-555555555555';
const REALITY_KEY = Buffer.alloc(32, 1).toString('base64url');

function fixtureDOM() {
  const ids = new Map();
  class Element {
    constructor(tag) {
      this.tagName = tag.toUpperCase(); this.children = []; this.listeners = new Map();
      this.attributes = {}; this.value = ''; this.checked = false; this.disabled = false;
      this.hidden = false; this.open = false; this.type = ''; this._text = ''; this.parentNode = null;
    }
    set id(value) { this._id = value; ids.set(value, this); }
    get id() { return this._id; }
    set textContent(value) { this._text = String(value); this.children = []; }
    get textContent() { return this._text + this.children.map(n => n.textContent).join(''); }
    get childElementCount() { return this.children.length; }
    setAttribute(name, value) { this.attributes[name] = value; }
    append(...items) { for (const item of items) { item.parentNode = this; this.children.push(item); } }
    replaceChildren(...items) { this._text = ''; this.children = []; this.append(...items); }
    addEventListener(name, callback) { if (!this.listeners.has(name)) this.listeners.set(name, []); this.listeners.get(name).push(callback); }
    async fire(name) { const event = { target: this, preventDefault() { this.prevented = true; } }; await Promise.all((this.listeners.get(name) || []).map(fn => fn(event))); return event; }
    focus() {}
    showModal() { this.open = true; }
    close() { this.open = false; for (const fn of this.listeners.get('close') || []) fn({}); }
    remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter(n => n !== this); }
    click() { return this.fire('click'); }
  }
  const document = { createElement: tag => new Element(tag), getElementById: id => ids.get(id), body: new Element('body') };
  return document;
}
function capabilities() { return { ok: true, ready: true, checks: [{ id: 'native', ready: true, message: '已审核原生工具' }],
  supported_tuples: [['Darwin', 'arm64', '26.6.2']], applications: ui.APPS.map(name => ({ name, version: '1.2.3' })), limitations: ['不自动首次开机'] }; }
function validated(normalization = false) { return { ok: true, configuration_id: ID, configuration_stored_privately: true,
  vpn_connected: false, expires_in_seconds: 3600, summary: { node_count: 1, endpoint_count: 1, protocols: ['tuic'],
    warnings: normalization ? ['Uploaded routing rules were replaced by MATCH,PROXY.'] : [], normalization_required: normalization } }; }
function waitingJob(overrides = {}) {
  return { id: JOB_ID, mode: 'preinstall', phase: 'awaiting_vpn_configuration', name: 'new VM', published: false, ...overrides };
}
function fixture() {
  const document = fixtureDOM(), calls = [], downloads = [], busyEvents = [], jobs = [], queueModes = [];
  const context = { connected: true, active: false, waitingJob: null, names: ['existing VM'], host: { cpu_count: 10, memory_gib: 64 } };
  let now = 1000, submitting = false;
  const handlers = {
    '/api/preinstall/capabilities': () => capabilities(),
    '/api/preinstall/vpn/validate': () => validated(),
    '/api/preinstall/examples': () => ({ ok: true, yaml: 'proxies: [] # public example only\n', fields: { input_mode: 'fields', nodes: [] } }),
    '/api/preinstall/create': () => ({ ok: true, id: JOB_ID, phase: 'acquiring', mode: 'preinstall', name: 'new VM' }),
    '/api/preinstall/resume': () => ({ ok: true, job: waitingJob({ phase: 'vpn_resume_queued' }) }),
  };
  const controller = ui.mount({ document, getContext: () => ({ ...context, active: context.active || submitting }), clock: () => now,
    api: async (route, options = {}) => { calls.push({ route, options: JSON.parse(JSON.stringify(options)) }); return handlers[route](options); },
    onBusy: busy => { busyEvents.push(busy); submitting = busy; },
    onQueued: async (job, mode) => { jobs.push(job); queueModes.push(mode); },
    saveExample: (content, filename, mime) => downloads.push({ content, filename, mime }),
  });
  const n = key => document.getElementById('preinstall-' + key);
  async function set(key, value, event = 'input') { if (n(key).type === 'checkbox') n(key).checked = value; else n(key).value = value; await n(key).fire(event); }
  async function manual(open) { n('manual-fields').open = open; await n('manual-fields').fire('toggle'); }
  async function fill() {
    await manual(true);
    for (const [key, value] of Object.entries({ name: 'new VM', protocol: 'tuic', server: '8.8.8.8', port: '443', uuid: UUID, password: 'PRIVATE-password', sni: 'example.com' })) await set(key, value);
  }
  return { document, controller, n, set, manual, fill, calls, handlers, context, downloads, busyEvents, jobs, queueModes,
    wait(job = waitingJob()) { context.active = true; context.waitingJob = job; controller.update(); },
    tick: ms => { now += ms; controller.update(); } };
}
function fields(overrides = {}) { return { protocol: 'tuic', server: '8.8.8.8', port: '443', uuid: UUID, password: 'PRIVATE-password',
  sni: 'example.com', udp: true, security: 'tls', cipher: 'aes-128-gcm', ...overrides }; }

test('new entry/assets are separate from preserved restore-only flow', () => {
  assert.match(html, /id="preinstall-new"[^>]*>新建 VM 及预装软件/);
  assert.match(html, /<details id="create-advanced" class="preinstall-toolbar-more">[\s\S]*?高级选项[\s\S]*?id="new-vm"[^>]*>仅安装 VM[\s\S]*?<\/details>/);
  assert.doesNotMatch(html, /id="offline-validate"|>＋ 新建 VM</);
  assert.ok(html.indexOf('src="/preinstall.js"') < html.indexOf('src="/app.js"'));
  assert.match(html, /href="\/preinstall.css"/);
  assert.match(appSource, /window\.GoldPreinstall\.mount/);
  assert.match(appSource, /openBuild\(null, true\)/);
});

test('the optional download proxy is folded by default and resets on reopen', async () => {
  const f = fixture(); await f.controller.open();
  const settings = f.n('download-settings');
  assert.equal(settings.tagName, 'DETAILS');
  assert.equal(settings.open, false);
  assert.equal(settings.children[0].tagName, 'SUMMARY');
  assert.equal(settings.children[0].textContent, '高级下载设置');
  assert.equal(f.n('downloadProxy').parentNode.parentNode, settings);
  settings.open = true;
  await f.set('downloadProxy', 'http://127.0.0.1:19080');
  assert.equal(settings.children[0].textContent, '高级下载设置（已填写代理）');
  assert.equal(settings.children[0].textContent.includes('127.0.0.1'), false);
  f.n('dialog').close(); await f.controller.open();
  assert.equal(settings.open, false);
  assert.equal(f.n('downloadProxy').value, '');
  assert.equal(settings.children[0].textContent, '高级下载设置');
});

test('all supported form protocols produce precise reviewed schema, not transport guesses', () => {
  const tuic = ui.fieldSubmission(fields({ congestion: 'bbr', relay: 'native', alpn: 'h3' }), false).nodes[0];
  assert.equal(tuic['congestion-controller'], 'bbr'); assert.equal(tuic['disable-sni'], false);
  assert.deepEqual(tuic.alpn, ['h3']); assert.equal('client-fingerprint' in tuic, false);
  const vless = ui.fieldSubmission(fields({ protocol: 'vless', flow: 'xtls-rprx-vision', security: 'reality', realityKey: REALITY_KEY, shortId: '12ab', fingerprint: 'chrome' }), false).nodes[0];
  assert.equal(vless.network, 'tcp'); assert.equal(vless.tls, true); assert.equal(vless.servername, 'example.com');
  assert.deepEqual(vless['reality-opts'], { 'public-key': REALITY_KEY, 'short-id': '12ab' });
  assert.equal('password' in vless, false); assert.equal('sni' in vless, false);
  const trojan = ui.fieldSubmission(fields({ protocol: 'trojan' }), false).nodes[0];
  assert.equal(trojan.network, 'tcp'); assert.equal(trojan.tls, true); assert.equal('uuid' in trojan, false);
  for (const cipher of ['aes-128-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305']) {
    const ss = ui.fieldSubmission(fields({ protocol: 'ss', cipher }), false).nodes[0];
    assert.deepEqual(Object.keys(ss).sort(), ['type', 'server', 'port', 'udp', 'password', 'cipher'].sort());
  }
  const hy = ui.fieldSubmission(fields({ protocol: 'hysteria2', up: '10', down: '100', obfs: 'salamander', obfsPassword: 'PRIVATE-obfs' }), false).nodes[0];
  assert.equal(hy.up, 10); assert.equal(hy.down, 100); assert.equal(hy['obfs-password'], 'PRIVATE-obfs');
  assert.equal('uuid' in hy, false);
});

test('unsupported protocol/cipher, private/IPv6 endpoints, bad ports and insecure input rejected locally', () => {
  for (const overrides of [{ protocol: 'vmess' }, { protocol: 'ss', cipher: 'none' }, { port: '53' }, { port: '443.5' },
    { server: '127.0.0.1' }, { server: '192.168.1.1' }, { server: '203.0.113.1' }, { server: '::1' }, { server: 'https://node.example.com' },
    { uuid: '00000000-0000-0000-0000-000000000000' }, { protocol: 'vless', security: 'ws' }]) {
    assert.throws(() => ui.fieldSubmission(fields(overrides), false));
  }
  assert.throws(() => ui.fieldSubmission(fields({ server: 'vpn.example.com' }), false), /DNS/);
  assert.equal(ui.fieldSubmission(fields({ server: 'vpn.example.com' }), true).nodes[0].server, 'vpn.example.com');
});

test('dynamic protocol controls show only applicable fields without transmitting hidden secrets', async () => {
  const f = fixture(); await f.controller.open();
  await f.set('protocol', 'ss', 'change');
  assert.equal(f.n('uuid').parentNode.hidden, true); assert.equal(f.n('cipher').parentNode.hidden, false);
  assert.equal(f.n('sni').parentNode.hidden, true);
  await f.set('protocol', 'vless', 'change'); await f.set('security', 'reality', 'change');
  assert.equal(f.n('realityKey').parentNode.hidden, false); assert.equal(f.n('password').parentNode.hidden, true);
  await f.set('protocol', 'hysteria2'); await f.set('obfs', 'salamander');
  assert.equal(f.n('obfsPassword').parentNode.hidden, false); assert.equal(f.n('realityKey').parentNode.hidden, true);
});

test('validate sends raw submission only to fixed local endpoint; create sends only opaque id and explicit consents', async () => {
  const f = fixture(); await f.controller.open(); await f.fill(); await f.controller.validate();
  const check = f.calls.find(c => c.route.endsWith('/vpn/validate'));
  assert.equal(check.options.body.allow_resolve, false);
  assert.equal(check.options.body.submission.nodes[0].password, 'PRIVATE-password');
  assert.equal(f.n('submit').disabled, false);
  await f.n('submit').click();
  const create = f.calls.find(c => c.route.endsWith('/create'));
  assert.deepEqual(create.options.body, { name: 'new VM', cpu: 2, memory_gib: 4, disk_gib: 50, ipsw: 'reviewed', vpn_configuration_id: ID,
    download_loopback_proxy: null, acknowledge_preinstall: true, acknowledge_network_policy: true });
  assert.equal(JSON.stringify(create).includes('PRIVATE-password'), false);
  assert.equal(JSON.stringify(create).includes(UUID), false);
  assert.deepEqual(f.busyEvents, [true, false]); assert.equal(f.jobs.length, 1);
  assert.equal(f.n('password').value, ''); assert.equal(f.n('uuid').value, ''); assert.equal(f.n('dialog').open, false);
});

test('configuration changes invalidate the opaque id immediately and stale async responses are discarded', async () => {
  const f = fixture(); await f.controller.open(); await f.fill(); await f.controller.validate();
  await f.set('server', '9.9.9.9'); assert.equal(f.n('submit').disabled, true);
  let finish;
  f.handlers['/api/preinstall/vpn/validate'] = () => new Promise(resolve => { finish = resolve; });
  const pending = f.controller.validate();
  await f.set('password', 'CHANGED-during-request'); finish(validated()); await pending;
  assert.equal(f.n('submit').disabled, true);
  await f.n('submit').click();
  assert.equal(f.calls.filter(c => c.route.endsWith('/create')).length, 0);
});

test('one explicit final button authorizes listed changes, never an implicit form submit', async () => {
  const f = fixture(); f.handlers['/api/preinstall/vpn/validate'] = () => validated(true);
  await f.controller.open(); await f.fill(); await f.controller.validate();
  assert.equal(f.n('ackNormalization'), undefined);
  assert.equal(f.n('ackAutoconfigure'), undefined);
  assert.equal(f.n('normalization-note').hidden, false);
  assert.match(f.n('operation-note').textContent, /不覆盖或自动开机/);
  assert.equal(f.n('submit').type, 'button');
  assert.equal(f.n('submit').disabled, false);
  const implicit = await f.n('dialog').children[0].fire('submit');
  assert.equal(implicit.prevented, true);
  assert.equal(f.calls.filter(c => c.route.endsWith('/create')).length, 0);
  await f.n('submit').click();
  const payload = f.calls.find(c => c.route.endsWith('/create')).options.body;
  assert.equal(payload.acknowledge_normalization, true);
  assert.equal(payload.acknowledge_preinstall, true);
  assert.equal(payload.acknowledge_network_policy, true);
  assert.equal('acknowledge_guest_autoconfigure' in payload, false, 'nothing is configured inside the guest any more');
  assert.equal(f.n('normalization-note').hidden, true);
});

test('new VM disk shows its range and reason; only chosen integer GiB values reach create', async () => {
  const f = fixture();
  const disk = f.n('disk'), reason = f.n('disk-error');
  assert.deepEqual([disk.min, disk.max, disk.step, disk.value], ['30', '1024', '1', '50']);
  assert.equal(disk.parentNode.children[0].textContent, '磁盘（GiB）');
  assert.match(f.n('disk-note').textContent, /30–1024 GiB.*整数/);
  assert.match(f.n('dialog').textContent, /较小的磁盘.*macOS.*更新/);
  assert.match(f.n('dialog').textContent, /同一卷.*30 GiB.*缓存.*42 GiB.*导入.*62 GiB/);
  f.context.host.free_disk_gib = 1; // Displayed snapshot alone is not a size-policy gate.
  for (const [value, ok] of [[29, false], [30, true], [31, true], [49, true], [50, true], [1024, true], [1025, false], [30.5, false], ['', false]]) {
    if (!f.n('dialog').open) {
      await f.controller.open(); await f.set('name', 'new VM'); await f.set('deferVpn', true);
    }
    await f.set('disk', String(value));
    assert.equal(reason.hidden, ok, `disk ${value}`);
    assert.equal(f.n('submit').disabled, !ok);
    if (ok) {
      await f.n('submit').click();
      assert.equal(f.calls.at(-1).options.body.disk_gib, value);
    } else assert.match(reason.textContent, /磁盘容量无效.*30–1024 GiB.*整数/);
  }
  assert.deepEqual(f.calls.filter(c => c.route.endsWith('/create')).map(c => c.options.body.disk_gib), [30, 31, 49, 50, 1024]);
});

test('only new names, valid explicit local IPSW and credential-free loopback transport accepted', async () => {
  const f = fixture(); await f.controller.open(); await f.fill(); await f.controller.validate();
  await f.set('name', 'EXISTING VM'); assert.equal(f.n('submit').disabled, true);
  await f.set('name', 'new VM'); await f.set('imageMode', 'local');
  await f.set('ipsw', '../untrusted.ipsw'); assert.equal(f.n('submit').disabled, true);
  await f.set('ipsw', '/fixture/reviewed.ipsw'); assert.equal(f.n('submit').disabled, false);
  for (const proxy of ['http://user:password@127.0.0.1:9000', 'http://localhost:9000', 'http://127.0.0.1:9000/path', 'http://127.0.0.1:70000']) {
    await f.set('downloadProxy', proxy); assert.equal(f.n('submit').disabled, true);
  }
  await f.set('downloadProxy', 'http://127.0.0.1:19080'); assert.equal(f.n('submit').disabled, false);
  await f.n('submit').click();
  const payload = f.calls.find(c => c.route.endsWith('/create')).options.body;
  assert.equal(payload.ipsw, '/fixture/reviewed.ipsw'); assert.equal(payload.download_loopback_proxy, 'http://127.0.0.1:19080');
  assert.equal('source_vm' in payload, false); assert.equal('acknowledge_erase' in payload, false);
});

test('local YAML path is the default, has no file input, and is sent only to explicit validation', async () => {
  const f = fixture(); await f.controller.open(); await f.set('name', 'new VM');
  assert.equal(f.n('manual-fields').open, false);
  assert.equal(f.n('manual-fields').children[0].textContent, '手工填写');
  assert.equal(f.n('yaml-panel').hidden, false);
  assert.equal(f.n('yamlPath').type, 'text');
  assert.equal(f.n('yamlPath').parentNode.children[0].textContent, '本地 Clash YAML 绝对路径');
  assert.equal(f.n('upload'), undefined);
  assert.equal(f.controller.uploadFile, undefined);
  assert.doesNotMatch(source, /FileReader|\.files\b|yaml_text|type: 'file'/);
  await f.set('yamlPath', YAML_PATH);
  assert.deepEqual(f.calls, [{ route: '/api/preinstall/capabilities', options: {} }]);
  assert.equal(f.n('capability-blockers').hidden, true);
  assert.equal(f.n('submit').disabled, true);
  await f.n('validate').click();
  const call = f.calls.filter(c => c.route.endsWith('/vpn/validate')).at(-1);
  assert.deepEqual(call.options.body, { submission: { input_mode: 'yaml_path', path: YAML_PATH }, allow_resolve: false });
  assert.equal(f.n('submit').disabled, false);
  await f.manual(true);
  assert.equal(f.n('yaml-panel').hidden, true); assert.equal(f.n('submit').disabled, true);
  await f.manual(false);
  assert.equal(f.n('yaml-panel').hidden, false); assert.equal(f.n('submit').disabled, true);
  await f.n('validate').click(); await f.n('submit').click();
  assert.doesNotMatch(JSON.stringify(f.calls.at(-1)), /Private VPN|yaml_path/);
});

test('noncanonical, nonlocal, or non-YAML paths are rejected without any validation request', async () => {
  const f = fixture(); await f.controller.open();
  for (const value of ['', 'clash.yaml', '~/clash.yaml', 'file:///private/clash.yaml', '//server/clash.yaml',
    '/a//clash.yaml', '/a/../clash.yaml', '/a/./clash.yaml', '/a/clash.yaml\u0000', '/a/clash.yaml ', '/a/config.json']) {
    await f.set('yamlPath', value); await f.n('validate').click();
    assert.equal(f.n('error').hidden, false);
  }
  assert.equal(f.calls.filter(c => c.route.endsWith('/vpn/validate')).length, 0);
  assert.deepEqual(ui.submission({ mode: 'yaml', yamlPath: '/本地配置/Clash.YML' }), { input_mode: 'yaml_path', path: '/本地配置/Clash.YML' });
});

test('fixed public examples download without including current input or any URL query', async () => {
  const f = fixture(); await f.controller.open(); await f.fill();
  await f.controller.downloadExample('yaml'); await f.controller.downloadExample('fields');
  assert.equal(f.downloads.length, 2);
  assert.equal(f.downloads[0].filename, 'preinstall-node-example.yaml');
  assert.equal(f.downloads[1].filename, 'preinstall-node-example.json');
  assert.equal(JSON.stringify(f.downloads).includes('PRIVATE-password'), false);
  assert.ok(f.calls.every(c => !c.route.includes('?')));
  assert.ok(f.calls.filter(c => c.route.endsWith('/examples')).every(c => Object.keys(c.options).length === 0));
});

test('node expiry and disconnected or active lifecycle state disable creation', async () => {
  const f = fixture(); await f.controller.open(); await f.fill(); await f.controller.validate();
  f.context.active = true; f.controller.update(); assert.equal(f.n('submit').disabled, true);
  f.context.active = false; f.context.connected = false; f.controller.update(); assert.equal(f.n('submit').disabled, true);
  f.context.connected = true; f.controller.update(); assert.equal(f.n('submit').disabled, false);
  f.tick(3600 * 1000 + 1); assert.equal(f.n('submit').disabled, true);
});

test('missing complete applications or unavailable capabilities never enable credential submission', async () => {
  const f = fixture(); f.handlers['/api/preinstall/capabilities'] = () => ({ ...capabilities(), applications: capabilities().applications.slice(0, 3) });
  await f.controller.open(); await f.fill(); await f.controller.validate();
  assert.equal(f.calls.filter(c => c.route.endsWith('/vpn/validate')).length, 0);
  assert.equal(f.n('submit').disabled, true);
  assert.match(f.n('dialog').textContent, /4 个应用/);
});

test('validation errors and unknown warnings never render HTML or echo secret details', async () => {
  const f = fixture(); await f.controller.open(); await f.fill();
  f.handlers['/api/preinstall/vpn/validate'] = () => { throw new Error('<img src=x onerror=alert(1)> PRIVATE-password'); };
  await f.controller.validate();
  assert.equal(f.n('error').textContent.includes('PRIVATE-password'), false);
  assert.equal(f.n('error').textContent.includes('<img'), false);
  f.handlers['/api/preinstall/vpn/validate'] = () => { const v = validated(true); v.summary.warnings = ['<script>PRIVATE-password</script>']; return v; };
  await f.controller.validate();
  assert.equal(f.n('dialog').textContent.includes('PRIVATE-password'), false);
  assert.doesNotMatch(source, /innerHTML|outerHTML|insertAdjacentHTML|console\.|localStorage|sessionStorage/);
});

test('a validation response claiming VPN connection is not trusted as successful normalization', () => {
  assert.throws(() => ui.validateResponse({ ...validated(), vpn_connected: true }, 1000));
  assert.throws(() => ui.validateResponse({ ...validated(), configuration_id: 'http://user:secret@host' }, 1000));
});

test('failed create never auto-retries or retains a directly reusable id', async () => {
  const f = fixture(); await f.controller.open(); await f.fill(); await f.controller.validate();
  f.handlers['/api/preinstall/create'] = () => { throw new Error('network response uncertain'); };
  await f.n('submit').click();
  assert.equal(f.n('submit').disabled, true); assert.match(f.n('error').textContent, /先刷新任务状态/);
  await f.n('submit').click();
  assert.equal(f.calls.filter(c => c.route.endsWith('/create')).length, 1);
  assert.deepEqual(f.busyEvents, [true, false]);
});

test('closing dialog clears passwords, the YAML path and the selected input mode', async () => {
  const f = fixture(); await f.controller.open(); await f.set('yamlPath', YAML_PATH);
  await f.fill(); f.n('dialog').close();
  assert.equal(f.n('password').value, ''); assert.equal(f.n('uuid').value, ''); assert.equal(f.n('yamlPath').value, '');
  await f.controller.open(); assert.equal(f.n('manual-fields').open, false);
  await f.controller.validate();
  assert.equal(f.calls.filter(c => c.route.endsWith('/vpn/validate')).length, 0);
});

test('deferring hides and clears VPN input, invalidates old consents, and skips validation entirely', async () => {
  const f = fixture(); f.handlers['/api/preinstall/vpn/validate'] = () => validated(true);
  await f.controller.open();
  assert.equal(f.n('deferVpn').checked, false);
  await f.set('yamlPath', YAML_PATH); await f.fill(); await f.set('allowResolve', true);
  await f.controller.validate(); assert.equal(f.n('normalization-note').hidden, false);
  await f.set('downloadProxy', 'http://127.0.0.1:19080');
  await f.set('deferVpn', true);
  assert.equal(f.n('vpn-inputs').hidden, true);
  assert.equal(f.n('yamlPath').value, ''); assert.equal(f.n('yamlPath').disabled, true);
  assert.equal(f.n('password').value, ''); assert.equal(f.n('uuid').value, '');
  assert.equal(f.n('allowResolve').checked, false);
  assert.equal(f.n('manual-fields').open, false);
  assert.equal(f.n('normalization-note').hidden, true);
  assert.match(f.n('defer-note').textContent, /不会发布或开机，也不会配置客机网络/);
  assert.match(f.n('submit').textContent, /暂不配置 VPN/);
  assert.equal(f.n('submit').disabled, false);
  const cut = f.calls.length;
  await f.n('validate').click(); await f.controller.downloadExample('yaml');
  assert.equal(f.calls.length, cut);
  assert.equal((await f.n('dialog').children[0].fire('submit')).prevented, true);
  assert.equal(f.calls.length, cut);
  await f.n('submit').click();
  assert.deepEqual(f.calls.slice(cut), [{ route: '/api/preinstall/create', options: { method: 'POST', timeout: 30000,
    body: { name: 'new VM', cpu: 2, memory_gib: 4, disk_gib: 50, ipsw: 'reviewed', download_loopback_proxy: 'http://127.0.0.1:19080',
      acknowledge_preinstall: true, defer_vpn: true } } }]);
  assert.deepEqual(f.queueModes, [{ resumed: false, deferred: true }]);
  assert.equal(f.n('deferVpn').checked, false);
});

test('discarded validation cannot reappear after toggling defer off and on', async () => {
  const f = fixture(); await f.controller.open(); await f.set('name', 'new VM'); await f.set('yamlPath', YAML_PATH);
  let finish;
  f.handlers['/api/preinstall/vpn/validate'] = () => new Promise(resolve => { finish = resolve; });
  const pending = f.controller.validate();
  await f.set('deferVpn', true); await f.set('deferVpn', false);
  finish(validated(true)); await pending;
  assert.equal(f.n('yamlPath').value, '');
  assert.equal(f.n('normalization-note').hidden, true);
  assert.equal(f.n('submit').disabled, true);
  assert.doesNotMatch(f.n('summary').textContent, /已私有保存/);
  await f.n('submit').click();
  assert.equal(f.calls.filter(c => c.route.endsWith('/create')).length, 0);
});

test('a waiting job still allows the background preflight and an explicit path validation then single resume consent', async () => {
  for (const normalization of [false, true]) {
    const f = fixture(); f.wait();
    f.handlers['/api/preinstall/vpn/validate'] = () => validated(normalization);
    await f.controller.open();
    await f.controller.openResume('c'.repeat(32));
    assert.deepEqual(f.calls, []); assert.equal(f.n('dialog').open, false);
    await f.controller.openResume(JOB_ID);
    assert.deepEqual(f.calls, [{ route: '/api/preinstall/capabilities', options: {} }]);
    assert.equal(f.n('capability-blockers').hidden, true);
    assert.match(f.n('title').textContent, /继续配置 VPN · new VM/);
    assert.equal(f.n('name').parentNode.parentNode.hidden, true);
    assert.equal(f.n('deferVpn').parentNode.hidden, true);
    assert.equal(f.n('manual-fields').open, false);
    assert.equal(f.n('yaml-panel').hidden, false);
    assert.equal(f.n('validate').disabled, false);
    assert.equal(f.n('submit').disabled, true);
    await f.set('yamlPath', YAML_PATH);
    assert.equal(f.calls.length, 1);
    await f.n('validate').click();
    assert.deepEqual(f.calls[1].options.body, { submission: { input_mode: 'yaml_path', path: YAML_PATH }, allow_resolve: false });
    assert.equal(f.n('normalization-note').hidden, !normalization);
    assert.equal(f.n('submit').textContent, '同意并继续配置 VPN');
    assert.equal(f.n('submit').disabled, false);
    assert.equal((await f.n('dialog').children[0].fire('submit')).prevented, true);
    assert.equal(f.calls.length, 2);
    await f.n('submit').click();
    assert.deepEqual(f.calls[2], { route: '/api/preinstall/resume', options: { method: 'POST', timeout: 30000,
      body: { job_id: JOB_ID, vpn_configuration_id: ID, acknowledge_network_policy: true,
        ...(normalization ? { acknowledge_normalization: true } : {}) } } });
    assert.deepEqual(f.queueModes, [{ resumed: true, deferred: false }]);
    assert.deepEqual(f.jobs, [waitingJob({ phase: 'vpn_resume_queued' })]);
    assert.equal(f.n('dialog').open, false); assert.equal(f.n('yamlPath').value, '');
    assert.ok(f.calls.every(c => !c.route.includes('?')));
  }
});

test('resume rejects stale scope even with the same returned job ID, and clears stale validation and path', async () => {
  const f = fixture(); f.wait(); await f.controller.openResume(JOB_ID);
  f.handlers['/api/preinstall/vpn/validate'] = () => validated(true);
  await f.set('yamlPath', YAML_PATH); await f.n('validate').click();
  assert.equal(f.n('normalization-note').hidden, false);
  await f.set('yamlPath', '/private/changed.yml');
  assert.equal(f.n('normalization-note').hidden, true);
  let finish;
  f.handlers['/api/preinstall/vpn/validate'] = () => new Promise(resolve => { finish = resolve; });
  const pending = f.controller.validate();
  f.wait(waitingJob({ phase: 'resuming_vpn' }));
  f.wait(); // Observing the stale phase permanently invalidates this dialog scope.
  finish(validated(true)); await pending;
  assert.equal(f.n('yamlPath').value, '');
  assert.equal(f.n('validate').disabled, true);
  assert.equal(f.n('submit').disabled, true);
  assert.equal(f.n('normalization-note').hidden, true);
  assert.match(f.n('error').textContent, /待配置任务已变化/);
  await f.n('submit').click();
  assert.equal(f.calls.filter(c => c.route.endsWith('/resume')).length, 0);
  f.n('dialog').close(); await f.controller.openResume(JOB_ID);
  assert.equal(f.n('validate').disabled, false);
  assert.equal(f.n('submit').disabled, true);
});

test('resume does not accept an unexpected queued identity and never automatically reposts', async () => {
  const f = fixture(); f.wait(); await f.controller.openResume(JOB_ID);
  await f.set('yamlPath', YAML_PATH); await f.n('validate').click();
  f.handlers['/api/preinstall/resume'] = () => ({ ok: true, job: waitingJob({ id: 'c'.repeat(32), phase: 'vpn_resume_queued' }) });
  await f.n('submit').click(); await f.n('submit').click();
  assert.equal(f.n('dialog').open, true);
  assert.equal(f.n('submit').disabled, true);
  assert.match(f.n('error').textContent, /先刷新任务状态/);
  assert.equal(f.calls.filter(c => c.route.endsWith('/resume')).length, 1);
  assert.equal(f.jobs.length, 0);
});

function declaration(name) {
  const start = appSource.search(new RegExp('^  (?:async )?function ' + name + '\\(', 'm'));
  assert.ok(start >= 0, name);
  const end = appSource.indexOf('\n  }', start) + 4;
  return appSource.slice(start, end);
}

// Only production dialog handlers and fake DOM/state/requests; no backend or disks.
function growthFixture(bytes = 49 * 2 ** 30 + 512) {
  const doc = fixtureDOM(), $ = id => doc.getElementById(id);
  for (const [, tag, id] of html.matchAll(/<(\w+) id="(growth-[\w-]+)"/g)) doc.createElement(tag).id = id;
  const item = { id: '测试 VM', state: 'stopped', busy: false, disk_capacity_bytes: bytes, disk_growth_supported: true, allocated_gb: 9 };
  const posts = [], notices = [], reads = [];
  const s = { $, GIB: 2 ** 30, selectedVM: item.id, growthContext: null, busyVMs: new Set(), pollFlight: null, connected: true,
    state: { vms: [item] }, STATE_LABELS: {}, ACTION_LABELS: {}, buildActive: () => false, render() {}, toast: message => notices.push(message),
    api: async (route, options) => posts.push(JSON.parse(JSON.stringify([route, options]))), refresh: async () => reads.push('state'),
    el: (tag, cls, text) => { const e = doc.createElement(tag); if (text != null) e.textContent = text; return e; },
    actionButton: (label, icon, cls, handler, disabled) => { const b = doc.createElement('button'); b.textContent = label; b.disabled = disabled; b.addEventListener('click', handler); return b; },
  };
  vm.createContext(s);
  for (const name of ['vmById', 'activeShares', 'vmBusy', 'locked', 'stateLabel']) vm.runInContext(appSource.match(new RegExp('^  function ' + name + '\\(.*$', 'm'))[0], s);
  for (const name of ['number', 'renderMachine', 'mountGrowth', 'canGrowDisk', 'openGrowth', 'updateGrowthForm', 'submitGrowth']) vm.runInContext(declaration(name), s);
  s.mountGrowth();
  function entry() { return s.renderMachine(item).children.flatMap(row => row.children).find(b => b.textContent === '扩容磁盘…'); }
  async function target(value) { $('growth-target').value = String(value); await $('growth-target').fire('input'); }
  return { s, $, item, entry, target, posts, notices, reads };
}

test('disk expansion requires a supported selected stopped VM with exact capacity and no pending work', () => {
  const f = growthFixture();
  for (const change of [{ disk_growth_supported: false }, { disk_growth_supported: 'yes' }, { state: 'running' }, { state: 'suspended' },
    { busy: true }, { disk_capacity_bytes: null }, { disk_capacity_bytes: 0 }, { disk_capacity_bytes: 1024 * 2 ** 30 }]) {
    const saved = { ...f.item }; Object.assign(f.item, change);
    assert.equal(f.entry(), undefined); f.s.openGrowth(f.item.id); assert.equal(f.s.growthContext, null);
    Object.assign(f.item, saved);
  }
  f.s.connected = false; assert.equal(f.entry(), undefined); f.s.connected = true;
  f.s.selectedVM = 'other'; assert.equal(f.entry(), undefined); f.s.selectedVM = f.item.id;
  f.s.buildActive = () => true; assert.equal(f.entry(), undefined); f.s.buildActive = () => false;
  assert.ok(f.entry()); assert.deepEqual(f.posts, []);
});

test('expansion is an explicit once-only confirmation of total GiB against the exact current bytes', async () => {
  const GIB = 2 ** 30, f = growthFixture(50 * GIB - 512);
  await f.entry().click();
  assert.match(f.$('growth-title').textContent, /测试 VM/);
  assert.match(f.$('growth-current').textContent, new RegExp(`${50 * GIB - 512} 字节.*宿主已分配空间：9 GB`));
  assert.match(html, /建议先备份.*不在宿主机挂载或格式化.*客机内扩展 GPT 分区和 APFS 容器/);
  for (const [target, why] of [[29, /30–1024/], [49, /只能扩大.*至少为 50/], [50.1, /整数/], [1025, /30–1024/]]) {
    await f.target(target); assert.equal(f.$('growth-submit').disabled, true); assert.match(f.$('growth-error').textContent, why);
  }
  await f.target(50); assert.equal(f.$('growth-submit').disabled, false); assert.equal(f.$('growth-error').hidden, true);
  assert.match(html, /id="growth-submit"[^>]*type="button"/);
  assert.equal((await f.$('growth-form').fire('submit')).prevented, true); assert.deepEqual(f.posts, []);
  const send = f.s.api; let finish;
  f.s.api = (route, opts) => { send(route, opts); return new Promise(resolve => { finish = resolve; }); };
  const posting = f.$('growth-submit').click(); await f.s.submitGrowth();
  assert.deepEqual(f.posts, [[`/api/vms/${encodeURIComponent(f.item.id)}/expand-disk`, { method: 'POST',
    body: { target_gib: 50, expected_bytes: 50 * GIB - 512, acknowledge_growth: true } }]]);
  assert.equal(f.$('growth-target').disabled, true); assert.equal(f.$('growth-cancel').disabled, true);
  assert.equal((await f.$('growth-dialog').fire('cancel')).prevented, true); assert.equal(f.entry(), undefined);
  let drain; f.s.pollFlight = new Promise(resolve => { drain = resolve; });
  finish(); await Promise.resolve(); assert.deepEqual(f.reads, []);
  drain(); await posting;
  assert.deepEqual(f.reads, ['state']); assert.equal(f.$('growth-dialog').open, false); assert.equal(f.s.busyVMs.size, 0);
});

test('stale growth dialogs cannot recover their confirmation when state changes back', async () => {
  for (const change of [f => { f.item.disk_capacity_bytes += 512; }, f => { f.item.state = 'running'; }, f => { f.s.selectedVM = 'other'; }, f => { f.s.connected = false; }]) {
    const f = growthFixture(); await f.entry().click(); await f.target(1024);
    const bytes = f.item.disk_capacity_bytes;
    change(f); f.s.updateGrowthForm();
    assert.equal(f.$('growth-submit').disabled, true); assert.match(f.$('growth-error').textContent, /已变化.*重新打开/);
    f.item.disk_capacity_bytes = bytes; f.item.state = 'stopped'; f.s.selectedVM = f.item.id; f.s.connected = true;
    f.s.updateGrowthForm(); await f.s.submitGrowth(); assert.deepEqual(f.posts, []);
  }
});

test('growth conflicts refresh authoritative capacity without local changes, retries, or silent errors', async () => {
  const f = growthFixture(50 * 2 ** 30), send = f.s.api;
  f.s.api = async (route, opts) => { await send(route, opts); throw new Error('容量冲突'); };
  await f.entry().click(); await f.target(50); assert.equal(f.$('growth-submit').disabled, true, 'no equal-size growth');
  await f.target(1024); await f.$('growth-submit').click();
  assert.deepEqual(f.reads, ['state']); assert.equal(f.item.disk_capacity_bytes, 50 * 2 ** 30);
  assert.equal(f.$('growth-dialog').open, true); assert.match(f.$('growth-error').textContent, /容量冲突.*核对/);
  assert.equal(f.$('growth-target').disabled, true); assert.equal(f.$('growth-submit').disabled, true);
  assert.equal(f.$('growth-cancel').disabled, false); assert.equal(f.s.busyVMs.size, 0);
  await f.s.submitGrowth(); assert.equal(f.posts.length, 1); assert.deepEqual(f.notices, []);
});

test('shared folders keep management actions but offer no host Claude command', () => {
  const choices = declaration('renderShares');
  for (const label of ['在 Finder 中显示', '编辑', '启用', '停用', '移除']) assert.ok(choices.includes(label));
  assert.match(choices, /客机目录：\/Volumes\/My Shared Files/);
  assert.doesNotMatch(appSource, /copyCommand|shellQuote|复制 Claude 命令|&& claude|主机 Claude Code/);
});

test('all active preinstall phases and existing offline recovery lock VM actions and builds', () => {
  const sandbox = { state: {}, preinstallBusy: false };
  vm.createContext(sandbox); vm.runInContext(declaration('buildActive'), sandbox);
  for (const phase of ['acquiring', 'installing', 'awaiting_vpn_configuration', 'vpn_resume_queued', 'resuming_vpn', 'preparing_runtime', 'publishing']) {
    sandbox.state.build_job = { mode: 'preinstall', phase }; assert.equal(sandbox.buildActive(), true, phase);
  }
  sandbox.state.build_job = { phase: 'failed', recovery_required: true }; assert.equal(sandbox.buildActive(), true);
  sandbox.state.build_job = { phase: 'awaiting_offline_preinstall', offline_preinstall: { active: true } }; assert.equal(sandbox.buildActive(), true);
  sandbox.state.build_job = null; sandbox.preinstallBusy = true; assert.equal(sandbox.buildActive(), true);
  assert.match(appSource, /function locked\(vm\) \{ return !connected \|\| vmBusy\(vm\) \|\| buildActive\(\); \}/);
});

test('waiting build status offers only the matching continuation and disables it while disconnected or submitting', async () => {
  const region = { children: [], hidden: false, classList: { toggle() {} }, replaceChildren() { this.children = []; }, append(...v) { this.children.push(...v); } };
  const opened = [];
  const sandbox = { state: { build_job: waitingJob() }, selectedVM: 'other', $: () => region, el: (tag, cls, text) => ({ tag, text }),
    connected: true, preinstallBusy: false, preinstallUI: { openResume: async id => opened.push(id) }, window: { GoldPreinstall: ui },
    button: (text, cls, click, disabled) => ({ text, click, disabled }) };
  vm.createContext(sandbox);
  for (const name of ['waitingVpnJob', 'openWaitingVpnConfiguration', 'renderBuildJob']) vm.runInContext(declaration(name), sandbox);
  sandbox.renderBuildJob();
  assert.equal(region.hidden, false);
  assert.match(region.children.map(n => n.text).join(' '), /系统已恢复.*尚未配置客机网络.*尚未发布或启动/);
  const continuation = region.children.filter(n => n.click);
  assert.deepEqual(continuation.map(n => n.text), ['继续配置 VPN']); assert.deepEqual(opened, []);
  await continuation[0].click(); assert.deepEqual(opened, [JOB_ID]);
  sandbox.state.build_job = waitingJob({ id: 'c'.repeat(32) });
  await continuation[0].click(); assert.deepEqual(opened, [JOB_ID]);
  sandbox.state.build_job = waitingJob({ name: 'different VM' });
  await continuation[0].click(); assert.deepEqual(opened, [JOB_ID]);
  sandbox.state.build_job = waitingJob();
  sandbox.connected = false; sandbox.renderBuildJob(); assert.equal(region.children.at(-1).disabled, true);
  await region.children.at(-1).click(); assert.deepEqual(opened, [JOB_ID]);
  sandbox.connected = true; sandbox.preinstallBusy = true; sandbox.renderBuildJob(); assert.equal(region.children.at(-1).disabled, true);
  await region.children.at(-1).click(); assert.deepEqual(opened, [JOB_ID]);
  sandbox.preinstallBusy = false;
  for (const phase of ['vpn_resume_queued', 'resuming_vpn']) {
    sandbox.state.build_job = waitingJob({ phase });
    sandbox.renderBuildJob(); assert.equal(region.children.some(n => n.click), false);
  }
});

test('failed material preparation never mentions administrator access', () => {
  const region = { children: [], classList: { toggle() {} }, replaceChildren() { this.children = []; }, append(...v) { this.children.push(...v); } };
  const sandbox = { state: { build_job: { mode: 'preinstall', name: 'gg1', phase: 'failed',
    failed_phase: 'acquiring', failure_code: 'unsafe-tar-path', system_restored: false, message: '旧授权提示' } },
    selectedVM: '', $: () => region, el: (tag, cls, text) => ({ tag, text }),
    button: () => { throw new Error('Must not offer a startup action'); } };
  vm.createContext(sandbox); vm.runInContext(declaration('renderBuildJob'), sandbox);
  sandbox.renderBuildJob();
  const text = region.children.map(n => n.text).join(' ');
  assert.match(text, /材料准备失败.*Tart.*尚未创建虚拟磁盘/);
  assert.doesNotMatch(text, /管理员授权|亲自完成|旧授权提示/);
});

test('published/static-written job phases never claim connected VPN or automatically start a VM', () => {
  const region = { children: [], hidden: false, classList: { toggle() {} }, replaceChildren() { this.children = []; }, append(...v) { this.children.push(...v); } };
  const sandbox = { state: {}, selectedVM: 'other', $: () => region, el: (tag, cls, text) => ({ tag, text }),
    button: () => { throw new Error('No automatic startup action'); } };
  vm.createContext(sandbox); vm.runInContext(declaration('renderBuildJob'), sandbox);
  for (const phase of ['acquiring', 'preparing_runtime', 'publishing', 'awaiting_first_desktop_acceptance', 'failed']) {
    sandbox.state.build_job = { mode: 'preinstall', phase, name: 'new VM', vpn: { config_written: true }, progress: null };
    sandbox.renderBuildJob();
    const text = region.children.map(n => n.text).join(' ');
    assert.match(text, /一键预装/); assert.match(text, /不代表 VPN 已连通/); assert.match(text, /亲自完成/);
  }
  assert.doesNotMatch(source, /\/api\/vms\/.*\/action|action:\s*['"]start|source_vm|acknowledge_erase/);
});

function jobRegion() {
  return { children: [], hidden: false, classList: { toggle() {} }, replaceChildren() { this.children = []; }, append(...v) { this.children.push(...v); } };
}

function renderFailedJob(job, extra = {}) {
  const region = jobRegion();
  const buttons = [];
  const sandbox = Object.assign({ state: { build_job: job }, selectedVM: '', connected: true, $: () => region,
    el: (tag, cls, text) => ({ tag, cls, text }),
    button: (text, cls, click, disabled) => { const item = { text, click, disabled }; buttons.push(item); return item; } }, extra);
  vm.createContext(sandbox);
  vm.runInContext(declaration('renderBuildJob'), sandbox);
  sandbox.renderBuildJob();
  return { text: region.children.map(n => n.text).filter(Boolean).join('\n'), buttons: buttons.map(b => ({ text: b.text, disabled: b.disabled })) };
}

test('failed preinstall card names the failed step, explains the reason and keeps the raw codes', () => {
  const { text, buttons } = renderFailedJob({ id: JOB_ID, mode: 'preinstall', name: 'backup1', phase: 'failed',
    failed_phase: 'preparing_runtime', failure_code: 'installer-copy-mismatch', recovery_required: true, published: false,
    message: '预装未完成；保留所有暂存文件，不自动覆盖重试。请查看失败步骤。' });
  assert.match(text, /失败步骤：准备首次设置文件夹与受保护启动（preparing_runtime）/);
  assert.match(text, /原因：复制后的应用与已核验的原件不一致/);
  assert.match(text, /代码：installer-copy-mismatch/);
  assert.match(text, /不代表 VPN 已连通/);
  assert.doesNotMatch(text, /管理员授权|属主/);
  assert.equal(JSON.stringify(buttons), JSON.stringify([{ text: '归档此失败任务（保留暂存盘）', disabled: false }]));
  const agent = renderFailedJob({ id: JOB_ID, mode: 'preinstall', name: 'backup2', phase: 'failed',
    failed_phase: 'preparing_runtime', failure_code: 'guest-agent-changed', recovery_required: true, published: false });
  assert.match(agent.text, /原因：剪贴板组件 tart-guest-agent 与已核验的文件不一致/);
  assert.match(agent.text, /代码：guest-agent-changed/);
});

test('failure details fall back to phase labels and never invent a reason', () => {
  let view = renderFailedJob({ id: JOB_ID, mode: 'preinstall', name: 'n1', phase: 'failed', failed_phase: 'installing',
    failure_code: 'apple-restore-not-complete', recovery_required: true });
  assert.match(view.text, /失败步骤：离线安装系统（installing）/);
  assert.match(view.text, /代码：apple-restore-not-complete/);
  view = renderFailedJob({ id: JOB_ID, mode: 'preinstall', name: 'n3', phase: 'failed', failed_phase: 'mystery_phase',
    failure_code: 'unheard-of-code', recovery_required: false });
  assert.match(view.text, /失败步骤：mystery_phase/);
  assert.match(view.text, /代码：unheard-of-code/);
  assert.match(view.text, /原因：未归类/);
  assert.equal(view.buttons.length, 0, 'no archive action when nothing is locked');
  view = renderFailedJob({ id: JOB_ID, mode: 'preinstall', name: 'n4', phase: 'failed', failed_phase: 'publishing',
    failure_code: 'publication-registry-readback-failed', recovery_required: true, published: true });
  assert.equal(view.buttons.filter(b => b.text.startsWith('归档')).length, 0, 'a published job is never archived from the UI');
  view = renderFailedJob({ id: JOB_ID, mode: 'preinstall', name: 'n5', phase: 'failed', failed_phase: 'installing',
    failure_code: 'apple-restore-not-complete', recovery_required: true }, { connected: false });
  assert.equal(view.buttons[0].disabled, true);
  assert.doesNotMatch(appSource.slice(appSource.indexOf('function renderBuildJob'), appSource.indexOf('function openBuild')), /innerHTML/);
});

test('archiving a failed job is one click and sends only the job id and name', async () => {
  const nodes = new Map();
  const node = (id) => {
    if (!nodes.has(id)) nodes.set(id, { id, value: '', hidden: false, disabled: false, textContent: '', className: '', required: false,
      open: false, showModal() { this.open = true; }, close() { this.open = false; }, focus() {}, querySelectorAll() { return []; } });
    return nodes.get(id);
  };
  const calls = [];
  const sandbox = { $: node, connected: true, confirmContext: null, confirmBusy: false, buildActive: () => true,
    api: async (route, options) => { calls.push([route, options.method, options.body]); return { ok: true, stage_retained: true }; },
    refresh: async () => { calls.push(['refresh']); }, toast: () => {}, showError: (id, message) => { throw new Error(message); } };
  vm.createContext(sandbox);
  for (const name of ['openArchiveJob', 'submitConfirm']) vm.runInContext(declaration(name), sandbox);
  const job = { id: JOB_ID, mode: 'preinstall', name: 'backup1', phase: 'failed', recovery_required: true, published: false };
  sandbox.openArchiveJob(Object.assign({}, job, { recovery_required: false }));
  assert.equal(node('confirm-dialog').open, false, 'only locked failed jobs can be archived');
  sandbox.openArchiveJob(job);
  assert.equal(node('confirm-dialog').open, true);
  assert.match(node('confirm-description').textContent, /\.gold-manager-staging/);
  assert.match(node('confirm-description').textContent, /不会删除/);
  assert.equal(node('confirm-submit').disabled, false, 'no typed name: the button itself confirms');
  await sandbox.submitConfirm({ preventDefault() {} });
  assert.equal(JSON.stringify(calls[0]), JSON.stringify(['/api/preinstall/archive', 'POST', { job_id: JOB_ID, confirm_name: 'backup1' }]));
  assert.equal(node('confirm-dialog').open, false);
});

test('only a proven interrupted pre-disk download gets the record-only archive option', () => {
  const job = { id: JOB_ID, mode: 'preinstall', name: 'example', phase: 'interrupted',
    interrupted_download_archivable: true, published: false };
  assert.deepEqual(renderFailedJob(job).buttons.map(b => b.text), ['归档已中断的下载']);
  for (const delta of [{ phase: 'acquiring' }, { published: true }, { interrupted_download_archivable: false }]) {
    assert.equal(renderFailedJob({ ...job, ...delta }).buttons.filter(b => b.text.startsWith('归档')).length, 0);
  }
  const nodes = new Map();
  const node = id => { if (!nodes.has(id)) nodes.set(id, { showModal() { this.open = true; } }); return nodes.get(id); };
  const scope = { $: node, connected: true, confirmContext: null };
  vm.createContext(scope); vm.runInContext(declaration('openArchiveJob'), scope);
  scope.openArchiveJob(job);
  assert.equal(node('confirm-dialog').open, true);
  assert.equal(node('confirm-submit').textContent, '归档已中断的下载');
  assert.match(node('confirm-description').textContent, /尚未创建虚拟磁盘/);
  assert.match(node('confirm-description').textContent, /不删除共享下载缓存/);
});

test('no dialog asks to type a VM name, and the retired administrator pause is gone', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'static', 'index.html'), 'utf8');
  for (const id of ['confirm-name', 'confirm-input-group', 'delete-name', 'delete-erase-ack', 'build-confirm']) {
    assert.doesNotMatch(html, new RegExp(`id="${id}"`), id);
    assert.doesNotMatch(appSource, new RegExp(`'${id}'`), id);
  }
  assert.doesNotMatch(appSource, /\/api\/preinstall\/authorization|pausedAuthorization|authorization_retry/);
  assert.match(appSource, /body: \{ confirm_name: id, acknowledge_erase: true \}/);
});

test('a material failure names the product, explains the transfer cause and keeps the code', () => {
  const failed = (changes = {}) => renderFailedJob(Object.assign({ id: JOB_ID, mode: 'preinstall', name: 'bb1', phase: 'failed',
    failed_phase: 'acquiring', system_restored: false, failure_code: 'download-timeout', failed_product: 'ccbaga' }, changes));
  let view = failed();
  assert.match(view.text, /材料准备失败/);
  assert.match(view.text, /失败项目：CCBaga/);
  assert.match(view.text, /原因：30 秒内没有收到/);
  assert.match(view.text, /代码：download-timeout/);
  assert.doesNotMatch(view.text, /管理员授权|亲自完成/);
  view = failed({ failure_code: 'download-connection-lost', failed_product: 'clashVergeRev' });
  assert.match(view.text, /失败项目：Clash Verge/);
  assert.match(view.text, /连接被中断/);
  view = failed({ failure_code: 'downloading-failed', failed_product: '../x' });
  assert.doesNotMatch(view.text, /失败项目/, 'an unknown product is never shown');
  assert.match(view.text, /原因：未能识别具体原因/);
  assert.match(view.text, /代码：downloading-failed/);
  view = failed({ failure_code: 'host-disk-full', failed_product: undefined });
  assert.match(view.text, /磁盘空间不足/);
  view = failed({ failure_code: 'guest-agent-notarization-required', failed_product: undefined });
  assert.match(view.text, /原因：剪贴板组件 tart-guest-agent 没有通过 Apple 公证检查/);
  assert.match(view.text, /代码：guest-agent-notarization-required/);
});

test('the job card says whether application materials were reused or downloaded', () => {
  const job = (source) => ({ id: JOB_ID, mode: 'preinstall', name: 'bb2', phase: 'acquiring', materials_source: source });
  assert.match(renderFailedJob(job('reused')).text, /应用材料：复用本机已校验的缓存（本次已重新完整校验）/);
  assert.match(renderFailedJob(job('downloaded')).text, /应用材料：本次重新下载/);
  assert.doesNotMatch(renderFailedJob(job('elsewhere')).text, /应用材料/);
});

test('first setup starts on the normal network with its own one-click consent; marking it finished switches to protected starts', async () => {
  const nodes = new Map();
  const node = (id) => {
    if (!nodes.has(id)) nodes.set(id, { id, value: '', hidden: false, disabled: false, textContent: '', className: '', required: false,
      open: false, showModal() { this.open = true; }, close() { this.open = false; }, focus() {}, querySelectorAll() { return []; } });
    return nodes.get(id);
  };
  const calls = [];
  let current = { id: 'gold', state: 'stopped', preinstalled: { first_setup_pending: true, installers_share: true } };
  const sandbox = { $: node, connected: true, confirmContext: null, confirmBusy: false, lastActionError: '', busyVMs: new Set(),
    buildActive: () => false, locked: () => false, vmById: () => current, render: () => {},
    api: async (route, options) => { calls.push(JSON.stringify([route, options.method, options.body])); return { ok: true, message: 'ok' }; },
    refresh: async () => {}, toast: () => {}, showError: (id, message) => { throw new Error(message); } };
  vm.createContext(sandbox);
  vm.runInContext(appSource.match(/^ {2}const ACTION_LABELS = .*;$/m)[0].replace('const ', 'var '), sandbox);
  for (const name of ['openActionConfirm', 'submitConfirm', 'runAction']) vm.runInContext(declaration(name), sandbox);
  const submit = () => sandbox.submitConfirm({ preventDefault() {} });

  sandbox.openActionConfirm('gold', 'start');
  assert.equal(node('confirm-dialog').open, true);
  assert.match(node('confirm-description').textContent, /普通网络/);
  assert.match(node('confirm-description').textContent, /真实 IP/);
  assert.match(node('confirm-description').textContent, /标记首次设置完成/);
  assert.match(node('confirm-description').textContent, /gold-installers/);
  assert.match(node('confirm-description').textContent, /用 Finder 把应用拖进「应用程序」/);
  assert.doesNotMatch(node('confirm-description').textContent, /输入/);
  assert.equal(node('confirm-submit').textContent, '用普通网络启动首次设置');
  assert.equal(node('confirm-submit').disabled, false, 'one click confirms; no typed name');
  await submit();
  assert.equal(calls.pop(), JSON.stringify(['/api/vms/gold/action', 'POST', { action: 'start', confirm_name: 'gold', first_setup_normal_network: true }]));
  assert.equal(node('confirm-dialog').open, false);

  // A stale or forged call can never mix the two consents or target another VM.
  for (const args of [['gold', true, false], ['gold', true, true], ['gold ', false, true], [undefined, false, true]]) {
    assert.equal(await sandbox.runAction('gold', 'start', args[0], args[1], args[2]), false, JSON.stringify(args));
  }
  assert.equal(calls.length, 0);

  sandbox.openActionConfirm('gold', 'finish-first-setup');
  assert.match(node('confirm-description').textContent, /不能撤销/);
  assert.match(node('confirm-description').textContent, /连上节点/);
  await submit();
  assert.equal(calls.pop(), JSON.stringify(['/api/vms/gold/action', 'POST', { action: 'finish-first-setup' }]));

  current = { id: 'gold', state: 'stopped', preinstalled: { first_setup_pending: false, installers_share: true } };
  sandbox.openActionConfirm('gold', 'finish-first-setup');
  assert.equal(node('confirm-dialog').open, false, 'nothing to mark once first setup is finished');
  sandbox.openActionConfirm('gold', 'start');
  assert.equal(node('confirm-submit').textContent, '同意尝试受保护启动');
  assert.doesNotMatch(node('confirm-description').textContent, /普通网络启动首次设置|输入/);
  await submit();
  assert.equal(calls.pop(), JSON.stringify(['/api/vms/gold/action', 'POST', { action: 'start', confirm_name: 'gold', acknowledge_reviewed_unsigned_backend: true }]));
  assert.equal(await sandbox.runAction('gold', 'start', 'gold', false, true), false, 'no normal network once first setup is finished');
  assert.equal(calls.length, 0);

  const card = declaration('renderMachine');
  assert.match(card, /标记首次设置完成…/);
  assert.match(card, /首次设置 · 普通网络，未过滤/);
  assert.match(card, /network\.normal_network/);
  assert.match(card, /gold-installers/);
});

test('an older preinstalled VM keeps its own first-setup wording without the installers folder', () => {
  const nodes = new Map();
  const node = (id) => {
    if (!nodes.has(id)) nodes.set(id, { id, value: '', hidden: false, disabled: false, textContent: '', className: '', required: false,
      open: false, showModal() { this.open = true; }, close() { this.open = false; }, focus() {}, querySelectorAll() { return []; } });
    return nodes.get(id);
  };
  const sandbox = { $: node, connected: true, confirmContext: null, locked: () => false, buildActive: () => false,
    vmById: () => ({ id: 'bb1', state: 'stopped', preinstalled: { first_setup_pending: true, installers_share: false } }) };
  vm.createContext(sandbox);
  vm.runInContext(appSource.match(/^ {2}const ACTION_LABELS = .*;$/m)[0].replace('const ', 'var '), sandbox);
  vm.runInContext(declaration('openActionConfirm'), sandbox);
  sandbox.openActionConfirm('bb1', 'start');
  assert.match(node('confirm-description').textContent, /自动导入节点/);
  assert.doesNotMatch(node('confirm-description').textContent, /gold-installers/);
});

test('a VM that kept its nodes is the starting choice; validating sends only its name and creating sends only the id', async () => {
  const f = fixture(); f.context.nodeSources = ['first VM', 'second VM'];
  await f.controller.open();
  const source = f.n('nodeSource');
  assert.equal(source.parentNode.hidden, false);
  assert.deepEqual(source.children.map(o => [o.value, o.textContent]),
    [['', '填写新的节点'], ['first VM', '沿用「first VM」的节点'], ['second VM', '沿用「second VM」的节点']]);
  assert.equal(source.value, 'first VM');
  assert.equal(f.n('yaml-panel').hidden, true); assert.equal(f.n('manual-fields').hidden, true);
  assert.equal(f.n('validate').textContent, '沿用并校验这组节点（来源：first VM）');
  assert.equal(f.calls.some(c => c.route.endsWith('/vpn/validate')), false);
  await f.set('name', 'new VM');
  assert.equal(f.n('submit').disabled, true, 'copying still needs its own explicit validation');
  await f.controller.validate();
  const check = f.calls.find(c => c.route.endsWith('/vpn/validate'));
  assert.deepEqual(check.options.body, { submission: { input_mode: 'vm', vm: 'first VM' }, allow_resolve: false });
  assert.match(f.n('summary').textContent, /已沿用「first VM」的 1 个节点 \/ 1 个端点 · tuic/);
  assert.equal(f.n('submit').disabled, false);
  await f.n('submit').click();
  assert.deepEqual(f.calls.find(c => c.route.endsWith('/create')).options.body, { name: 'new VM', cpu: 2, memory_gib: 4, disk_gib: 50,
    ipsw: 'reviewed', vpn_configuration_id: ID, download_loopback_proxy: null, acknowledge_preinstall: true, acknowledge_network_policy: true });
});

test('choosing new nodes brings the YAML path back and drops the copied validation', async () => {
  const f = fixture(); f.context.nodeSources = ['first VM'];
  await f.controller.open(); await f.set('name', 'new VM'); await f.controller.validate();
  assert.equal(f.n('submit').disabled, false);
  await f.set('nodeSource', '', 'change');
  assert.equal(f.n('submit').disabled, true);
  assert.equal(f.n('yaml-panel').hidden, false); assert.equal(f.n('manual-fields').hidden, false);
  assert.equal(f.n('validate').textContent, '校验并私有保存节点');
  await f.set('yamlPath', YAML_PATH); await f.controller.validate();
  assert.deepEqual(f.calls.filter(c => c.route.endsWith('/vpn/validate'))[1].options.body,
    { submission: { input_mode: 'yaml_path', path: YAML_PATH }, allow_resolve: false });
  await f.set('nodeSource', 'first VM', 'change');
  assert.equal(f.n('submit').disabled, true, 'the YAML validation does not carry over to a copied source either');
});

test('without a VM to copy from the choice is hidden and the YAML path stays the default', async () => {
  const f = fixture(); await f.controller.open();
  assert.equal(f.n('nodeSource').parentNode.hidden, true); assert.equal(f.n('nodeSource').value, '');
  assert.equal(f.n('yaml-panel').hidden, false);
  assert.deepEqual(ui.nodeSources({ nodeSources: ['a', 'a', '', 7, null, 'x'.repeat(65)] }), ['a']);
  assert.deepEqual(ui.nodeSources({}), []);
  assert.throws(() => ui.submission({ mode: 'vm', nodeSource: 'other', sources: ['first VM'] }), /保存了节点配置/);
  assert.throws(() => ui.submission({ mode: 'vm', nodeSource: 'first VM' }), /保存了节点配置/);
});

test('copying never authorizes DNS resolution, and a source that disappears is deselected', async () => {
  const f = fixture(); f.context.nodeSources = ['first VM'];
  await f.controller.open(); await f.set('name', 'new VM');
  await f.set('nodeSource', '', 'change'); await f.set('allowResolve', true, 'change');
  await f.set('nodeSource', 'first VM', 'change');
  await f.controller.validate();
  assert.equal(f.calls.find(c => c.route.endsWith('/vpn/validate')).options.body.allow_resolve, false);
  assert.equal(f.n('submit').disabled, false);
  f.context.nodeSources = []; f.controller.update();
  assert.equal(f.n('nodeSource').value, ''); assert.equal(f.n('nodeSource').parentNode.hidden, true);
  assert.equal(f.n('submit').disabled, true);
  await f.n('submit').click();
  assert.equal(f.calls.filter(c => c.route.endsWith('/create')).length, 0);
});

test('a refused copy says so without pointing at a YAML path, and reopening starts from the copy again', async () => {
  const f = fixture(); f.context.nodeSources = ['first VM'];
  f.handlers['/api/preinstall/vpn/validate'] = () => { throw new Error('PRIVATE detail'); };
  await f.controller.open(); await f.set('name', 'new VM'); await f.controller.validate();
  assert.match(f.n('error').textContent, /无法沿用这台 VM 的节点.*填写新的节点/);
  assert.equal(f.n('error').textContent.includes('PRIVATE'), false);
  assert.equal(f.n('submit').disabled, true);
  await f.set('nodeSource', '', 'change');
  f.n('dialog').close(); await f.controller.open();
  assert.equal(f.n('nodeSource').value, 'first VM');
});

test('a waiting job can also continue with a copied configuration', async () => {
  const f = fixture(); f.context.nodeSources = ['first VM']; f.wait();
  await f.controller.openResume(JOB_ID);
  assert.equal(f.n('nodeSource').value, 'first VM');
  await f.controller.validate(); await f.n('submit').click();
  assert.deepEqual(f.calls.find(c => c.route.endsWith('/vpn/validate')).options.body,
    { submission: { input_mode: 'vm', vm: 'first VM' }, allow_resolve: false });
  assert.deepEqual(f.calls.find(c => c.route.endsWith('/resume')).options.body,
    { job_id: JOB_ID, vpn_configuration_id: ID, acknowledge_network_policy: true });
});

test('an already verified system image is announced instead of asking for a path again', async () => {
  const f = fixture(); await f.controller.open();
  assert.equal(f.n('image-note').hidden, true);
  f.n('dialog').close();
  f.handlers['/api/preinstall/capabilities'] = () => ({ ...capabilities(), restore_image_cached: true });
  await f.controller.open();
  assert.equal(f.n('imageMode').value, 'reviewed'); assert.equal(f.n('ipsw').parentNode.hidden, true);
  assert.equal(f.n('image-note').hidden, false);
  assert.match(f.n('image-note').textContent, /直接使用，不再下载，也不用选文件/);
  await f.set('imageMode', 'local', 'change');
  assert.match(f.n('image-note').textContent, /不必再选文件.*另存一份/);
  f.n('dialog').close();
  f.handlers['/api/preinstall/capabilities'] = () => ({ ...capabilities(), restore_image_cached: 'yes' });
  await f.controller.open();
  assert.equal(f.n('image-note').hidden, true, 'only an exact true counts');
});

test('the page offers only VMs that kept an installers folder as node sources', () => {
  assert.match(appSource, /nodeSources: \(state\?\.vms \|\| \[\]\)\.filter\(\(vm\) => vm\.preinstalled\?\.installers_share === true\)\.map\(\(vm\) => vm\.id\)/);
});

test('buildActive prioritizes backend active flag and covers all fallback active phases', () => {
  const sandbox = { state: {}, preinstallBusy: false };
  vm.createContext(sandbox);
  vm.runInContext(declaration('buildActive'), sandbox);
  // Backend boolean active takes priority over phase heuristics
  sandbox.state.build_job = { mode: 'preinstall', phase: 'unknown_future_phase', active: true };
  assert.equal(sandbox.buildActive(), true);
  sandbox.state.build_job = { mode: 'preinstall', phase: 'queued', active: false };
  assert.equal(sandbox.buildActive(), false);
  // Fallback covers all active phases when active boolean is omitted
  for (const phase of ['preinstalling', 'configuring_vpn', 'awaiting_system_authorization', 'verifying', 'awaiting_offline_preinstall']) {
    sandbox.state.build_job = { mode: 'preinstall', phase, published: false };
    assert.equal(sandbox.buildActive(), true, phase);
  }
  sandbox.state.build_job = { mode: 'offline_validate', phase: 'awaiting_offline_preinstall', offline_preinstall: { active: false } };
  assert.equal(sandbox.buildActive(), false);
});

test('dictionary lookups in app.js use Object.hasOwn and never leak Object.prototype properties', () => {
  const sandbox = { STATE_LABELS: { running: '运行中' }, vmBusy: () => false };
  vm.createContext(sandbox);
  vm.runInContext(appSource.match(/^  function stateLabel\(.*$/m)[0], sandbox);
  assert.equal(sandbox.stateLabel({ state: 'running' }), '运行中');
  assert.equal(sandbox.stateLabel({ state: 'toString' }), '未知状态');
  assert.equal(sandbox.stateLabel({ state: 'constructor' }), '未知状态');
  assert.equal(sandbox.stateLabel({ state: '__proto__' }), '未知状态');

  const protoJob = renderFailedJob({ id: JOB_ID, mode: 'preinstall', name: 'p1', phase: 'constructor', failed_phase: 'toString', failure_code: 'valueOf' });
  assert.doesNotMatch(protoJob.text, /function Object|native code/);
  assert.match(protoJob.text, /constructor/);
  assert.match(appSource, /Object\.hasOwn\(labels, d\.phase\)/);
  assert.match(appSource, /Object\.hasOwn\(messages, d\.code\)/);
});

test('defaultSave prefers native saveYamlTemplate bridge and falls back to Blob download', async () => {
  const doc = fixtureDOM();
  const sent = [];
  doc.defaultView = {
    webkit: {
      messageHandlers: {
        saveYamlTemplate: {
          postMessage: async payload => { sent.push(payload); return true; },
        },
      },
    },
  };
  await ui.defaultSave(doc, 'proxies: []\n', 'preinstall-node-example.yaml', 'text/yaml;charset=utf-8');
  assert.deepEqual(sent, [{ content: 'proxies: []\n', filename: 'preinstall-node-example.yaml' }]);
  assert.equal(doc.body.children.length, 0);

  // Without native bridge, fall back to anchor Blob download
  const browserDoc = fixtureDOM();
  browserDoc.defaultView = {};
  let clickedHref = '';
  let clickedDownload = '';
  const origCreate = browserDoc.createElement.bind(browserDoc);
  browserDoc.createElement = tag => {
    const el = origCreate(tag);
    el.click = () => { clickedHref = el.href; clickedDownload = el.download; };
    return el;
  };
  const origCreateObj = URL.createObjectURL;
  const origRevokeObj = URL.revokeObjectURL;
  const revoked = [];
  URL.createObjectURL = () => 'blob:test-yaml-url';
  URL.revokeObjectURL = u => revoked.push(u);
  try {
    await ui.defaultSave(browserDoc, 'proxies: []\n', 'preinstall-node-example.yaml', 'text/yaml;charset=utf-8');
    await new Promise(resolve => setTimeout(resolve, 10));
  } finally {
    URL.createObjectURL = origCreateObj;
    URL.revokeObjectURL = origRevokeObj;
  }
  assert.equal(clickedHref, 'blob:test-yaml-url');
  assert.equal(clickedDownload, 'preinstall-node-example.yaml');
  assert.deepEqual(revoked, ['blob:test-yaml-url']);
});
