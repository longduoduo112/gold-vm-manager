'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { mount } = require('../static/github-star.js');

function fixture() {
  const nodes = new Map(), calls = [], toasts = [], scheduled = new Map();
  const responses = [];
  let nextTimer = 0;
  function n(name = '') {
    if (!nodes.has(name)) nodes.set(name, {
      hidden: name === '', open: false, disabled: false, dataset: {}, textContent: '', listeners: {},
      addEventListener(event, fn) { this.listeners[event] = fn; },
      async click(event = {}) { return this.listeners.click?.(event); },
      showModal() { this.open = true; },
      close() { this.open = false; this.listeners.close?.(); },
      focus() {},
    });
    return nodes.get(name);
  }
  const browser = { navigator: { clipboard: { writeText: async () => {} } } };
  const controller = mount({
    document: { getElementById(id) { return n(id.replace(/^project-star-?/, '')); } },
    api: async (route, options) => {
      calls.push({ route, options });
      assert.ok(responses.length, 'unexpected request ' + route);
      const result = responses.shift();
      if (result instanceof Error) throw result;
      return result;
    },
    toast: text => toasts.push(text), browser,
    timers: {
      setTimeout(fn, ms) { scheduled.set(++nextTimer, { fn, ms }); return nextTimer; },
      clearTimeout(id) { scheduled.delete(id); },
    },
  });
  async function pending() {
    responses.push({ ok: true, status: 'idle', configured: true });
    await controller.open();
    responses.push({ ok: true, status: 'pending', flow_id: 'fixture-flow', user_code: 'ABCD-EFGH', retry_after: 5 });
    await controller.start();
  }
  async function tick() {
    assert.equal(scheduled.size, 1);
    const [id, item] = scheduled.entries().next().value;
    scheduled.delete(id);
    await item.fn();
  }
  return { n, browser, controller, calls, responses, toasts, scheduled, pending, tick };
}

test('opening the prompt neither authorizes nor hides it; start needs explicit consent', async () => {
  const f = fixture();
  f.responses.push({ ok: true, status: 'idle', configured: true });
  await f.controller.open();
  assert.equal(f.n().hidden, false);
  assert.equal(f.calls.length, 1);
  assert.equal(f.calls[0].route, '/api/project-star');
  assert.equal(f.scheduled.size, 0);
});

test('authorization waiting keeps the button visible and changes its reminder color state', async () => {
  const f = fixture(); await f.pending();
  assert.equal(f.n().hidden, false);
  assert.equal(f.n().dataset.state, 'waiting');
  assert.equal(f.n('code').textContent, 'ABCD-EFGH');
  assert.deepEqual(f.calls[1].options.body, { acknowledge_star: true });
  assert.equal([...f.scheduled.values()][0].ms, 5000);
});

test('confirmed Star closes the dialog and hides the button', async () => {
  const f = fixture(); await f.pending();
  f.responses.push({ ok: true, status: 'starred', persisted: true });
  await f.tick();
  assert.equal(f.n().hidden, true);
  assert.equal(f.n('dialog').open, false);
  assert.equal(f.scheduled.size, 0);
  assert.match(f.toasts[0], /已完成 Star/);
  await f.controller.refresh();
  assert.equal(f.calls.length, 3);
});

test('denial, expiry, failed Star and network errors never hide the prompt', async () => {
  for (const status of ['denied', 'expired', 'error', new Error('offline')]) {
    const f = fixture(); await f.pending();
    f.responses.push(status instanceof Error ? status : { ok: true, status });
    await f.tick();
    assert.equal(f.n().hidden, false);
    assert.equal(f.n().dataset.state, 'ready');
    assert.equal(f.scheduled.size, 0);
    assert.equal(f.toasts.length, 0);
  }
});

test('cancel stops polling and sends the exact flow identifier', async () => {
  const f = fixture(); await f.pending();
  f.responses.push({ ok: true, status: 'cancelled' });
  await f.controller.cancel();
  assert.equal(f.n().hidden, false);
  assert.equal(f.n('dialog').open, false);
  assert.equal(f.scheduled.size, 0);
  assert.deepEqual(f.calls.at(-1), { route: '/api/project-star/cancel',
    options: { method: 'POST', body: { flow_id: 'fixture-flow' }, timeout: 30000 } });
});

test('reopening with a stored success hides quietly without contacting GitHub', async () => {
  const f = fixture();
  f.responses.push({ ok: true, status: 'starred', persisted: true });
  await f.controller.refresh();
  assert.equal(f.n().hidden, true);
  assert.equal(f.calls.length, 1);
  assert.equal(f.calls[0].route, '/api/project-star');
  assert.equal(f.toasts.length, 0);
});

test('native login opens the fixed bridge without treating browser launch as Star', async () => {
  const f = fixture(); await f.pending();
  let prevented = false, body;
  f.browser.webkit = { messageHandlers: { openGitHubLogin: { postMessage: async value => { body = value; return true; } } } };
  await f.n('login').click({ preventDefault() { prevented = true; } });
  assert.equal(prevented, true);
  assert.deepEqual(body, {});
  assert.equal(f.n().hidden, false);
  assert.equal(f.calls.length, 2);
});

test('autoOpen shows the Star dialog once when unstarred and stays quiet once starred', async () => {
  const nodes = new Map(), responses = [];
  function n(name = '') {
    if (!nodes.has(name)) nodes.set(name, {
      hidden: name === '', open: false, disabled: false, dataset: {}, textContent: '', listeners: {},
      addEventListener(event, fn) { this.listeners[event] = fn; },
      showModal() { this.open = true; },
      close() { this.open = false; this.listeners.close?.(); },
      focus() {},
    });
    return nodes.get(name);
  }
  const ctrl1 = mount({
    document: { getElementById(id) { return n(id.replace(/^project-star-?/, '')); }, querySelector() { return null; } },
    api: async () => responses.shift(),
    toast() {},
    browser: { navigator: { clipboard: { writeText: async () => {} } } },
    timers: { setTimeout() { return 1; }, clearTimeout() {} },
    autoOpen: true,
  });
  responses.push({ ok: true, status: 'idle', configured: true });
  await ctrl1.refresh();
  assert.equal(n('dialog').open, true);

  // When already starred, autoOpen never opens the dialog
  nodes.clear();
  const ctrl2 = mount({
    document: { getElementById(id) { return n(id.replace(/^project-star-?/, '')); }, querySelector() { return null; } },
    api: async () => responses.shift(),
    toast() {},
    browser: { navigator: { clipboard: { writeText: async () => {} } } },
    timers: { setTimeout() { return 1; }, clearTimeout() {} },
    autoOpen: true,
  });
  responses.push({ ok: true, status: 'starred', persisted: true });
  await ctrl2.refresh();
  assert.equal(n('dialog').open, false);
  assert.equal(n().hidden, true);
});

test('closing or cancelling while disconnected or while start is in flight never traps the user', async () => {
  // 1. Cancel endpoint fails while disconnected: still clears flow and closes modal
  const f1 = fixture();
  await f1.pending();
  f1.responses.push(new Error('network disconnected'));
  await f1.controller.cancel();
  assert.equal(f1.n('dialog').open, false);
  assert.equal(f1.n().dataset.state, 'ready');
  assert.equal(f1.scheduled.size, 0);

  // 2. Escape / close while starting === true immediately closes and ignores late start response
  const nodes = new Map();
  function n(name = '') {
    if (!nodes.has(name)) nodes.set(name, {
      hidden: name === '', open: false, disabled: false, dataset: {}, textContent: '', listeners: {},
      addEventListener(event, fn) { this.listeners[event] = fn; },
      async click(event = {}) { return this.listeners.click?.(event); },
      showModal() { this.open = true; },
      close() { this.open = false; this.listeners.close?.(); },
      focus() {},
    });
    return nodes.get(name);
  }
  let resolveStart;
  const ctrl = mount({
    document: { getElementById(id) { return n(id.replace(/^project-star-?/, '')); } },
    api: async (route) => {
      if (route === '/api/project-star') return { ok: true, status: 'idle', configured: true };
      if (route === '/api/project-star/start') return new Promise(r => { resolveStart = r; });
      throw new Error('unexpected ' + route);
    },
    toast() {},
    browser: { navigator: { clipboard: { writeText: async () => {} } } },
    timers: { setTimeout() { return 1; }, clearTimeout() {} },
  });
  await ctrl.open();
  const startPromise = ctrl.start();
  assert.equal(n('close').disabled, false);
  assert.equal(n('cancel').disabled, false);
  // Trigger Escape cancel event while starting === true
  let prevented = false;
  n('dialog').listeners.cancel({ preventDefault() { prevented = true; } });
  assert.equal(prevented, true);
  assert.equal(n('dialog').open, false);
  // Late response from start must be ignored and not reopen or populate waiting state
  resolveStart({ ok: true, status: 'pending', flow_id: 'late-flow', user_code: 'LATE-CODE', retry_after: 5 });
  await startPromise;
  assert.equal(n('dialog').open, false);
  assert.equal(n().dataset.state, 'ready');
});

test('manual dismiss is persisted in localStorage to suppress repeat autoOpen while keeping manual open available', async () => {
  const store = new Map();
  const storage = {
    getItem: k => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => { store.set(k, String(v)); },
  };
  function makeInstance() {
    const nodes = new Map();
    const n = (name = '') => {
      if (!nodes.has(name)) nodes.set(name, {
        hidden: name === '', open: false, disabled: false, dataset: {}, textContent: '', listeners: {},
        addEventListener(event, fn) { this.listeners[event] = fn; },
        showModal() { this.open = true; },
        close() { this.open = false; this.listeners.close?.(); },
        focus() {},
      });
      return nodes.get(name);
    };
    const ctrl = mount({
      document: { getElementById(id) { return n(id.replace(/^project-star-?/, '')); }, querySelector() { return null; } },
      api: async () => ({ ok: true, status: 'idle', configured: true }),
      toast() {},
      browser: { localStorage: storage, navigator: { clipboard: { writeText: async () => {} } } },
      timers: { setTimeout() { return 1; }, clearTimeout() {} },
      autoOpen: true,
    });
    return { n, ctrl };
  }
  const first = makeInstance();
  await first.ctrl.refresh();
  assert.equal(first.n('dialog').open, true);
  await first.ctrl.cancel();
  assert.equal(first.n('dialog').open, false);
  assert.equal(first.n().hidden, false);

  // New session: autoOpen respects persisted dismissal, but manual open() still works
  const second = makeInstance();
  await second.ctrl.refresh();
  assert.equal(second.n('dialog').open, false);
  assert.equal(second.n().hidden, false);
  await second.ctrl.open();
  assert.equal(second.n('dialog').open, true);
});
