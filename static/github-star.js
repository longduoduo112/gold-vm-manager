/* Optional project support: no GitHub request until explicit user consent. */
(function (root, factory) {
  const feature = factory();
  if (typeof module === 'object' && module.exports) module.exports = feature;
  else root.GoldProjectStar = feature;
})(typeof window === 'undefined' ? globalThis : window, function () {
  'use strict';

  function mount({ document, api, toast, browser = window, timers = window, autoOpen = false }) {
    const $ = (name) => document.getElementById('project-star' + (name ? '-' + name : ''));
    const button = $(''), dialog = $('dialog');
    if (!button || !dialog) return { refresh() {} };
    let flow = null, timer = null, generation = 0, starting = false, cancelling = false;
    let completed = false, checking = false, lastCheck = 0, autoPrompted = false;
    const DISMISSED_KEY = 'gold-project-star-dismissed';
    const messages = {
      denied: '你已取消 GitHub 授权。没有完成 Star，可重新尝试。',
      expired: '授权码已过期，请重新获取授权码。',
      cancelled: '已结束本次授权。',
      error: '未能确认 Star 成功。请检查网络后重新授权。',
    };

    function isDismissed() {
      try { return browser.localStorage?.getItem(DISMISSED_KEY) === '1'; }
      catch (_) { return false; }
    }
    function markDismissed() {
      try { browser.localStorage?.setItem(DISMISSED_KEY, '1'); }
      catch (_) { /* Private browsing / storage disabled. */ }
    }

    function stopTimer() { if (timer !== null) timers.clearTimeout(timer); timer = null; }
    function prompt(waiting = false) {
      button.dataset.state = waiting ? 'waiting' : 'ready';
      button.textContent = waiting ? '◷ 等待 GitHub 授权' : '☆ Star 支持项目';
      button.hidden = completed;
    }
    function finish(result) {
      if (result.status !== 'starred') return false;
      completed = true;
      flow = null;
      generation += 1;
      stopTimer();
      button.hidden = true;
      if (dialog.open) dialog.close();
      toast(result.persisted === false
        ? '已完成 Star，谢谢支持！本机未能保存提醒状态。'
        : '已完成 Star，谢谢支持！');
      return true;
    }
    function showState(result, poll = false) {
      if (finish(result)) return;
      const waiting = result.status === 'pending';
      flow = waiting ? result.flow_id : null;
      prompt(waiting);
      $('code-panel').hidden = !waiting;
      $('start').hidden = waiting;
      $('cancel').textContent = waiting ? '取消本次授权' : '暂不支持';
      if (waiting) {
        $('code').textContent = result.user_code;
        $('status').textContent = '请在 GitHub 完成授权；App 会自动点 Star，成功后关闭此窗口。';
        if (poll && dialog.open) schedule(result.retry_after);
      } else {
        stopTimer();
        $('code').textContent = '';
        $('status').textContent = (typeof result.status === 'string' && Object.hasOwn(messages, result.status))
          ? messages[result.status]
          : '授权仅用于本次 Star，App 不保存 GitHub 登录凭据。';
      }
    }
    function schedule(seconds) {
      stopTimer();
      const current = generation;
      timer = timers.setTimeout(async () => {
        timer = null;
        if (!flow || !dialog.open || current !== generation) return;
        try {
          const result = await api('/api/project-star/poll', { method: 'POST', body: { flow_id: flow }, timeout: 30000 });
          if (result.status === 'starred') finish(result);
          else if (current === generation && !cancelling) showState(result, true);
        } catch (_) {
          if (current === generation) {
            prompt(false);
            $('status').textContent = '暂时无法确认 Star 结果。请关闭后重试；按钮会在确认成功后隐藏。';
          }
        }
      }, Math.max(1, Number(seconds) || 5) * 1000);
    }

    async function refresh() {
      if (completed || checking || dialog.open || Date.now() - lastCheck < 30000) return;
      checking = true;
      try {
        const result = await api('/api/project-star');
        lastCheck = Date.now();
        // Restoring a local receipt is quiet; only a newly completed Star toasts.
        if (result.status === 'starred') { completed = true; button.hidden = true; }
        else {
          prompt(result.status === 'pending');
          if (autoOpen && !autoPrompted && !isDismissed() && !dialog.open && !document.querySelector?.('dialog[open]')) {
            autoPrompted = true;
            dialog.showModal();
            showState(result, true);
          }
        }
      } catch (_) { /* Optional support must never disrupt VM controls. */ }
      finally { checking = false; }
    }

    async function open() {
      if (completed || dialog.open) return;
      dialog.showModal();
      $('start').disabled = true;
      $('status').textContent = '正在读取授权状态…';
      try { showState(await api('/api/project-star'), true); }
      catch (_) { $('status').textContent = '无法连接本机服务，请检查连接后重试。'; }
      finally { $('start').disabled = false; }
    }

    async function start() {
      if (starting || cancelling || completed) return;
      starting = true;
      generation += 1;
      const current = generation;
      stopTimer();
      $('start').disabled = true;
      $('status').textContent = '正在获取 GitHub 授权码…';
      try {
        const result = await api('/api/project-star/start', {
          method: 'POST', body: { acknowledge_star: true }, timeout: 30000,
        });
        if (current !== generation || !dialog.open) return;
        showState(result, true);
        if (flow) $('login').focus();
      } catch (error) {
        if (current !== generation || !dialog.open) return;
        prompt(false);
        $('status').textContent = error.message || '无法开始授权，请稍后重试。';
      } finally {
        if (current === generation) {
          starting = false;
          $('start').disabled = false;
        }
      }
    }

    async function cancel() {
      markDismissed();
      generation += 1;
      stopTimer();
      starting = false;
      $('start').disabled = false;
      if (cancelling) {
        flow = null;
        prompt(false);
        if (dialog.open) dialog.close();
        return;
      }
      cancelling = true;
      const id = flow;
      flow = null;
      prompt(false);
      if (!id) {
        cancelling = false;
        if (dialog.open) dialog.close();
        return;
      }
      $('status').textContent = '正在结束本次授权…';
      try {
        const result = await api('/api/project-star/cancel', { method: 'POST', body: { flow_id: id }, timeout: 30000 });
        if (result && result.status === 'starred') finish(result);
      } catch (_) {
        // Backend unreachable or cancel failed: still clear local flow and close modal so user is never trapped.
      } finally {
        flow = null;
        cancelling = false;
        prompt(false);
        if (dialog.open) dialog.close();
      }
    }

    button.addEventListener('click', open);
    $('start').addEventListener('click', start);
    $('cancel').addEventListener('click', cancel);
    $('close').addEventListener('click', cancel);
    dialog.addEventListener('cancel', (event) => { event.preventDefault(); cancel(); });
    dialog.addEventListener('close', () => { stopTimer(); generation += 1; });
    $('copy').addEventListener('click', async () => {
      try { await browser.navigator.clipboard.writeText($('code').textContent); toast('授权码已复制。'); }
      catch (_) { $('status').textContent = '无法自动复制，请手动选中上方授权码，在 GitHub 输入。'; }
    });
    $('login').addEventListener('click', async (event) => {
      const bridge = browser.webkit?.messageHandlers?.openGitHubLogin;
      if (!bridge) return; // Standard browser: the fixed HTTPS link opens a new tab.
      event.preventDefault();
      try {
        if (await bridge.postMessage({}) !== true) throw new Error();
      } catch (_) { $('status').textContent = '无法打开浏览器，请手动打开 github.com/login/device 并输入上方授权码。'; }
    });
    return { refresh, open, start, cancel };
  }
  return { mount };
});
