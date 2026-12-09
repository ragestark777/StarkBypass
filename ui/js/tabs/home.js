import { invoke, showToast } from '../api.js';
import { icons } from '../icons.js';
import { appState, formatDuration, formatRate, formatTotal } from '../state.js';

const SERVICE_PROBES_UI_ENABLED = false;

function serviceMeta(name) {
  if (name === 'YouTube') return { icon: icons.youtube, bg: 'bg-red', sub: 'youtube.com' };
  if (name === 'Discord') return { icon: icons.discord, bg: 'bg-indigo', sub: 'discord.com' };
  return { icon: icons.telegram, bg: 'bg-blue', sub: 'web.telegram.org' };
}

export function bindHomeEvents(container, onRefreshAll) {
  if (container.dataset.bound === '1') return;
  container.dataset.bound = '1';

  container.addEventListener('click', async (e) => {
    const target = e.target.closest('button, [data-action], label');
    if (!target || !container.contains(target)) return;

    const action = target.dataset.action;

    if (action === 'toggle-vpn') {
      if (target.disabled) return;
      target.disabled = true;
      try {
        if (appState.status.state === 'connected' || appState.status.state === 'connecting') {
          appState.status = await invoke('stop_vpn');
          showToast('Туннель остановлен');
        } else {
          appState.status = await invoke('start_vpn');
          showToast('Запуск туннеля...');
        }
        renderHome(container);
      } catch (err) {
        appState.status.lastError = String(err);
        showToast(`Ошибка: ${err}`);
        renderHome(container);
      }
      return;
    }

    if (action === 'probe-services' && SERVICE_PROBES_UI_ENABLED) {
      if (appState.probing) return;
      appState.probing = true;
      renderHome(container);
      try {
        appState.probes = await invoke('probe_services');
        const okCount = appState.probes.filter((p) => p.ok).length;
        showToast(`Доступно: ${okCount} из ${appState.probes.length}`);
      } catch (err) {
        showToast(`Ошибка проверки: ${err}`);
      } finally {
        appState.probing = false;
        renderHome(container);
      }
      return;
    }

    if (action === 'toggle-tg-proxy') {
      if (target.disabled) return;
      target.disabled = true;
      const isRunning = Boolean(appState.status.tgProxy?.running);
      try {
        if (isRunning) {
          appState.status = await invoke('stop_tg_proxy');
          showToast('Telegram прокси остановлен');
        } else {
          appState.status = await invoke('start_tg_proxy');
          showToast(`Telegram прокси запущен (127.0.0.1:${appState.status.tgProxy?.port || 1443})`);
        }
        renderHome(container);
      } catch (err) {
        showToast(`Ошибка Telegram прокси: ${err}`);
        renderHome(container);
      }
      return;
    }

    if (action === 'apply-tg-proxy') {
      try {
        if (!appState.status.tgProxy?.running) {
          appState.status = await invoke('start_tg_proxy');
          renderHome(container);
        }
        await invoke('open_tg_proxy_link');
        showToast('Открываем настройки прокси в Telegram...');
      } catch (err) {
        showToast(`Не удалось открыть Telegram: ${err}`);
      }
      return;
    }

    if (action === 'test-tg-proxy') {
      if (appState.tgTest.testing) return;
      appState.tgTest = { testing: true, ok: null, message: 'Проверка...' };
      renderHome(container);
      try {
        const res = await invoke('test_tg_proxy');
        appState.tgTest = {
          testing: false,
          ok: Boolean(res?.ok),
          message: res?.message || (res?.ok ? 'Прокси доступен' : 'Недоступен'),
        };
        showToast(appState.tgTest.message);
      } catch (err) {
        appState.tgTest = { testing: false, ok: false, message: String(err) };
        showToast(`Ошибка теста: ${err}`);
      }
      renderHome(container);
      return;
    }

    if (action === 'toggle-warp') {
      if (target.disabled || appState.status.localOnly) return;
      target.disabled = true;
      const enabled = appState.status.warp?.enabled !== false;
      try {
        appState.status = await invoke('set_warp_enabled', { enabled: !enabled });
        showToast(!enabled ? 'Туннель YouTube включён' : 'Туннель YouTube выключен (Direct)');
        renderHome(container);
      } catch (err) {
        target.disabled = false;
        showToast(`Ошибка: ${err}`);
      }
      return;
    }

    if (action === 'open-settings-subpage') {
      const subpage = target.dataset.subpage;
      if (subpage) {
        window.dispatchEvent(
          new CustomEvent('stark:navigate', {
            detail: { tab: 'settings', subpage },
          })
        );
      }
      return;
    }

    if (action === 'auto-tune') {
      if (appState.autoTuning) return;
      appState.autoTuning = true;
      renderHome(container);
      showToast('Подбираем стратегию...');
      try {
        const report = await invoke('run_auto_tune');
        if (report?.services?.length) {
          const order = { YouTube: 0, Discord: 1, Telegram: 2 };
          appState.probes = report.services
            .filter((svc) => svc.serviceName in order)
            .sort((a, b) => order[a.serviceName] - order[b.serviceName]);
        }
        await onRefreshAll();
        showToast(
          `Выбрано: ${report.bestStrategyName} (${report.passedTargets}/${report.totalTargets})`
        );
      } catch (err) {
        appState.status.lastError = String(err);
        showToast(`Ошибка автоподбора: ${err}`);
      } finally {
        appState.autoTuning = false;
        renderHome(container);
      }
    }
  });
}

export function renderHome(container) {
  const s = appState.status;
  const isConnected = s.state === 'connected';
  const isConnecting = s.state === 'connecting';

  const stageClass = isConnected ? 'connected' : isConnecting ? 'connecting' : '';
  const statusText = isConnected
    ? `Подключено · ${s.strategyName || 'Авто'}`
    : isConnecting
      ? 'Подключение...'
      : 'Нажмите для подключения';

  const tg = s.tgProxy || {
    running: false,
    port: 1443,
    activeConnections: 0,
    bytesUp: 0,
    bytesDown: 0,
    lastError: null,
  };
  const tgSub = tg.running
    ? `127.0.0.1:${tg.port} · Активен (${tg.activeConnections || 0})`
    : tg.lastError
      ? `Ошибка: ${tg.lastError}`
      : `127.0.0.1:${tg.port} · Автономно`;
  const tgTest = appState.tgTest || { testing: false, ok: null, message: '' };

  const warp = s.warp || {
    enabled: true,
    state: 'disconnected',
    endpoint: null,
    profileMode: 'auto',
    activeProfile: s.networkType === 'cellular' ? 'cell' : 'wifi',
    h2Active: 0,
    h2Total: 0,
    rxBytes: 0,
    txBytes: 0,
    dedupTxBytes: 0,
  };
  const localOnly = Boolean(s.localOnly);
  const warpEffectiveOn = !localOnly && warp.enabled !== false;
  const warpSub = localOnly
    ? 'Только локально (без WARP)'
    : !warp.enabled
      ? 'Выкл (Direct)'
      : warp.state === 'connected'
        ? 'Активен'
        : warp.state === 'connecting'
          ? 'Подключение...'
          : warp.state === 'fallback'
            ? 'Локальный DPI'
            : 'Готов';

  container.innerHTML = `
    <section class="hero-section">
      <div class="power-stage ${stageClass}">
        <div class="power-ring power-ring-outer"></div>
        <div class="power-ring power-ring-mid"></div>
        <button class="power-btn" data-action="toggle-vpn" id="vpn-toggle-btn" type="button" aria-label="${isConnected ? 'Отключить' : 'Подключить'}">
          ${icons.power}
        </button>
      </div>
      <div class="hero-meta">
        <div class="hero-status ${isConnected ? 'connected' : ''}">${escapeHtml(statusText)}</div>
        ${isConnected ? `<div class="hero-sub tabular" id="session-timer">${formatDuration(s.connectedAtMs)}</div>` : ''}
        ${!isConnected && s.lastError ? `<div class="hero-error">${escapeHtml(s.lastError)}</div>` : ''}
      </div>
    </section>

    <div class="speed-grid">
      <div class="speed-card">
        <div class="speed-circle down">${icons.arrowDown}</div>
        <div class="speed-info">
          <span class="speed-label">Скачивание</span>
          <span class="speed-val tabular" id="rx-speed">${formatRate(s.rxBytesPerSec || 0)}</span>
          <span class="speed-total tabular" id="rx-total">Всего ${formatTotal(s.rxTotal || 0)}</span>
        </div>
      </div>
      <div class="speed-card">
        <div class="speed-circle up">${icons.arrowUp}</div>
        <div class="speed-info">
          <span class="speed-label">Отдача</span>
          <span class="speed-val tabular" id="tx-speed">${formatRate(s.txBytesPerSec || 0)}</span>
          <span class="speed-total tabular" id="tx-total">Всего ${formatTotal(s.txTotal || 0)}</span>
        </div>
      </div>
    </div>

    <section class="group-card">
      <div class="list-row">
        <div class="row-left">
          <span class="icon-badge ${tg.running ? 'bg-blue' : 'bg-gray'}">${icons.telegram}</span>
          <div class="row-text">
            <span class="row-title">Telegram прокси</span>
            <span class="row-sub tabular" id="tg-proxy-sub">${escapeHtml(tgSub)}</span>
          </div>
        </div>
        <div class="row-right">
          <button class="ios-switch ${tg.running ? 'on' : ''}" data-action="toggle-tg-proxy" id="tg-proxy-toggle" type="button" aria-label="Telegram прокси"></button>
        </div>
      </div>
      <div class="list-row">
        <div class="action-row-2">
          <button class="secondary-btn compact-row-btn" type="button" data-action="test-tg-proxy" id="tg-proxy-test-btn" ${tgTest.testing ? 'disabled' : ''}>
            ${icons.refresh}
            <span>${tgTest.testing ? 'Проверка...' : 'Проверить'}</span>
          </button>
          <button class="primary-btn compact-row-btn" type="button" data-action="apply-tg-proxy" id="tg-proxy-apply-btn">
            ${icons.telegram}
            <span>В Telegram</span>
          </button>
        </div>
      </div>
      ${
        tgTest.message
          ? `<div class="list-row"><span class="row-sub status-msg ${tgTest.ok === null ? '' : tgTest.ok ? 'ok' : 'fail'}">${escapeHtml(tgTest.message)}</span></div>`
          : ''
      }
    </section>

    <section class="group-card">
      <button class="row-btn list-row" type="button" data-action="open-settings-subpage" data-subpage="dpi-strategies" id="home-strategy-card">
        <div class="row-left">
          <span class="icon-badge bg-accent">${icons.shield}</span>
          <div class="row-text">
            <span class="row-title">Активная стратегия</span>
            <span class="row-sub">${escapeHtml(s.strategyName || 'Авто (Сбалансированный)')}</span>
          </div>
        </div>
        <div class="row-right">
          <span class="chevron">${icons.chevronRight}</span>
        </div>
      </button>

      <div class="list-row">
        <div class="row-left">
          <span class="icon-badge ${warpEffectiveOn ? 'bg-red' : 'bg-gray'}">${icons.youtube}</span>
          <div class="row-text">
            <span class="row-title">Туннель YouTube</span>
            <span class="row-sub">${escapeHtml(warpSub)}</span>
          </div>
        </div>
        <div class="row-right">
          <button class="ios-switch ${warpEffectiveOn ? 'on' : ''}" data-action="toggle-warp" id="home-warp-toggle" type="button" aria-label="Туннель YouTube" ${localOnly ? 'disabled' : ''}></button>
        </div>
      </div>
    </section>

    ${
      SERVICE_PROBES_UI_ENABLED
        ? `<section class="group-card">
      <div class="card-action-header">
        <h3>Проверка сервисов</h3>
        <button class="icon-btn ${appState.probing ? 'spinning' : ''}" data-action="probe-services" id="probe-refresh-btn" type="button" aria-label="Проверить">
          ${icons.refresh}
        </button>
      </div>
      ${appState.probes
        .map((p) => {
          const meta = serviceMeta(p.serviceName);
          const pillCls = p.latencyMs == null ? '' : p.ok ? 'ok' : 'fail';
          const pillText = appState.probing
            ? 'Проверка...'
            : p.ok && p.latencyMs != null
              ? `${p.latencyMs} мс`
              : p.latencyMs === null
                ? 'Не проверено'
                : 'Таймаут';
          return `
            <div class="list-row">
              <div class="row-left">
                <span class="icon-badge sm ${meta.bg}">${meta.icon}</span>
                <div class="row-text">
                  <span class="row-title">${escapeHtml(p.serviceName)}</span>
                  <span class="row-sub">${escapeHtml(meta.sub)}</span>
                </div>
              </div>
              <div class="row-right">
                <span class="ping-pill tabular ${pillCls}">${pillText}</span>
              </div>
            </div>
          `;
        })
        .join('')}
    </section>`
        : ''
    }

    <button class="primary-btn ${appState.autoTuning ? 'amber' : ''}" data-action="auto-tune" id="auto-tune-btn" type="button">
      ${appState.autoTuning ? icons.bolt : icons.sparkle}
      <span>${appState.autoTuning ? 'Подбор стратегии...' : 'Автоподбор стратегии'}</span>
    </button>
  `;
}

export function tickHomeDynamic(container) {
  const s = appState.status;
  const rx = container.querySelector('#rx-speed');
  const tx = container.querySelector('#tx-speed');
  const rxT = container.querySelector('#rx-total');
  const txT = container.querySelector('#tx-total');
  const timer = container.querySelector('#session-timer');

  if (rx) rx.textContent = formatRate(s.rxBytesPerSec || 0);
  if (tx) tx.textContent = formatRate(s.txBytesPerSec || 0);
  if (rxT) rxT.textContent = `Всего ${formatTotal(s.rxTotal || 0)}`;
  if (txT) txT.textContent = `Всего ${formatTotal(s.txTotal || 0)}`;
  if (timer && s.state === 'connected') {
    timer.textContent = formatDuration(s.connectedAtMs);
  }
  const tgSubEl = container.querySelector('#tg-proxy-sub');
  const tg = s.tgProxy;
  if (tgSubEl && tg && tg.running) {
    tgSubEl.textContent = `127.0.0.1:${tg.port} · Активен (${tg.activeConnections || 0})`;
  }
}

function escapeHtml(text) {
  return String(text ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}
