import { invoke, showToast } from '../api.js';
import { icons } from '../icons.js';
import { APP_VERSION, appState, formatTotal } from '../state.js';
import {
  ACCENT_PRESETS,
  THEME_OPTIONS,
  getAccentHex,
  getSavedAccent,
  getSavedTheme,
  getThemeLabel,
  setAccent,
  setTheme,
} from '../theme.js';

const DOH_PRESETS = [
  { id: 'cloudflare', short: 'Cloudflare', label: 'Cloudflare (1.1.1.1)', url: 'https://1.1.1.1/dns-query' },
  { id: 'quad9', short: 'Quad9', label: 'Quad9 (9.9.9.9)', url: 'https://9.9.9.9/dns-query' },
  { id: 'google', short: 'Google', label: 'Google (8.8.8.8)', url: 'https://8.8.8.8/dns-query' },
];

// Temporarily hidden from UI; kept for future re-enabling of hybrid SOCKS5 routing
const HYBRID_UI_ENABLED = false;

const ROUTE_MODES = [
  {
    id: 'youtube_tg',
    title: 'YouTube + Telegram',
    desc: 'YouTube и Telegram через SOCKS5',
    tags: ['YouTube + Telegram', 'По умолчанию'],
  },
  {
    id: 'tg_only',
    title: 'Только Telegram',
    desc: 'Только серверы Telegram через SOCKS5',
    tags: ['Только Telegram'],
  },
  {
    id: 'all_tun',
    title: 'Весь трафик TUN',
    desc: 'Весь трафик выбранных приложений через SOCKS5',
    tags: ['Весь TUN'],
  },
];

let draftCustom = null;
let draftHybrid = null;
let draftByeDpiParams = null;
let showByeDpiImportBox = false;
let draftByeDpiImportText = '';

function getHybridDraft() {
  if (draftHybrid) return draftHybrid;
  const cfg = appState.status.hybridConfig || {};
  return {
    enabled: Boolean(cfg.enabled),
    host: cfg.host || '127.0.0.1',
    port: Number(cfg.port) || 10808,
    username: cfg.username || '',
    password: cfg.password || '',
    routeMode: cfg.routeMode || 'youtube_tg',
  };
}

function getDraftOrActive() {
  if (draftCustom) return draftCustom;
  const active = appState.strategies.find((s) => s.id === appState.status.strategyId);
  return (
    active || {
      id: 'custom_manual',
      name: 'Пользовательская',
      isPreset: false,
      splitMode: 'sni',
      fragmentSize: 2,
      disorder: true,
      fakeTtl: 0,
      fakeRepeats: 0,
      fragDelayMs: 3,
      quicDrop: true,
      httpHostMod: true,
    }
  );
}

function presetBadge(id) {
  switch (id) {
    case 'auto_balanced':
      return { icon: icons.sparkle, bg: 'bg-blue' };
    case 'sni_soft':
      return { icon: icons.shield, bg: 'bg-green' };
    case 'fake_ttl_aggressive':
      return { icon: icons.bolt, bg: 'bg-amber' };
    case 'mobile_carrier':
      return { icon: icons.cellular, bg: 'bg-indigo' };
    case 'custom_manual':
      return { icon: icons.sliders, bg: 'bg-purple' };
    default:
      return { icon: icons.layers, bg: 'bg-cyan' };
  }
}

function getDohShortLabel(url) {
  const found = DOH_PRESETS.find((d) => d.url === url);
  return found ? found.short : 'Cloudflare';
}

function renderSubHeader(title, rightHtml = '') {
  return `
    <div class="sub-header">
      <div class="sub-header-left">
        <button class="back-btn" type="button" data-action="close-subpage" aria-label="Назад">
          ${icons.arrowLeft}
        </button>
        <h2 class="sub-title">${escapeHtml(title)}</h2>
      </div>
      ${rightHtml}
    </div>
  `;
}

export function bindSettingsEvents(container, { onNavigateSubpage, onCloseSubpage, onRefreshAll }) {
  if (container.dataset.bound === '1') return;
  container.dataset.bound = '1';

  container.addEventListener('click', async (e) => {
    const target = e.target.closest('button, [data-action]');
    if (!target || !container.contains(target)) return;

    const action = target.dataset.action;

    if (action === 'open-subpage') {
      const subpage = target.dataset.subpage;
      if (subpage) {
        onNavigateSubpage(subpage);
      }
      return;
    }

    if (action === 'close-subpage') {
      onCloseSubpage();
      return;
    }

    if (action === 'set-warp-profile') {
      if (target.disabled) return;
      const mode = target.dataset.profile;
      if (!mode) return;
      target.disabled = true;
      try {
        appState.status = await invoke('set_warp_profile', { mode });
        const label = mode === 'cell' ? 'CELL' : mode === 'wifi' ? 'WI-FI' : 'Авто';
        showToast(`Профиль сети: ${label}`);
        renderSettings(container);
      } catch (err) {
        target.disabled = false;
        showToast(`Ошибка профиля: ${err}`);
      }
      return;
    }

    if (action === 'set-quic-mode') {
      if (target.disabled) return;
      const mode = target.dataset.quic;
      if (!mode) return;
      const wantDrop = mode === 'drop';
      const curDrop = appState.status.quicDrop !== false;
      if (wantDrop === curDrop) return;
      target.disabled = true;
      try {
        appState.status = await invoke('set_quic_drop', { enabled: wantDrop });
        const stratItem = appState.strategies.find((s) => s.id === appState.status.strategyId);
        if (stratItem) stratItem.quicDrop = wantDrop;
        if (draftCustom) draftCustom = { ...draftCustom, quicDrop: wantDrop };
        showToast(wantDrop ? 'QUIC UDP:443: Drop' : 'QUIC UDP:443: Allow');
        renderSettings(container);
      } catch (err) {
        target.disabled = false;
        showToast(`Ошибка QUIC: ${err}`);
      }
      return;
    }

    if (action === 'set-route-mode-warp') {
      if (target.disabled) return;
      const mode = target.dataset.route;
      if (!mode) return;
      const wantTunnel = mode === 'tunnel';
      const curTunnel = appState.status.warp?.enabled !== false;
      if (wantTunnel === curTunnel) return;
      target.disabled = true;
      try {
        appState.status = await invoke('set_warp_enabled', { enabled: wantTunnel });
        showToast(wantTunnel ? 'Направление: Туннель' : 'Направление: Direct');
        renderSettings(container);
      } catch (err) {
        target.disabled = false;
        showToast(`Ошибка направления: ${err}`);
      }
      return;
    }

    if (action === 'toggle-local-only') {
      if (target.disabled) return;
      target.disabled = true;
      const next = !Boolean(appState.status.localOnly);
      try {
        appState.status = await invoke('set_local_only', { enabled: next });
        showToast(next ? 'Режим «Только локально» включён' : 'Режим «Только локально» выключен');
        renderSettings(container);
      } catch (err) {
        target.disabled = false;
        showToast(`Ошибка переключения: ${err}`);
      }
      return;
    }

    if (action === 'save-byedpi-params') {
      const value = (draftByeDpiParams ?? appState.byedpiConfig.params ?? '').trim();
      try {
        appState.status = await invoke('save_byedpi_params', { params: value });
        const cfg = await invoke('get_byedpi_config');
        appState.byedpiConfig = { loaded: true, ...cfg };
        draftByeDpiParams = cfg.params;
        showToast('Параметры ByeDPI сохранены и применены');
        renderSettings(container);
      } catch (err) {
        showToast(`Ошибка параметров ByeDPI: ${err}`);
      }
      return;
    }

    if (action === 'reset-byedpi-params') {
      try {
        appState.status = await invoke('reset_byedpi_params');
        const cfg = await invoke('get_byedpi_config');
        appState.byedpiConfig = { loaded: true, ...cfg };
        draftByeDpiParams = cfg.params;
        showToast('Параметры ByeDPI сброшены по умолчанию');
        renderSettings(container);
      } catch (err) {
        showToast(`Ошибка сброса ByeDPI: ${err}`);
      }
      return;
    }

    if (action === 'export-byedpi-params') {
      try {
        const json = await invoke('export_byedpi_params');
        try {
          await navigator.clipboard.writeText(json);
        } catch {
          // Ignore clipboard error when file download succeeds
        }
        try {
          const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = 'starkbypass-byedpi-params.json';
          document.body.appendChild(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
        } catch {
          // WebView fallback relies on clipboard above
        }
        showToast('Список параметров экспортирован (JSON скопирован)');
      } catch (err) {
        showToast(`Ошибка экспорта: ${err}`);
      }
      return;
    }

    if (action === 'toggle-byedpi-import') {
      showByeDpiImportBox = !showByeDpiImportBox;
      renderSettings(container);
      return;
    }

    if (action === 'pick-byedpi-import-file') {
      const fileInput = container.querySelector('#byedpi-import-file');
      if (fileInput) fileInput.click();
      return;
    }

    if (action === 'apply-byedpi-import') {
      const text = (draftByeDpiImportText || '').trim();
      if (!text) {
        showToast('Вставьте JSON или список строк параметров');
        return;
      }
      try {
        const res = await invoke('import_byedpi_params', { content: text });
        appState.status = res.status;
        appState.byedpiConfig = {
          ...appState.byedpiConfig,
          loaded: true,
          params: res.activeParams,
          presets: res.presets || [],
        };
        draftByeDpiParams = res.activeParams;
        draftByeDpiImportText = '';
        showByeDpiImportBox = false;
        showToast(`Импортировано профилей: ${res.importedCount}`);
        renderSettings(container);
      } catch (err) {
        showToast(`Ошибка импорта: ${err}`);
      }
      return;
    }

    if (action === 'apply-byedpi-preset') {
      const idx = Number(target.dataset.presetIdx);
      const preset = appState.byedpiConfig.presets?.[idx];
      if (!preset) return;
      try {
        appState.status = await invoke('save_byedpi_params', { params: preset.params });
        appState.byedpiConfig.params = preset.params;
        draftByeDpiParams = preset.params;
        showToast(`Применён профиль: ${preset.name}`);
        renderSettings(container);
      } catch (err) {
        showToast(`Ошибка профиля ByeDPI: ${err}`);
      }
      return;
    }

    if (action === 'delete-byedpi-preset') {
      const idx = Number(target.dataset.presetIdx);
      const preset = appState.byedpiConfig.presets?.[idx];
      if (!preset) return;
      try {
        appState.byedpiConfig.presets = await invoke('delete_byedpi_preset', { params: preset.params });
        showToast('Профиль удалён');
        renderSettings(container);
      } catch (err) {
        showToast(`Ошибка удаления: ${err}`);
      }
      return;
    }

    if (action === 'set-warp-discord') {
      if (target.disabled) return;
      const mode = target.dataset.discord;
      if (!mode) return;
      const wantOn = mode === 'on';
      const curOn = Boolean(appState.status.warp?.discordEnabled);
      if (wantOn === curOn) return;
      target.disabled = true;
      try {
        appState.status = await invoke('set_warp_discord_enabled', { enabled: wantOn });
        showToast(wantOn ? 'Discord через MASQUE H2: Вкл' : 'Discord через MASQUE H2: Выкл');
        renderSettings(container);
      } catch (err) {
        target.disabled = false;
        showToast(`Ошибка настройки Discord: ${err}`);
      }
      return;
    }

    /* -------- DPI Strategies -------- */
    if (action === 'select-strategy') {
      const id = target.dataset.strategyId;
      try {
        appState.status = await invoke('select_strategy', { strategyId: id });
        const chosen = appState.strategies.find((s) => s.id === id);
        if (chosen) draftCustom = { ...chosen };
        showToast(`Стратегия: ${appState.status.strategyName}`);
        renderSettings(container);
      } catch (err) {
        showToast(`Ошибка выбора стратегии: ${err}`);
      }
      return;
    }

    if (action === 'auto-tune-settings') {
      if (appState.autoTuning) return;
      appState.autoTuning = true;
      renderSettings(container);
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
        showToast(`Выбрано: ${report.bestStrategyName} (${report.passedTargets}/${report.totalTargets})`);
      } catch (err) {
        showToast(`Ошибка автоподбора: ${err}`);
      } finally {
        appState.autoTuning = false;
        renderSettings(container);
      }
      return;
    }

    /* -------- DPI Tuning -------- */
    const active = getDraftOrActive();

    if (action === 'frag-dec') {
      draftCustom = { ...active, fragmentSize: Math.max(1, active.fragmentSize - 1) };
      renderSettings(container);
      return;
    }

    if (action === 'frag-inc') {
      draftCustom = { ...active, fragmentSize: Math.min(4, active.fragmentSize + 1) };
      renderSettings(container);
      return;
    }

    if (action === 'delay-dec') {
      const cur = active.fragDelayMs || 3;
      draftCustom = { ...active, fragDelayMs: Math.max(1, cur - 1), fakeTtl: 0, fakeRepeats: 0 };
      renderSettings(container);
      return;
    }

    if (action === 'delay-inc') {
      const cur = active.fragDelayMs || 3;
      draftCustom = { ...active, fragDelayMs: Math.min(10, cur + 1), fakeTtl: 0, fakeRepeats: 0 };
      renderSettings(container);
      return;
    }

    if (action === 'toggle-quic') {
      draftCustom = { ...active, quicDrop: !active.quicDrop };
      renderSettings(container);
      return;
    }

    if (action === 'toggle-http') {
      draftCustom = { ...active, httpHostMod: !active.httpHostMod };
      renderSettings(container);
      return;
    }

    if (action === 'save-custom') {
      try {
        const payload = {
          ...active,
          id: 'custom_manual',
          name: 'Пользовательская',
          isPreset: false,
        };
        appState.status = await invoke('save_custom_strategy', { strategy: payload });
        showToast('Параметры DPI сохранены');
        await loadSettingsDataIfNeeded(container, true);
      } catch (err) {
        showToast(`Ошибка сохранения: ${err}`);
      }
      return;
    }

    /* -------- Routing & Hybrid SOCKS5 (kept for future) -------- */
    if (action === 'select-route-mode') {
      const mode = target.dataset.routeMode;
      if (mode) {
        draftHybrid = { ...getHybridDraft(), routeMode: mode };
        renderSettings(container);
      }
      return;
    }

    if (action === 'toggle-hybrid') {
      const hybrid = getHybridDraft();
      const portNum = parseInt(String(hybrid.port), 10);
      const nextCfg = {
        ...hybrid,
        host: (hybrid.host || '').trim() || '127.0.0.1',
        port: Number.isFinite(portNum) && portNum >= 1 && portNum <= 65535 ? portNum : 10808,
        enabled: !hybrid.enabled,
      };
      draftHybrid = nextCfg;
      try {
        appState.status = await invoke('save_hybrid_config', { config: nextCfg });
        draftHybrid = { ...appState.status.hybridConfig };
        showToast(nextCfg.enabled ? `SOCKS5 включён (${nextCfg.host}:${nextCfg.port})` : 'SOCKS5 выключен');
      } catch (err) {
        draftHybrid = { ...hybrid };
        showToast(`Ошибка SOCKS5: ${err}`);
      }
      renderSettings(container);
      return;
    }

    if (action === 'test-hybrid') {
      if (appState.hybridTest.testing) return;
      const hybrid = getHybridDraft();
      const host = (hybrid.host || '').trim();
      const port = parseInt(String(hybrid.port), 10);
      if (!host) {
        appState.hybridTest = { testing: false, ok: false, message: 'Укажите хост SOCKS5' };
        showToast('Укажите хост SOCKS5');
        renderSettings(container);
        return;
      }
      if (!Number.isFinite(port) || port < 1 || port > 65535) {
        appState.hybridTest = { testing: false, ok: false, message: 'Порт должен быть от 1 до 65535' };
        showToast('Порт должен быть от 1 до 65535');
        renderSettings(container);
        return;
      }
      appState.hybridTest = { testing: true, ok: null, message: 'Проверка...' };
      renderSettings(container);
      try {
        const res = await invoke('test_hybrid_socks5', {
          host,
          port,
          username: hybrid.username || '',
          password: hybrid.password || '',
        });
        appState.hybridTest = {
          testing: false,
          ok: Boolean(res?.ok),
          message: res?.message || (res?.ok ? 'SOCKS5 доступен' : 'Ошибка подключения'),
        };
        showToast(res?.ok ? appState.hybridTest.message : `Ошибка SOCKS5: ${appState.hybridTest.message}`);
      } catch (err) {
        appState.hybridTest = { testing: false, ok: false, message: String(err) };
        showToast(`Ошибка SOCKS5: ${err}`);
      }
      renderSettings(container);
      return;
    }

    if (action === 'save-hybrid') {
      const hybrid = getHybridDraft();
      const host = (hybrid.host || '').trim();
      const port = parseInt(String(hybrid.port), 10);
      if (!host || !Number.isFinite(port) || port < 1 || port > 65535) {
        showToast('Проверьте хост и порт');
        return;
      }
      try {
        const payload = { ...hybrid, host, port };
        appState.status = await invoke('save_hybrid_config', { config: payload });
        draftHybrid = { ...appState.status.hybridConfig };
        showToast('Маршрут сохранён');
        renderSettings(container);
      } catch (err) {
        showToast(`Ошибка сохранения: ${err}`);
      }
      return;
    }

    /* -------- Telegram Proxy -------- */
    if (action === 'toggle-tg-proxy-settings') {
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
        renderSettings(container);
      } catch (err) {
        showToast(`Ошибка Telegram прокси: ${err}`);
        renderSettings(container);
      }
      return;
    }

    if (action === 'test-tg-proxy-settings') {
      if (appState.tgTest.testing) return;
      appState.tgTest = { testing: true, ok: null, message: 'Проверка...' };
      renderSettings(container);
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
      renderSettings(container);
      return;
    }

    if (action === 'apply-tg-proxy-settings') {
      try {
        if (!appState.status.tgProxy?.running) {
          appState.status = await invoke('start_tg_proxy');
          renderSettings(container);
        }
        await invoke('open_tg_proxy_link');
        showToast('Открываем настройки прокси в Telegram...');
      } catch (err) {
        showToast(`Не удалось открыть Telegram: ${err}`);
      }
      return;
    }

    if (action === 'copy-tg-link') {
      const tg = appState.status.tgProxy || {};
      const link =
        tg.tgLink ||
        `tg://proxy?server=127.0.0.1&port=${tg.port || 1443}${tg.secret ? `&secret=dd${tg.secret}` : ''}`;
      try {
        await navigator.clipboard.writeText(link);
        showToast('Ссылка скопирована');
      } catch {
        showToast('Не удалось скопировать');
      }
      return;
    }

    /* -------- Appearance -------- */
    if (action === 'select-theme') {
      const themeId = target.dataset.themeId;
      if (themeId) {
        setTheme(themeId, true);
        renderSettings(container);
      }
      return;
    }

    if (action === 'select-accent') {
      const accentId = target.dataset.accentId;
      if (accentId) {
        setAccent(accentId);
        renderSettings(container);
      }
      return;
    }

    /* -------- DoH -------- */
    if (action === 'select-doh') {
      const url = target.dataset.dohUrl;
      if (!url) return;
      try {
        appState.status = await invoke('set_doh_url', { url });
        showToast('DoH-сервер обновлён');
        renderSettings(container);
      } catch (err) {
        showToast(`Ошибка DoH: ${err}`);
      }
      return;
    }

    /* -------- Diagnostics -------- */
    if (action === 'refresh-diag') {
      await loadDiagnostics(container);
      return;
    }

    if (action === 'share-diag') {
      try {
        await invoke('share_diagnostics');
      } catch (err) {
        showToast(`Не удалось поделиться: ${err}`);
      }
    }
  });

  container.addEventListener('change', (e) => {
    const el = e.target;
    if (!el) return;
    const active = getDraftOrActive();

    if (el.id === 'dpi-split-mode') {
      draftCustom = { ...active, splitMode: el.value };
      return;
    }

    if (el.id === 'custom-accent-picker') {
      setAccent(el.value);
      renderSettings(container);
      return;
    }

    if (el.id === 'byedpi-import-file' && el.files && el.files[0]) {
      const file = el.files[0];
      if (file.size > 512 * 1024) {
        showToast('Файл слишком большой (максимум 512 КБ)');
        el.value = '';
        return;
      }
      file.text().then(async (content) => {
        try {
          const res = await invoke('import_byedpi_params', { content });
          appState.status = res.status;
          appState.byedpiConfig = {
            ...appState.byedpiConfig,
            loaded: true,
            params: res.activeParams,
            presets: res.presets || [],
          };
          draftByeDpiParams = res.activeParams;
          showByeDpiImportBox = false;
          showToast(`Импортировано профилей: ${res.importedCount}`);
          renderSettings(container);
        } catch (err) {
          showToast(`Ошибка импорта: ${err}`);
        }
      }).catch((err) => {
        showToast(`Не удалось прочитать файл: ${err}`);
      });
      el.value = '';
    }
  });

  container.addEventListener('input', (e) => {
    const el = e.target;
    if (!el) return;
    if (el.id === 'byedpi-params-input') {
      draftByeDpiParams = el.value;
    } else if (el.id === 'byedpi-import-text') {
      draftByeDpiImportText = el.value;
    } else if (el.id === 'hybrid-host') {
      draftHybrid = { ...getHybridDraft(), host: el.value };
    } else if (el.id === 'hybrid-port') {
      const p = parseInt(el.value, 10);
      draftHybrid = { ...getHybridDraft(), port: Number.isFinite(p) ? p : el.value };
    } else if (el.id === 'hybrid-user') {
      draftHybrid = { ...getHybridDraft(), username: el.value };
    } else if (el.id === 'hybrid-pass') {
      draftHybrid = { ...getHybridDraft(), password: el.value };
    } else if (el.id === 'custom-accent-picker') {
      setAccent(el.value);
    }
  });
}

export async function loadSettingsDataIfNeeded(container, force = false) {
  if (force || appState.strategies.length === 0) {
    try {
      appState.strategies = await invoke('list_strategies');
    } catch (err) {
      showToast(`Ошибка загрузки стратегий: ${err}`);
    }
  }
  const active =
    appState.strategies.find((s) => s.id === appState.status.strategyId) ||
    appState.strategies[0];
  if (active && (!draftCustom || force)) {
    draftCustom = { ...active };
  }
  if (HYBRID_UI_ENABLED && (!draftHybrid || force)) {
    try {
      const cfg = await invoke('get_hybrid_config');
      appState.status.hybridConfig = cfg;
      draftHybrid = { ...cfg };
    } catch {
      draftHybrid = { ...getHybridDraft() };
    }
  }
  if (appState.settingsSubpage === 'byedpi-params' && (!appState.byedpiConfig.loaded || force)) {
    try {
      const cfg = await invoke('get_byedpi_config');
      appState.byedpiConfig = { loaded: true, ...cfg };
      if (draftByeDpiParams === null || force) {
        draftByeDpiParams = cfg.params;
      }
    } catch (err) {
      showToast(`Ошибка загрузки параметров ByeDPI: ${err}`);
    }
  }
  if (appState.settingsSubpage === 'diagnostics' && (!appState.diagText || force)) {
    await loadDiagnostics(container);
    return;
  }
  renderSettings(container);
}

export async function loadDiagnostics(container) {
  appState.diagLoading = true;
  renderSettings(container);
  try {
    appState.diagText = await invoke('export_diagnostics');
  } catch (err) {
    appState.diagText = `Ошибка загрузки журнала: ${err}`;
  } finally {
    appState.diagLoading = false;
    renderSettings(container);
  }
}

export function renderSettings(container) {
  const sub = appState.settingsSubpage;
  container.classList.toggle('subpage-mode', Boolean(sub));

  if (!sub) {
    renderHub(container);
    return;
  }
  if (sub === 'dpi-strategies') {
    renderDpiStrategies(container);
  } else if (sub === 'dpi-tuning') {
    renderDpiTuning(container);
  } else if (sub === 'byedpi-params') {
    renderByeDpiParams(container);
  } else if (sub === 'youtube-tunnel') {
    renderYoutubeTunnel(container);
  } else if (sub === 'routing-socks5' && HYBRID_UI_ENABLED) {
    renderRoutingSocks5(container);
  } else if (sub === 'tg-proxy') {
    renderTgProxy(container);
  } else if (sub === 'appearance') {
    renderAppearance(container);
  } else if (sub === 'doh') {
    renderDoh(container);
  } else if (sub === 'diagnostics') {
    renderDiagnostics(container);
  } else if (sub === 'about') {
    renderAbout(container);
  } else {
    appState.settingsSubpage = null;
    container.classList.remove('subpage-mode');
    renderHub(container);
  }
}

function computeTelemetry(s) {
  const activeVpn = s.state === 'connected' || s.state === 'connecting';
  const warp = s.warp || {};
  if (!activeVpn) {
    return {
      cls: 'idle',
      stateText: 'Остановлен',
      rxText: '0 Б',
      txText: '0 Б',
      dedupText: '0 Б',
    };
  }
  if (s.localOnly) {
    return {
      cls: 'direct',
      stateText: 'Только локально',
      rxText: formatTotal(s.rxTotal || 0),
      txText: formatTotal(s.txTotal || 0),
      dedupText: '0 Б',
    };
  }
  if (warp.enabled === false) {
    return {
      cls: 'direct',
      stateText: 'Direct',
      rxText: formatTotal(s.rxTotal || 0),
      txText: formatTotal(s.txTotal || 0),
      dedupText: '0 Б',
    };
  }
  const h2Active = Number(warp.h2Active || 0);
  const h2Total = Number(warp.h2Total || 0);
  let cls = 'warn';
  let stateText = `H2 ${h2Active}/${h2Total}`;
  if (h2Active > 0) {
    cls = 'ok';
    stateText = `H2 ${h2Active}/${h2Total || h2Active}`;
  } else if (warp.state === 'connecting') {
    stateText = 'H2 подкл...';
  } else if (warp.state === 'fallback') {
    stateText = 'DPI fallback';
  }
  return {
    cls,
    stateText,
    rxText: formatTotal(warp.rxBytes || 0),
    txText: formatTotal(warp.txBytes || 0),
    dedupText: formatTotal(warp.dedupTxBytes || 0),
  };
}

function getWorkersStatusText(s) {
  const activeVpn = s.state === 'connected' || s.state === 'connecting';
  const warp = s.warp || {};
  if (s.localOnly) return 'Выкл (Только локально)';
  if (warp.enabled === false) return 'Direct';
  if (!activeVpn) return 'Остановлен';
  const h2Active = Number(warp.h2Active || 0);
  const h2Total = Number(warp.h2Total || 0);
  if (warp.state === 'connected') return `Активен (${h2Active}/${h2Total || h2Active})`;
  if (warp.state === 'connecting') return 'Подключение...';
  if (warp.state === 'fallback') return 'Локальный DPI';
  return `Ожидание (${h2Active}/${h2Total})`;
}

export function tickSettingsDynamic(container) {
  if (appState.settingsSubpage !== 'youtube-tunnel') return;
  const s = appState.status;
  const warp = s.warp || {};
  const tel = computeTelemetry(s);
  const dot = container.querySelector('#yt-tel-dot');
  const st = container.querySelector('#yt-tel-state');
  const rx = container.querySelector('#yt-tel-rx');
  const tx = container.querySelector('#yt-tel-tx');
  const dedup = container.querySelector('#yt-tel-dedup');
  const workers = container.querySelector('#yt-workers-val');
  const ep = container.querySelector('#yt-endpoint-val');

  if (dot) dot.className = `tel-dot ${tel.cls}`;
  if (st) st.textContent = tel.stateText;
  if (rx) rx.textContent = `RX ${tel.rxText}`;
  if (tx) tx.textContent = `TX ${tel.txText}`;
  if (dedup) dedup.textContent = `dedup ${tel.dedupText}`;
  if (workers) workers.textContent = getWorkersStatusText(s);
  if (ep) ep.textContent = warp.endpoint || '—';
}

function renderHub(container) {
  const s = appState.status;
  const tgStatus = s.tgProxy?.running ? 'Активен' : 'Выкл';
  const warp = s.warp || { enabled: true, state: 'disconnected' };
  const activeProfile = warp.activeProfile || (s.networkType === 'cellular' ? 'cell' : 'wifi');
  const profileLabel = activeProfile === 'cell' ? 'CELL' : 'WI-FI';
  const h2Active = Number(warp.h2Active || 0);
  const h2Total = Number(warp.h2Total || 0);
  const warpHubStatus = s.localOnly
    ? 'Только локально'
    : !warp.enabled
      ? 'Direct'
      : warp.state === 'connected'
        ? `${profileLabel} · H2 ${h2Active}/${h2Total || h2Active}`
        : warp.state === 'connecting'
          ? 'Подключение...'
          : warp.state === 'fallback'
            ? 'Локальный DPI'
            : profileLabel;
  const byedpi = s.byedpi || {};
  const byedpiHubStatus = byedpi.running
    ? 'Активен'
    : byedpi.state === 'failed'
      ? 'Ошибка'
      : 'Готов';
  const themeStatus = getThemeLabel();
  const dohStatus = getDohShortLabel(s.dohUrl);

  container.innerHTML = `
    <p class="section-label">ОБХОД И СЕТИ</p>
    <section class="group-card">
      <button class="row-btn list-row" type="button" data-action="open-subpage" data-subpage="dpi-strategies" id="menu-dpi-strategies">
        <div class="row-left">
          <span class="icon-badge bg-blue">${icons.shield}</span>
          <div class="row-text">
            <span class="row-title">Стратегии DPI</span>
          </div>
        </div>
        <div class="row-right">
          <span class="row-status-val">${escapeHtml(s.strategyName || 'Авто')}</span>
          <span class="chevron">${icons.chevronRight}</span>
        </div>
      </button>

      <button class="row-btn list-row" type="button" data-action="open-subpage" data-subpage="dpi-tuning" id="menu-dpi-tuning">
        <div class="row-left">
          <span class="icon-badge bg-indigo">${icons.sliders}</span>
          <div class="row-text">
            <span class="row-title">Тонкая настройка DPI</span>
          </div>
        </div>
        <div class="row-right">
          <span class="row-status-val">Настроить</span>
          <span class="chevron">${icons.chevronRight}</span>
        </div>
      </button>

      <button class="row-btn list-row" type="button" data-action="open-subpage" data-subpage="byedpi-params" id="menu-byedpi-params">
        <div class="row-left">
          <span class="icon-badge bg-green">${icons.bolt}</span>
          <div class="row-text">
            <span class="row-title">Параметры ByeDPI</span>
          </div>
        </div>
        <div class="row-right">
          <span class="row-status-val">${escapeHtml(byedpiHubStatus)}</span>
          <span class="chevron">${icons.chevronRight}</span>
        </div>
      </button>

      <button class="row-btn list-row" type="button" data-action="open-subpage" data-subpage="youtube-tunnel" id="menu-youtube-tunnel">
        <div class="row-left">
          <span class="icon-badge ${!s.localOnly && warp.enabled ? 'bg-red' : 'bg-gray'}">${icons.youtube}</span>
          <div class="row-text">
            <span class="row-title">Туннель YouTube</span>
          </div>
        </div>
        <div class="row-right">
          <span class="row-status-val">${escapeHtml(warpHubStatus)}</span>
          <span class="chevron">${icons.chevronRight}</span>
        </div>
      </button>

      <button class="row-btn list-row" type="button" data-action="open-subpage" data-subpage="tg-proxy" id="menu-tg-proxy">
        <div class="row-left">
          <span class="icon-badge bg-cyan">${icons.telegram}</span>
          <div class="row-text">
            <span class="row-title">Telegram прокси</span>
          </div>
        </div>
        <div class="row-right">
          <span class="row-status-val">${tgStatus}</span>
          <span class="chevron">${icons.chevronRight}</span>
        </div>
      </button>
    </section>

    <p class="section-label">ОФОРМЛЕНИЕ</p>
    <section class="group-card">
      <button class="row-btn list-row" type="button" data-action="open-subpage" data-subpage="appearance" id="menu-appearance">
        <div class="row-left">
          <span class="icon-badge bg-accent">${icons.palette}</span>
          <div class="row-text">
            <span class="row-title">Оформление</span>
          </div>
        </div>
        <div class="row-right">
          <span class="row-status-val">${escapeHtml(themeStatus)}</span>
          <span class="chevron">${icons.chevronRight}</span>
        </div>
      </button>
    </section>

    <p class="section-label">СЕТЬ И ДИАГНОСТИКА</p>
    <section class="group-card">
      <button class="row-btn list-row" type="button" data-action="open-subpage" data-subpage="doh" id="menu-doh">
        <div class="row-left">
          <span class="icon-badge bg-amber">${icons.dns}</span>
          <div class="row-text">
            <span class="row-title">DNS-over-HTTPS</span>
          </div>
        </div>
        <div class="row-right">
          <span class="row-status-val">${escapeHtml(dohStatus)}</span>
          <span class="chevron">${icons.chevronRight}</span>
        </div>
      </button>

      <button class="row-btn list-row" type="button" data-action="open-subpage" data-subpage="diagnostics" id="menu-diagnostics">
        <div class="row-left">
          <span class="icon-badge bg-purple">${icons.terminal}</span>
          <div class="row-text">
            <span class="row-title">Диагностика и логи</span>
          </div>
        </div>
        <div class="row-right">
          <span class="row-status-val">Открыть</span>
          <span class="chevron">${icons.chevronRight}</span>
        </div>
      </button>
    </section>

    <p class="section-label">ПРИЛОЖЕНИЕ</p>
    <section class="group-card">
      <button class="row-btn list-row" type="button" data-action="open-subpage" data-subpage="about" id="menu-about">
        <div class="row-left">
          <span class="icon-badge bg-gray">${icons.info}</span>
          <div class="row-text">
            <span class="row-title">О приложении</span>
          </div>
        </div>
        <div class="row-right">
          <span class="row-status-val">v${APP_VERSION}</span>
          <span class="chevron">${icons.chevronRight}</span>
        </div>
      </button>
    </section>
  `;
}

function renderDpiStrategies(container) {
  const activeId = appState.status.strategyId;
  const activeObj = appState.strategies.find((s) => s.id === activeId);

  container.innerHTML = `
    ${renderSubHeader('Стратегии DPI')}
    <div class="subpage-body">
      ${
        activeObj
          ? `
            <p class="section-label">АКТИВНЫЙ ПРОФИЛЬ</p>
            <div class="select-card active">
              <span class="radio-circle">${icons.check}</span>
              <div class="select-card-body">
                <span class="row-title">${escapeHtml(activeObj.name)}</span>
                <div class="tag-row">
                  <span class="tag-pill accent">${escapeHtml(activeObj.splitMode)}</span>
                  <span class="tag-pill">${activeObj.fragmentSize} Б</span>
                  <span class="tag-pill">${activeObj.fragDelayMs || 3} мс</span>
                  ${activeObj.quicDrop ? `<span class="tag-pill">QUIC drop</span>` : ''}
                </div>
              </div>
            </div>
          `
          : ''
      }

      <p class="section-label">ВСЕ ПРЕСЕТЫ</p>
      <div class="select-cards-list">
        ${appState.strategies
          .map((s) => {
            const badge = presetBadge(s.id);
            const isSelected = s.id === activeId;
            return `
              <button class="select-card ${isSelected ? 'active' : ''}" type="button" data-action="select-strategy" data-strategy-id="${escapeAttr(s.id)}">
                <span class="icon-badge ${badge.bg}">${badge.icon}</span>
                <div class="select-card-body">
                  <span class="row-title">${escapeHtml(s.name)}</span>
                  <div class="tag-row">
                    <span class="tag-pill ${isSelected ? 'accent' : ''}">${escapeHtml(s.splitMode)}</span>
                    <span class="tag-pill">${s.fragmentSize} Б</span>
                    <span class="tag-pill">${s.fragDelayMs || 3} мс</span>
                  </div>
                </div>
                <span class="radio-circle">${isSelected ? icons.check : ''}</span>
              </button>
            `;
          })
          .join('')}
      </div>

      <button class="primary-btn ${appState.autoTuning ? 'amber' : ''}" type="button" data-action="auto-tune-settings" id="settings-auto-tune-btn">
        ${appState.autoTuning ? icons.bolt : icons.sparkle}
        <span>${appState.autoTuning ? 'Подбор стратегии...' : 'Автоподбор стратегии'}</span>
      </button>
    </div>
  `;
}

function renderDpiTuning(container) {
  const active = getDraftOrActive();

  container.innerHTML = `
    ${renderSubHeader('Тонкая настройка DPI')}
    <div class="subpage-body">
      <section class="group-card">
        <div class="field-row">
          <div class="field-header">
            <span class="icon-badge sm bg-indigo">${icons.layers}</span>
            <div class="row-text">
              <span class="row-title">Режим фрагментации</span>
            </div>
          </div>
          <select class="full-select" id="dpi-split-mode">
            <option value="sni" ${active.splitMode === 'sni' ? 'selected' : ''}>По SNI</option>
            <option value="tls_record" ${active.splitMode === 'tls_record' ? 'selected' : ''}>TLS Record + SNI</option>
            <option value="tls_record_3way" ${active.splitMode === 'tls_record_3way' ? 'selected' : ''}>TLS Record 3-way</option>
            <option value="tls_record_1byte" ${active.splitMode === 'tls_record_1byte' ? 'selected' : ''}>TLS Record 1-byte</option>
            <option value="tls_record_oob" ${active.splitMode === 'tls_record_oob' ? 'selected' : ''}>TLS Record + MSG_OOB</option>
            <option value="sni_oob" ${active.splitMode === 'sni_oob' ? 'selected' : ''}>SNI + MSG_OOB (Zapret)</option>
            <option value="pos1_sni" ${active.splitMode === 'pos1_sni' ? 'selected' : ''}>1-байт + SNI (Zapret)</option>
            <option value="fixed" ${active.splitMode === 'fixed' ? 'selected' : ''}>Фиксированный</option>
            <option value="none" ${active.splitMode === 'none' ? 'selected' : ''}>Отключён</option>
          </select>
        </div>

        <div class="list-row">
          <div class="row-left">
            <span class="icon-badge sm bg-blue">${icons.sliders}</span>
            <div class="row-text">
              <span class="row-title">Шаг фрагмента</span>
              <span class="row-sub">1–4 байт</span>
            </div>
          </div>
          <div class="stepper">
            <button type="button" data-action="frag-dec" id="frag-dec">−</button>
            <span class="tabular" id="frag-val">${active.fragmentSize}</span>
            <button type="button" data-action="frag-inc" id="frag-inc">+</button>
          </div>
        </div>

        <div class="list-row">
          <div class="row-left">
            <span class="icon-badge sm bg-amber">${icons.bolt}</span>
            <div class="row-text">
              <span class="row-title">Пауза между чанками</span>
              <span class="row-sub">1–10 мс</span>
            </div>
          </div>
          <div class="stepper">
            <button type="button" data-action="delay-dec" id="delay-dec">−</button>
            <span class="tabular" id="delay-val">${active.fragDelayMs || 3}</span>
            <button type="button" data-action="delay-inc" id="delay-inc">+</button>
          </div>
        </div>

        <div class="list-row">
          <div class="row-left">
            <span class="icon-badge sm bg-green">${icons.shield}</span>
            <div class="row-text">
              <span class="row-title">Блокировка QUIC (UDP 443)</span>
            </div>
          </div>
          <button class="ios-switch ${active.quicDrop ? 'on' : ''}" data-action="toggle-quic" id="quic-toggle" type="button" aria-label="Блокировка QUIC"></button>
        </div>

        <div class="list-row">
          <div class="row-left">
            <span class="icon-badge sm bg-gray">${icons.dns}</span>
            <div class="row-text">
              <span class="row-title">Модификация HTTP Host</span>
            </div>
          </div>
          <button class="ios-switch ${active.httpHostMod ? 'on' : ''}" data-action="toggle-http" id="http-toggle" type="button" aria-label="Модификация HTTP Host"></button>
        </div>
      </section>

      <button class="primary-btn solid" data-action="save-custom" id="save-custom-btn" type="button">
        ${icons.check}
        <span>Сохранить и применить</span>
      </button>
    </div>
  `;
}

function renderByeDpiParams(container) {
  const byedpi = appState.status.byedpi || {};
  const cfg = appState.byedpiConfig || { params: '', defaultParams: '', presets: [] };
  const currentText = draftByeDpiParams !== null ? draftByeDpiParams : (cfg.params || '');
  const presets = Array.isArray(cfg.presets) ? cfg.presets : [];
  const stateLabel = byedpi.running
    ? 'Активен'
    : byedpi.state === 'starting'
      ? 'Запуск...'
      : byedpi.state === 'backoff'
        ? 'Перезапуск...'
        : byedpi.state === 'failed'
          ? 'Ошибка'
          : 'Остановлен';

  container.innerHTML = `
    ${renderSubHeader('Параметры ByeDPI')}
    <div class="subpage-body">
      <p class="section-label">ДВИЖОК BYEDPI (CIADPI)</p>
      <section class="group-card">
        <div class="list-row">
          <span class="row-title">Статус</span>
          <span class="row-status-val">${escapeHtml(stateLabel)} · ${escapeHtml(byedpi.version || 'v0.17.3')}</span>
        </div>
        ${
          byedpi.lastError
            ? `<div class="list-row">
                <div class="row-text">
                  <span class="row-title">Последняя ошибка</span>
                  <span class="row-sub status-msg fail">${escapeHtml(byedpi.lastError)}</span>
                </div>
              </div>`
            : ''
        }
        <div class="field-row">
          <span class="row-title">Параметры ByeDPI</span>
          <span class="row-sub">Флаги командной строки ciadpi (адрес и порт задаются автоматически)</span>
          <textarea
            class="full-textarea"
            id="byedpi-params-input"
            rows="6"
            autocomplete="off"
            autocapitalize="off"
            spellcheck="false"
          >${escapeHtml(currentText)}</textarea>
        </div>
      </section>

      <div class="action-row-2">
        <button class="secondary-btn" type="button" data-action="reset-byedpi-params" id="byedpi-reset-btn">
          ${icons.refresh}
          <span>Сбросить</span>
        </button>
        <button class="primary-btn solid" type="button" data-action="save-byedpi-params" id="byedpi-save-btn">
          ${icons.check}
          <span>Сохранить</span>
        </button>
      </div>

      <p class="section-label">СПИСОК ПАРАМЕТРОВ</p>
      <div class="action-row-2">
        <button class="secondary-btn" type="button" data-action="export-byedpi-params" id="byedpi-export-btn">
          ${icons.copy}
          <span>Экспорт</span>
        </button>
        <button class="secondary-btn" type="button" data-action="toggle-byedpi-import" id="byedpi-import-toggle-btn">
          ${icons.layers}
          <span>Импорт</span>
        </button>
      </div>
      <input type="file" id="byedpi-import-file" accept=".json,.txt,application/json,text/plain" style="display:none" />

      ${
        showByeDpiImportBox
          ? `
            <section class="group-card">
              <div class="field-row">
                <span class="row-title">Импорт списка параметров</span>
                <span class="row-sub">Вставьте JSON или по одной строке параметров на строчку, либо выберите файл</span>
                <textarea
                  class="full-textarea"
                  id="byedpi-import-text"
                  rows="4"
                  placeholder="-o1 -s1+s ..."
                  autocomplete="off"
                  autocapitalize="off"
                  spellcheck="false"
                >${escapeHtml(draftByeDpiImportText)}</textarea>
              </div>
              <div class="list-row">
                <div class="action-row-2">
                  <button class="secondary-btn" type="button" data-action="pick-byedpi-import-file">
                    <span>Из файла</span>
                  </button>
                  <button class="primary-btn solid" type="button" data-action="apply-byedpi-import" id="byedpi-import-apply-btn">
                    ${icons.check}
                    <span>Применить</span>
                  </button>
                </div>
              </div>
            </section>
          `
          : ''
      }

      ${
        presets.length > 0
          ? `
            <section class="group-card">
              ${presets
                .map(
                  (p, idx) => `
                  <div class="list-row">
                    <button class="row-left" style="background:none;border:0;padding:0;text-align:left;cursor:pointer;flex:1;min-width:0;" type="button" data-action="apply-byedpi-preset" data-preset-idx="${idx}">
                      <div class="row-text" style="min-width:0;">
                        <span class="row-title">${escapeHtml(p.name)}</span>
                        <span class="preset-params-preview">${escapeHtml(p.params)}</span>
                      </div>
                    </button>
                    <button class="secondary-btn" style="width:auto;min-height:32px;padding:4px 10px;" type="button" data-action="delete-byedpi-preset" data-preset-idx="${idx}" aria-label="Удалить">✕</button>
                  </div>
                `
                )
                .join('')}
            </section>
          `
          : ''
      }
    </div>
  `;
}

function renderYoutubeTunnel(container) {
  const s = appState.status;
  const warp = s.warp || {
    enabled: true,
    state: 'disconnected',
    endpoint: null,
    lastError: null,
    profileMode: 'auto',
    activeProfile: s.networkType === 'cellular' ? 'cell' : 'wifi',
    h2Active: 0,
    h2Total: 0,
    rxBytes: 0,
    txBytes: 0,
    dedupTxBytes: 0,
  };
  const profileMode = warp.profileMode || 'auto';
  const activeProfile = warp.activeProfile || (s.networkType === 'cellular' ? 'cell' : 'wifi');
  const isCell = activeProfile === 'cell';
  const quicDrop = s.quicDrop !== false;
  const localOnly = Boolean(s.localOnly);
  const isTunnel = !localOnly && warp.enabled !== false;
  const isDiscordTunnel = Boolean(warp.discordEnabled);
  const tel = computeTelemetry(s);
  const workersText = getWorkersStatusText(s);

  container.innerHTML = `
    ${renderSubHeader('Туннель YouTube')}
    <div class="subpage-body">
      <p class="section-label">ПРОФИЛЬ СЕТИ</p>
      <section class="group-card">
        <div class="profile-strip">
          <div class="profile-badge-wrap">
            <span class="profile-badge ${isCell ? 'cell' : 'wifi'}" id="yt-profile-badge">
              ${isCell ? icons.cellular : icons.wifi}
              <span>${isCell ? 'CELL' : 'WI-FI'}</span>
            </span>
            <span class="profile-mode-tag">${profileMode === 'auto' ? 'Авто' : 'Ручн.'}</span>
          </div>
          <div class="mini-seg" role="group" aria-label="Профиль сети">
            <button class="mini-seg-btn ${profileMode === 'auto' ? 'active' : ''}" type="button" data-action="set-warp-profile" data-profile="auto" id="yt-profile-auto-btn">Авто</button>
            <button class="mini-seg-btn ${profileMode === 'cell' ? 'active' : ''}" type="button" data-action="set-warp-profile" data-profile="cell" id="yt-profile-cell-btn">CELL</button>
            <button class="mini-seg-btn ${profileMode === 'wifi' ? 'active' : ''}" type="button" data-action="set-warp-profile" data-profile="wifi" id="yt-profile-wifi-btn">WI-FI</button>
          </div>
        </div>
        <div class="list-row">
          <span class="row-sub">${
            isCell
              ? 'CELL — приоритет стабильности на мобильной сети'
              : 'WI-FI — расширенные окна и 3 воркера'
          }</span>
        </div>
      </section>

      <p class="section-label">РЕЖИМ РАБОТЫ</p>
      <section class="group-card">
        <div class="list-row">
          <div class="row-left">
            <span class="icon-badge sm ${localOnly ? 'bg-green' : 'bg-gray'}">${icons.shield}</span>
            <div class="row-text">
              <span class="row-title">Только локально (без WARP)</span>
              <span class="row-sub">ByeDPI и встроенный DPI без запуска WARP</span>
            </div>
          </div>
          <button class="ios-switch ${localOnly ? 'on' : ''}" data-action="toggle-local-only" id="local-only-toggle" type="button" aria-label="Только локально (без WARP)"></button>
        </div>
        <div class="local-only-warning">
          На сетях, где провайдер блокирует YouTube по IP или душит скорость, без WARP видео может не работать.
        </div>

        <div class="list-row">
          <div class="row-left">
            <span class="icon-badge sm ${isTunnel ? 'bg-red' : 'bg-gray'}">${icons.youtube}</span>
            <div class="row-text">
              <span class="row-title">Направление</span>
              <span class="row-sub">Туннель WARP или прямой DPI</span>
            </div>
          </div>
          <div class="mini-seg" role="group" aria-label="Направление">
            <button class="mini-seg-btn ${isTunnel ? 'active' : ''}" type="button" data-action="set-route-mode-warp" data-route="tunnel" id="yt-route-tunnel-btn" ${localOnly ? 'disabled' : ''}>Туннель</button>
            <button class="mini-seg-btn ${!isTunnel ? 'active' : ''}" type="button" data-action="set-route-mode-warp" data-route="direct" id="yt-route-direct-btn" ${localOnly ? 'disabled' : ''}>Direct</button>
          </div>
        </div>

        <div class="list-row">
          <div class="row-left">
            <span class="icon-badge sm ${isDiscordTunnel && isTunnel ? 'bg-indigo' : 'bg-gray'}">${icons.shield}</span>
            <div class="row-text">
              <span class="row-title">Discord (MASQUE H2)</span>
              <span class="row-sub">Клиент, чаты и медиа (голос/UDP не туннелируется)</span>
            </div>
          </div>
          <div class="mini-seg" role="group" aria-label="Discord через MASQUE H2">
            <button class="mini-seg-btn ${isDiscordTunnel && !localOnly ? 'active' : ''}" type="button" data-action="set-warp-discord" data-discord="on" id="yt-discord-on-btn" ${localOnly ? 'disabled' : ''}>Вкл</button>
            <button class="mini-seg-btn ${!isDiscordTunnel || localOnly ? 'active' : ''}" type="button" data-action="set-warp-discord" data-discord="off" id="yt-discord-off-btn" ${localOnly ? 'disabled' : ''}>Выкл</button>
          </div>
        </div>

        <div class="list-row">
          <div class="row-left">
            <span class="icon-badge sm ${quicDrop ? 'bg-amber' : 'bg-gray'}">${icons.bolt}</span>
            <div class="row-text">
              <span class="row-title">QUIC (UDP:443)</span>
              <span class="row-sub">Сброс QUIC ускоряет старт видео</span>
            </div>
          </div>
          <div class="mini-seg" role="group" aria-label="QUIC UDP 443">
            <button class="mini-seg-btn ${quicDrop ? 'active' : ''}" type="button" data-action="set-quic-mode" data-quic="drop" id="yt-quic-drop-btn">Drop</button>
            <button class="mini-seg-btn ${!quicDrop ? 'active' : ''}" type="button" data-action="set-quic-mode" data-quic="allow" id="yt-quic-allow-btn">Allow</button>
          </div>
        </div>
      </section>

      <p class="section-label">СОСТОЯНИЕ И ТЕЛЕМЕТРИЯ</p>
      <section class="group-card">
        <div class="list-row">
          <span class="row-title">Статус MASQUE H2</span>
          <span class="row-status-val" id="yt-workers-val">${escapeHtml(workersText)}</span>
        </div>

        <div class="list-row">
          <span class="row-title">Эндпоинт</span>
          <span class="row-val-mono" id="yt-endpoint-val">${escapeHtml(warp.endpoint || '—')}</span>
        </div>

        ${
          warp.lastError
            ? `<div class="list-row">
                <div class="row-text">
                  <span class="row-title">Ошибка</span>
                  <span class="row-sub status-msg fail">${escapeHtml(warp.lastError)}</span>
                </div>
              </div>`
            : ''
        }

        <div class="telemetry-strip" id="yt-telemetry-strip">
          <span class="tel-dot ${tel.cls}" id="yt-tel-dot"></span>
          <span class="tel-state tabular" id="yt-tel-state">${escapeHtml(tel.stateText)}</span>
          <span class="tel-sep">·</span>
          <span class="tel-metric tabular" id="yt-tel-rx">RX ${tel.rxText}</span>
          <span class="tel-metric tabular" id="yt-tel-tx">TX ${tel.txText}</span>
          <span class="tel-metric tel-dedup tabular" id="yt-tel-dedup">dedup ${tel.dedupText}</span>
        </div>
      </section>
    </div>
  `;
}

// Kept for future re-enabling when HYBRID_UI_ENABLED = true
function renderRoutingSocks5(container) {
  const hybrid = getHybridDraft();
  const hybridTest = appState.hybridTest || { testing: false, ok: null, message: '' };
  const statusCls = hybridTest.ok === null ? '' : hybridTest.ok ? 'ok' : 'fail';
  const statusText = hybridTest.testing ? 'Проверка...' : hybridTest.message || 'Не проверено';

  container.innerHTML = `
    ${renderSubHeader('Маршрутизация и SOCKS5')}
    <div class="subpage-body">
      <p class="section-label">РЕЖИМ МАРШРУТИЗАЦИИ</p>
      <div class="select-cards-list">
        ${ROUTE_MODES.map((m) => {
          const isSelected = (hybrid.routeMode || 'youtube_tg') === m.id;
          return `
            <button class="select-card ${isSelected ? 'active' : ''}" type="button" data-action="select-route-mode" data-route-mode="${m.id}">
              <span class="radio-circle">${isSelected ? icons.check : ''}</span>
              <div class="select-card-body">
                <span class="row-title">${escapeHtml(m.title)}</span>
                <span class="row-sub">${escapeHtml(m.desc)}</span>
                <div class="tag-row">
                  ${m.tags
                    .map((t, idx) => `<span class="tag-pill ${idx === 0 && isSelected ? 'accent' : ''}">${escapeHtml(t)}</span>`)
                    .join('')}
                </div>
              </div>
            </button>
          `;
        }).join('')}
      </div>

      <p class="section-label">ПОДКЛЮЧЕНИЕ SOCKS5</p>
      <section class="group-card">
        <div class="list-row">
          <div class="row-left">
            <span class="icon-badge sm ${hybrid.enabled ? 'bg-green' : 'bg-gray'}">${icons.bolt}</span>
            <div class="row-text">
              <span class="row-title">Включить SOCKS5</span>
            </div>
          </div>
          <button class="ios-switch ${hybrid.enabled ? 'on' : ''}" data-action="toggle-hybrid" id="hybrid-enabled-toggle" type="button" aria-label="SOCKS5"></button>
        </div>

        <div class="field-row">
          <span class="row-title">Хост</span>
          <input class="full-input" id="hybrid-host" type="text" value="${escapeAttr(hybrid.host)}" placeholder="127.0.0.1" autocomplete="off" autocapitalize="off" spellcheck="false" />
        </div>

        <div class="field-row">
          <span class="row-title">Порт</span>
          <input class="full-input tabular" id="hybrid-port" type="number" min="1" max="65535" value="${escapeAttr(hybrid.port)}" placeholder="10808" />
        </div>

        <div class="field-row">
          <span class="row-title">Логин</span>
          <input class="full-input" id="hybrid-user" type="text" value="${escapeAttr(hybrid.username)}" placeholder="Нет" autocomplete="off" autocapitalize="off" spellcheck="false" />
        </div>

        <div class="field-row">
          <span class="row-title">Пароль</span>
          <input class="full-input" id="hybrid-pass" type="password" value="${escapeAttr(hybrid.password)}" placeholder="Нет" autocomplete="off" />
        </div>

        <div class="list-row">
          <div class="row-text">
            <span class="row-title">Статус</span>
            <span class="row-sub status-msg ${statusCls}" id="hybrid-status-msg">${escapeHtml(statusText)}</span>
          </div>
        </div>
      </section>

      <div class="action-row-2">
        <button class="secondary-btn" data-action="test-hybrid" id="hybrid-test-btn" type="button" ${hybridTest.testing ? 'disabled' : ''}>
          ${icons.refresh}
          <span>Проверить</span>
        </button>
        <button class="primary-btn solid" data-action="save-hybrid" id="hybrid-save-btn" type="button">
          ${icons.check}
          <span>Сохранить</span>
        </button>
      </div>
    </div>
  `;
}

function renderTgProxy(container) {
  const tg = appState.status.tgProxy || {
    running: false,
    port: 1443,
    secret: '',
    tgLink: '',
    activeConnections: 0,
    bytesUp: 0,
    bytesDown: 0,
    lastError: null,
  };
  const tgTest = appState.tgTest || { testing: false, ok: null, message: '' };
  const statusSub = tg.running
    ? `Активен · сессий: ${tg.activeConnections || 0} · ↑${formatTotal(tg.bytesUp || 0)} ↓${formatTotal(tg.bytesDown || 0)}`
    : tg.lastError
      ? `Ошибка: ${tg.lastError}`
      : 'Остановлен';

  container.innerHTML = `
    ${renderSubHeader('Telegram прокси')}
    <div class="subpage-body">
      <section class="group-card">
        <div class="list-row">
          <div class="row-left">
            <span class="icon-badge ${tg.running ? 'bg-blue' : 'bg-gray'}">${icons.telegram}</span>
            <div class="row-text">
              <span class="row-title">Локальный прокси</span>
              <span class="row-sub tabular">${escapeHtml(statusSub)}</span>
            </div>
          </div>
          <button class="ios-switch ${tg.running ? 'on' : ''}" data-action="toggle-tg-proxy-settings" type="button" aria-label="Telegram прокси"></button>
        </div>

        <div class="list-row">
          <div class="row-text">
            <span class="row-title">Адрес</span>
            <span class="row-sub tabular">127.0.0.1:${tg.port || 1443}</span>
          </div>
        </div>

        ${
          tgTest.message
            ? `
              <div class="list-row">
                <div class="row-text">
                  <span class="row-title">Проверка</span>
                  <span class="row-sub status-msg ${tgTest.ok === null ? '' : tgTest.ok ? 'ok' : 'fail'}">${escapeHtml(tgTest.message)}</span>
                </div>
              </div>
            `
            : ''
        }
      </section>

      <div class="action-row-2">
        <button class="secondary-btn" type="button" data-action="test-tg-proxy-settings" ${tgTest.testing ? 'disabled' : ''}>
          ${icons.refresh}
          <span>${tgTest.testing ? 'Проверка...' : 'Проверить'}</span>
        </button>
        <button class="primary-btn solid" type="button" data-action="apply-tg-proxy-settings">
          ${icons.telegram}
          <span>В Telegram</span>
        </button>
      </div>

      <button class="secondary-btn" type="button" data-action="copy-tg-link">
        ${icons.copy}
        <span>Скопировать ссылку</span>
      </button>
    </div>
  `;
}

function renderAppearance(container) {
  const currentTheme = getSavedTheme();
  const currentAccent = getSavedAccent();
  const accentHex = getAccentHex(currentAccent);
  const strategyName = appState.status.strategyName || 'Авто (Сбалансированный)';

  container.innerHTML = `
    ${renderSubHeader(
      'Оформление',
      `<button class="header-done-btn" type="button" data-action="close-subpage">Готово</button>`
    )}
    <div class="subpage-body">
      <div class="preview-card">
        <div class="preview-top">
          <span class="preview-brand">StarkBypass</span>
          <span class="preview-badge">
            <span class="preview-badge-dot"></span>
            <span>Защищено</span>
          </span>
        </div>
        <div class="preview-inner">
          <div class="row-left">
            <span class="icon-badge sm bg-accent">${icons.shield}</span>
            <div class="row-text">
              <span class="row-title">Подключено</span>
              <span class="row-sub">${escapeHtml(strategyName)}</span>
            </div>
          </div>
          <span class="tag-pill accent">DPI</span>
        </div>
      </div>

      <p class="section-label">ТЕМА</p>
      <div class="select-cards-list">
        ${THEME_OPTIONS.map((t) => {
          const isSelected = currentTheme === t.id;
          return `
            <button class="theme-card ${isSelected ? 'active' : ''}" type="button" data-action="select-theme" data-theme-id="${t.id}" id="theme-opt-${t.id}">
              <div class="row-left">
                <span class="icon-badge ${t.iconBg}">${icons[t.icon]}</span>
                <span class="row-title">${escapeHtml(t.name)}</span>
              </div>
              <div class="palette-dots">
                ${t.dots.map((c) => `<span class="palette-dot" style="background:${c}"></span>`).join('')}
                ${isSelected ? `<span class="radio-circle" style="margin-top:0;margin-left:4px;">${icons.check}</span>` : ''}
              </div>
            </button>
          `;
        }).join('')}
      </div>

      <p class="section-label">АКЦЕНТ</p>
      <section class="group-card">
        <div class="accent-grid">
          ${ACCENT_PRESETS.map((a) => {
            const isSelected = currentAccent === a.id;
            return `
              <button
                class="accent-dot ${isSelected ? 'active' : ''}"
                type="button"
                data-action="select-accent"
                data-accent-id="${a.id}"
                id="accent-opt-${a.id}"
                aria-label="${escapeAttr(a.name)}"
                title="${escapeAttr(a.name)}"
              >
                <span class="accent-dot-inner" style="background:${a.hex};color:${a.id === 'lime' || a.id === 'cyan' ? '#0b0b0d' : '#ffffff'};">
                  ${isSelected ? icons.check : ''}
                </span>
              </button>
            `;
          }).join('')}
          <label class="custom-color-label" for="custom-accent-picker">
            <input class="custom-color-input" type="color" id="custom-accent-picker" value="${escapeAttr(accentHex)}" />
            <span>Свой</span>
          </label>
        </div>
      </section>

      <button class="primary-btn solid" type="button" data-action="close-subpage">
        ${icons.check}
        <span>Готово</span>
      </button>
    </div>
  `;
}

function renderDoh(container) {
  const currentDoh = appState.status.dohUrl || DOH_PRESETS[0].url;

  container.innerHTML = `
    ${renderSubHeader('DNS-over-HTTPS')}
    <div class="subpage-body">
      <p class="section-label">СЕРВЕР DOH</p>
      <div class="select-cards-list">
        ${DOH_PRESETS.map((d) => {
          const isSelected = currentDoh === d.url;
          return `
            <button class="select-card ${isSelected ? 'active' : ''}" type="button" data-action="select-doh" data-doh-url="${escapeAttr(d.url)}">
              <span class="radio-circle">${isSelected ? icons.check : ''}</span>
              <div class="select-card-body">
                <span class="row-title">${escapeHtml(d.label)}</span>
                <span class="row-sub">${escapeHtml(d.url)}</span>
              </div>
            </button>
          `;
        }).join('')}
      </div>
    </div>
  `;
}

function renderDiagnostics(container) {
  const content = appState.diagLoading
    ? 'Загрузка...'
    : appState.diagText || 'Журнал пуст';

  container.innerHTML = `
    ${renderSubHeader('Диагностика и логи')}
    <div class="subpage-body">
      <pre class="log-pre" id="diag-content">${escapeHtml(content)}</pre>
      <div class="action-row-2">
        <button class="secondary-btn" type="button" data-action="refresh-diag">
          ${icons.refresh}
          <span>Обновить</span>
        </button>
        <button class="primary-btn solid" type="button" data-action="share-diag" id="diag-share-btn">
          ${icons.share}
          <span>Поделиться</span>
        </button>
      </div>
    </div>
  `;
}

function renderAbout(container) {
  container.innerHTML = `
    ${renderSubHeader('О приложении')}
    <div class="subpage-body">
      <div class="about-hero">
        <div class="about-logo">${icons.shield}</div>
        <div class="row-title" style="font-size:19px;">StarkBypass</div>
        <div class="row-sub">v${APP_VERSION}</div>
      </div>

      <section class="group-card">
        <div class="list-row">
          <span class="row-title">Режим</span>
          <span class="row-status-val">VpnService (без root)</span>
        </div>
        <div class="list-row">
          <span class="row-title">Пакет</span>
          <span class="row-status-val">com.starkbypass.app</span>
        </div>
        <div class="list-row">
          <span class="row-title">Версия</span>
          <span class="row-status-val">${APP_VERSION}</span>
        </div>
      </section>
    </div>
  `;
}

function escapeHtml(text) {
  return String(text ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function escapeAttr(text) {
  return escapeHtml(text).replaceAll("'", '&#39;');
}
