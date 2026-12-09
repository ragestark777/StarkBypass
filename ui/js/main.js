import { invoke, listen, showToast, waitForTauri } from './api.js';
import { icons } from './icons.js';
import { APP_VERSION, appState } from './state.js';
import { initTheme } from './theme.js';
import { bindHomeEvents, renderHome, tickHomeDynamic } from './tabs/home.js';
import { bindAppsEvents, loadAppsIfNeeded, renderApps } from './tabs/apps.js';
import {
  bindSettingsEvents,
  loadDiagnostics,
  loadSettingsDataIfNeeded,
  renderSettings,
  tickSettingsDynamic,
} from './tabs/settings.js';

// Apply saved theme & accent before first render
initTheme();

const topHeader = document.getElementById('top-header');
const pageHome = document.getElementById('page-home');
const pageApps = document.getElementById('page-apps');
const pageSettings = document.getElementById('page-settings');
const pageTitle = document.getElementById('page-title');
const appVersionEl = document.getElementById('app-version');
const networkIcon = document.getElementById('network-icon');
const networkLabel = document.getElementById('network-label');
const tabbar = document.getElementById('tabbar');

let activeTab = 'home';

function initStaticIcons() {
  document.getElementById('nav-icon-home').innerHTML = icons.home;
  document.getElementById('nav-icon-apps').innerHTML = icons.appsGrid;
  document.getElementById('nav-icon-settings').innerHTML = icons.settings;
  if (appVersionEl) appVersionEl.textContent = `v${APP_VERSION}`;
}

function updateChrome() {
  const s = appState.status;
  networkLabel.textContent = s.networkName || 'Системная сеть';
  networkIcon.innerHTML = s.networkType === 'cellular' ? icons.cellular : icons.wifi;

  const inSubpage = activeTab === 'settings' && Boolean(appState.settingsSubpage);
  topHeader.classList.toggle('hidden', inSubpage);
  tabbar.classList.toggle('hidden', inSubpage);

  if (activeTab === 'home') {
    pageTitle.textContent = 'StarkBypass';
    appVersionEl.classList.remove('hidden');
  } else if (activeTab === 'apps') {
    pageTitle.textContent = 'Приложения';
    appVersionEl.classList.add('hidden');
  } else {
    pageTitle.textContent = 'Настройки';
    appVersionEl.classList.add('hidden');
  }
}

function openSettingsSubpage(subpage, pushHistory = true) {
  appState.settingsSubpage = subpage;
  if (pushHistory && typeof history !== 'undefined' && history.pushState) {
    history.pushState({ tab: 'settings', subpage }, '');
  }
  updateChrome();
  if (subpage === 'diagnostics') {
    loadDiagnostics(pageSettings);
  } else if (
    subpage === 'dpi-strategies' ||
    subpage === 'dpi-tuning' ||
    subpage === 'byedpi-params' ||
    subpage === 'routing-socks5'
  ) {
    loadSettingsDataIfNeeded(pageSettings);
  } else {
    renderSettings(pageSettings);
  }
  pageSettings.scrollTop = 0;
}

function closeSettingsSubpage(fromPopState = false) {
  if (!appState.settingsSubpage) return;
  if (!fromPopState && history.state && history.state.subpage) {
    history.back();
    return;
  }
  appState.settingsSubpage = null;
  updateChrome();
  renderSettings(pageSettings);
  pageSettings.scrollTop = 0;
}

function switchTab(tab, subpage = null) {
  if (!tab) return;
  if (tab === 'strategies') tab = 'settings';
  activeTab = tab;

  if (tab !== 'settings') {
    appState.settingsSubpage = null;
  } else if (subpage) {
    appState.settingsSubpage = subpage;
    if (typeof history !== 'undefined' && history.pushState) {
      history.pushState({ tab: 'settings', subpage }, '');
    }
  } else {
    appState.settingsSubpage = null;
  }

  document.querySelectorAll('.dock-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tab);
  });

  pageHome.classList.toggle('active', tab === 'home');
  pageApps.classList.toggle('active', tab === 'apps');
  pageSettings.classList.toggle('active', tab === 'settings');

  updateChrome();

  if (tab === 'home') {
    renderHome(pageHome);
  } else if (tab === 'apps') {
    loadAppsIfNeeded(pageApps);
  } else if (tab === 'settings') {
    loadSettingsDataIfNeeded(pageSettings);
    pageSettings.scrollTop = 0;
  }
}

async function refreshStatus() {
  try {
    appState.status = await invoke('get_status');
    updateChrome();
    if (activeTab === 'home') {
      renderHome(pageHome);
    } else if (activeTab === 'settings') {
      renderSettings(pageSettings);
    }
  } catch (err) {
    appState.status.lastError = String(err);
    if (activeTab === 'home') renderHome(pageHome);
    showToast(`Ошибка инициализации: ${err}`);
  }
}

tabbar.addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-tab]');
  if (!btn) return;
  switchTab(btn.dataset.tab);
});

window.addEventListener('stark:navigate', (e) => {
  const detail = e.detail || {};
  switchTab(detail.tab || 'settings', detail.subpage || null);
});

window.addEventListener('popstate', () => {
  if (activeTab === 'settings' && appState.settingsSubpage) {
    closeSettingsSubpage(true);
  }
});

async function bootstrap() {
  initStaticIcons();
  bindHomeEvents(pageHome, refreshStatus);
  bindAppsEvents(pageApps);
  bindSettingsEvents(pageSettings, {
    onNavigateSubpage: (sub) => openSettingsSubpage(sub, true),
    onCloseSubpage: () => closeSettingsSubpage(false),
    onRefreshAll: refreshStatus,
  });

  updateChrome();
  renderHome(pageHome);

  const ready = await waitForTauri(5000);
  if (!ready) {
    appState.status.lastError = 'Tauri API unavailable';
    renderHome(pageHome);
    return;
  }

  const warpLayoutSig = (w) =>
    `${Boolean(w?.enabled)}|${Boolean(w?.discordEnabled)}|${w?.state || ''}|${w?.profileMode || 'auto'}|${w?.activeProfile || 'wifi'}|${w?.h2Active || 0}|${w?.h2Total || 0}`;

  await listen('vpn://status', (event) => {
    if (!event.payload) return;
    const prevState = appState.status.state;
    const prevStrat = appState.status.strategyId;
    const prevQuic = Boolean(appState.status.quicDrop);
    const prevLocalOnly = Boolean(appState.status.localOnly);
    const prevHybrid = JSON.stringify(appState.status.hybridConfig || {});
    const prevTgRunning = Boolean(appState.status.tgProxy?.running);
    const prevTgPort = appState.status.tgProxy?.port;
    const prevWarpEnabled = Boolean(appState.status.warp?.enabled);
    const prevWarpState = appState.status.warp?.state || '';
    const prevWarpSig = warpLayoutSig(appState.status.warp);
    appState.status = event.payload;
    const nextHybrid = JSON.stringify(appState.status.hybridConfig || {});
    const nextTgRunning = Boolean(appState.status.tgProxy?.running);
    const nextTgPort = appState.status.tgProxy?.port;
    const nextWarpEnabled = Boolean(appState.status.warp?.enabled);
    const nextWarpState = appState.status.warp?.state || '';
    const nextWarpSig = warpLayoutSig(appState.status.warp);
    updateChrome();
    if (activeTab === 'home') {
      if (
        prevState !== appState.status.state ||
        prevStrat !== appState.status.strategyId ||
        prevLocalOnly !== Boolean(appState.status.localOnly) ||
        prevHybrid !== nextHybrid ||
        prevTgRunning !== nextTgRunning ||
        prevTgPort !== nextTgPort ||
        prevWarpEnabled !== nextWarpEnabled ||
        prevWarpState !== nextWarpState
      ) {
        renderHome(pageHome);
      } else {
        tickHomeDynamic(pageHome);
      }
    } else if (activeTab === 'settings') {
      if (!appState.settingsSubpage) {
        renderSettings(pageSettings);
      } else if (appState.settingsSubpage === 'youtube-tunnel') {
        if (
          prevState !== appState.status.state ||
          prevQuic !== Boolean(appState.status.quicDrop) ||
          prevLocalOnly !== Boolean(appState.status.localOnly) ||
          prevWarpSig !== nextWarpSig
        ) {
          renderSettings(pageSettings);
        } else {
          tickSettingsDynamic(pageSettings);
        }
      } else if (appState.settingsSubpage === 'tg-proxy') {
        renderSettings(pageSettings);
      } else if (
        appState.settingsSubpage === 'dpi-strategies' &&
        (prevStrat !== appState.status.strategyId || prevQuic !== Boolean(appState.status.quicDrop))
      ) {
        renderSettings(pageSettings);
      }
    }
  });

  setInterval(() => {
    if (activeTab === 'home' && appState.status.state === 'connected') {
      tickHomeDynamic(pageHome);
    } else if (
      activeTab === 'settings' &&
      appState.settingsSubpage === 'youtube-tunnel' &&
      (appState.status.state === 'connected' || appState.status.state === 'connecting')
    ) {
      tickSettingsDynamic(pageSettings);
    }
  }, 1000);

  await refreshStatus();
  if (activeTab === 'apps') renderApps(pageApps);
}

bootstrap();
