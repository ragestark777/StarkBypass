export const APP_VERSION = '0.1.3';

export const appState = {
  status: {
    state: 'disconnected',
    networkKey: 'default',
    networkName: 'Определение сети',
    networkType: 'unknown',
    strategyId: 'auto_balanced',
    strategyName: 'Авто (Сбалансированный)',
    quicDrop: true,
    rxBytesPerSec: 0,
    txBytesPerSec: 0,
    rxTotal: 0,
    txTotal: 0,
    connectedAtMs: 0,
    dohUrl: 'https://1.1.1.1/dns-query',
    splitTunnelMode: 'allow_selected',
    hybridConfig: {
      enabled: false,
      host: '127.0.0.1',
      port: 10808,
      username: '',
      password: '',
      routeMode: 'youtube_tg',
    },
    tgProxy: {
      running: false,
      port: 1443,
      secret: '',
      tgLink: '',
      cfProxyEnabled: true,
      customCfDomain: '',
      activeConnections: 0,
      totalConnections: 0,
      wsConnections: 0,
      cfConnections: 0,
      bytesUp: 0,
      bytesDown: 0,
      lastError: null,
    },
    warp: {
      enabled: true,
      discordEnabled: false,
      state: 'disconnected',
      endpoint: null,
      lastError: null,
      profileMode: 'auto',
      activeProfile: 'wifi',
      h2Active: 0,
      h2Total: 0,
      rxBytes: 0,
      txBytes: 0,
      dedupTxBytes: 0,
    },
    byedpi: {
      state: 'stopped',
      running: false,
      version: 'v0.17.3',
      restartCount: 0,
      tunLoopPackets: 0,
      flowsRouted: 0,
      flowsFallback: 0,
      localOnlyFailedFlows: 0,
      activeYtRoute: 'byedpi',
      lastYtSwitchReason: 'initial',
      lastError: null,
    },
    localOnly: false,
    lastError: null,
  },
  byedpiConfig: {
    loaded: false,
    params: '',
    defaultParams: '',
    presets: [],
  },
  hybridTest: { testing: false, ok: null, message: '' },
  tgTest: { testing: false, ok: null, message: '' },
  probes: [
    { serviceName: 'YouTube', host: 'youtube.com', latencyMs: null, ok: false },
    { serviceName: 'Discord', host: 'discord.com', latencyMs: null, ok: false },
    { serviceName: 'Telegram', host: 'web.telegram.org', latencyMs: null, ok: false },
  ],
  probing: false,
  autoTuning: false,
  apps: [],
  appsLoading: false,
  appsQuery: '',
  appsFilter: 'all',
  strategies: [],
  settingsSubpage: null,
  diagText: '',
  diagLoading: false,
};

export function formatRate(bytesPerSec) {
  if (bytesPerSec < 1024) return `${bytesPerSec} Б/с`;
  if (bytesPerSec < 1024 * 1024) return `${(bytesPerSec / 1024).toFixed(1)} КБ/с`;
  return `${(bytesPerSec / (1024 * 1024)).toFixed(2)} МБ/с`;
}

export function formatTotal(bytes) {
  const n = Math.max(0, Number(bytes) || 0);
  if (n === 0) return '0 Б';
  if (n < 1024) return `${n} Б`;
  if (n < 10 * 1024) return `${(n / 1024).toFixed(1)} КБ`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} КБ`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} МБ`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} ГБ`;
}

export function formatDuration(connectedAtMs) {
  if (!connectedAtMs) return '00:00:00';
  const totalSec = Math.max(0, Math.floor((Date.now() - connectedAtMs) / 1000));
  const h = String(Math.floor(totalSec / 3600)).padStart(2, '0');
  const m = String(Math.floor((totalSec % 3600) / 60)).padStart(2, '0');
  const s = String(totalSec % 60).padStart(2, '0');
  return `${h}:${m}:${s}`;
}
