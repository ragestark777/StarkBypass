const STORAGE_THEME_KEY = 'starkbypass_theme';
const STORAGE_ACCENT_KEY = 'starkbypass_accent';

export const THEME_OPTIONS = [
  {
    id: 'dark',
    name: 'Тёмная',
    desc: 'Глубокий тёмный OLED по умолчанию',
    dots: ['#0b0b0d', '#161618', '#0a84ff'],
    icon: 'moon',
    iconBg: 'bg-blue',
    defaultAccent: 'blue',
  },
  {
    id: 'forest',
    name: 'Зелёная',
    desc: 'Тёмный лес с лаймовым акцентом',
    dots: ['#0a110c', '#121c15', '#a3e635'],
    icon: 'leaf',
    iconBg: 'bg-lime',
    defaultAccent: 'lime',
  },
  {
    id: 'light',
    name: 'Светлая',
    desc: 'Светлый режим с мягкими карточками',
    dots: ['#f3f6f4', '#ffffff', '#0a84ff'],
    icon: 'sun',
    iconBg: 'bg-amber',
    defaultAccent: 'blue',
  },
  {
    id: 'auto',
    name: 'Авто',
    desc: 'Следует за системной темой Android',
    dots: ['#0b0b0d', '#f3f6f4', '#0a84ff'],
    icon: 'autoTheme',
    iconBg: 'bg-indigo',
    defaultAccent: 'blue',
  },
];

export const ACCENT_PRESETS = [
  { id: 'blue', name: 'Синий', hex: '#0a84ff' },
  { id: 'cyan', name: 'Голубой', hex: '#38bdf8' },
  { id: 'purple', name: 'Фиолетовый', hex: '#8b5cf6' },
  { id: 'lime', name: 'Лайм', hex: '#a3e635' },
  { id: 'orange', name: 'Оранжевый', hex: '#fb923c' },
];

let mediaQuery = null;

function hexToRgb(hex) {
  const clean = String(hex || '').replace('#', '').trim();
  const full =
    clean.length === 3
      ? clean
          .split('')
          .map((c) => c + c)
          .join('')
      : clean;
  if (!/^[0-9a-fA-F]{6}$/.test(full)) {
    return { r: 10, g: 132, b: 255 };
  }
  return {
    r: parseInt(full.slice(0, 2), 16),
    g: parseInt(full.slice(2, 4), 16),
    b: parseInt(full.slice(4, 6), 16),
  };
}

function resolveAccentHex(accentValue) {
  const preset = ACCENT_PRESETS.find((p) => p.id === accentValue);
  if (preset) return preset.hex;
  if (typeof accentValue === 'string' && /^#[0-9a-fA-F]{6}$/.test(accentValue.trim())) {
    return accentValue.trim();
  }
  return '#0a84ff';
}

function computeReadableFg({ r, g, b }) {
  const luminance = (0.299 * r + 0.587 * g + 0.114 * b) / 255;
  return luminance > 0.62 ? '#0b0b0d' : '#ffffff';
}

export function getSavedTheme() {
  try {
    const val = localStorage.getItem(STORAGE_THEME_KEY);
    if (val && THEME_OPTIONS.some((t) => t.id === val)) {
      return val;
    }
  } catch {}
  return 'dark';
}

export function getSavedAccent() {
  try {
    const val = localStorage.getItem(STORAGE_ACCENT_KEY);
    if (val) {
      if (ACCENT_PRESETS.some((p) => p.id === val)) return val;
      if (/^#[0-9a-fA-F]{6}$/.test(val)) return val;
    }
  } catch {}
  return 'blue';
}

export function getThemeLabel(themeId = getSavedTheme()) {
  const found = THEME_OPTIONS.find((t) => t.id === themeId);
  return found ? found.name : 'Тёмная';
}

export function getAccentHex(accentId = getSavedAccent()) {
  return resolveAccentHex(accentId);
}

export function applyThemeAndAccent(themeId = getSavedTheme(), accentId = getSavedAccent()) {
  const root = document.documentElement;
  let effectiveTheme = themeId;
  if (themeId === 'auto') {
    const prefersLight =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-color-scheme: light)').matches;
    effectiveTheme = prefersLight ? 'light' : 'dark';
  }
  root.setAttribute('data-theme', effectiveTheme);

  const hex = resolveAccentHex(accentId);
  const rgb = hexToRgb(hex);
  const fg = computeReadableFg(rgb);

  root.style.setProperty('--accent', hex);
  root.style.setProperty('--accent-rgb', `${rgb.r}, ${rgb.g}, ${rgb.b}`);
  root.style.setProperty('--accent-fg', fg);
}

export function setTheme(themeId, autoSwitchAccent = true) {
  const option = THEME_OPTIONS.find((t) => t.id === themeId);
  if (!option) return;
  try {
    localStorage.setItem(STORAGE_THEME_KEY, themeId);
  } catch {}

  let accent = getSavedAccent();
  if (autoSwitchAccent) {
    if (themeId === 'forest') {
      accent = 'lime';
      try {
        localStorage.setItem(STORAGE_ACCENT_KEY, accent);
      } catch {}
    } else if (accent === 'lime' && themeId !== 'forest') {
      accent = option.defaultAccent || 'blue';
      try {
        localStorage.setItem(STORAGE_ACCENT_KEY, accent);
      } catch {}
    }
  }

  applyThemeAndAccent(themeId, accent);
}

export function setAccent(accentId) {
  try {
    localStorage.setItem(STORAGE_ACCENT_KEY, accentId);
  } catch {}
  applyThemeAndAccent(getSavedTheme(), accentId);
}

export function initTheme() {
  applyThemeAndAccent(getSavedTheme(), getSavedAccent());
  if (typeof window !== 'undefined' && window.matchMedia && !mediaQuery) {
    mediaQuery = window.matchMedia('(prefers-color-scheme: light)');
    const onChange = () => {
      if (getSavedTheme() === 'auto') {
        applyThemeAndAccent('auto', getSavedAccent());
      }
    };
    if (typeof mediaQuery.addEventListener === 'function') {
      mediaQuery.addEventListener('change', onChange);
    }
  }
}
