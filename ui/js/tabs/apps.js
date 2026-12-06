import { invoke, showToast } from '../api.js';
import { icons } from '../icons.js';
import { appState } from '../state.js';

export function bindAppsEvents(container) {
  if (container.dataset.bound === '1') return;
  container.dataset.bound = '1';

  container.addEventListener('click', async (e) => {
    const target = e.target.closest('button, [data-action], label');
    if (!target || !container.contains(target)) return;

    const action = target.dataset.action;
    if (action === 'set-mode') {
      const nextMode = target.dataset.mode;
      if (!nextMode || appState.status.splitTunnelMode === nextMode) return;
      try {
        appState.status = await invoke('set_split_tunnel_mode', { mode: nextMode });
        showToast(
          nextMode === 'allow_selected'
            ? 'Режим: только выбранные'
            : 'Режим: все, кроме исключений'
        );
        await loadAppsIfNeeded(container, true);
      } catch (err) {
        showToast(`Ошибка смены режима: ${err}`);
      }
      return;
    }

    if (action === 'set-filter') {
      const filter = target.dataset.filter;
      if (!filter || appState.appsFilter === filter) return;
      appState.appsFilter = filter;
      container.querySelectorAll('[data-action="set-filter"]').forEach((btn) => {
        btn.classList.toggle('active', btn.dataset.filter === filter);
      });
      renderAppListOnly(container);
      return;
    }

    if (action === 'apply-preset') {
      const preset = target.dataset.preset;
      try {
        await invoke('apply_app_preset', { preset });
        appState.status = await invoke('get_status');
        showToast('Список очищен');
        await loadAppsIfNeeded(container, true);
      } catch (err) {
        showToast(`Ошибка сброса: ${err}`);
      }
      return;
    }

    if (action === 'toggle-app') {
      const pkg = target.dataset.pkg;
      const label = target.dataset.label;
      const item = appState.apps.find((x) => x.packageName === pkg);
      if (!item) return;
      const next = !item.selected;
      item.selected = next;
      target.classList.toggle('on', next);
      target.setAttribute('aria-checked', String(next));
      try {
        await invoke('toggle_app_rule', {
          packageName: pkg,
          appLabel: label,
          enabled: next,
        });
        updateModeHint(container);
        if (appState.appsFilter === 'selected') {
          renderAppListOnly(container);
        }
      } catch (err) {
        item.selected = !next;
        renderApps(container);
        showToast(`Ошибка сохранения: ${err}`);
      }
    }
  });

  container.addEventListener('input', (e) => {
    if (e.target && e.target.id === 'app-search-input') {
      appState.appsQuery = e.target.value;
      renderAppListOnly(container);
    }
  });
}

export async function loadAppsIfNeeded(container, force = false) {
  if (appState.appsLoading) return;
  if (!force && appState.apps.length > 0) {
    renderApps(container);
    return;
  }
  appState.appsLoading = true;
  renderApps(container);
  try {
    appState.apps = await invoke('get_installed_apps');
  } catch (err) {
    showToast(`Ошибка списка приложений: ${err}`);
  } finally {
    appState.appsLoading = false;
    renderApps(container);
  }
}

export function renderApps(container) {
  const mode = appState.status.splitTunnelMode || 'allow_selected';
  const filter = appState.appsFilter || 'all';
  const selectedCount = appState.apps.filter((a) => a.selected).length;

  container.innerHTML = `
    <div class="segmented" role="tablist">
      <button class="seg-btn ${mode === 'allow_selected' ? 'active' : ''}" data-action="set-mode" data-mode="allow_selected" id="mode-allow" type="button">Только выбранные</button>
      <button class="seg-btn ${mode === 'disallow_selected' ? 'active' : ''}" data-action="set-mode" data-mode="disallow_selected" id="mode-disallow" type="button">Все, кроме исключений</button>
    </div>

    <div class="search-box">
      ${icons.search}
      <input id="app-search-input" type="search" placeholder="Поиск по названию или пакету" value="${escapeAttr(appState.appsQuery)}" />
    </div>

    <div class="chip-row">
      <button class="chip-btn ${filter === 'all' ? 'active' : ''}" data-action="set-filter" data-filter="all" id="filter-all-btn" type="button">
        <span>Все (${appState.apps.length})</span>
      </button>
      <button class="chip-btn ${filter === 'selected' ? 'active' : ''}" data-action="set-filter" data-filter="selected" id="filter-selected-btn" type="button">
        <span>Выбранные (${selectedCount})</span>
      </button>
      <button class="chip-btn" data-action="apply-preset" data-preset="clear" id="preset-clear-btn" type="button">
        ${icons.trash}
        <span>Сбросить</span>
      </button>
    </div>

    <p class="section-label" id="apps-mode-hint"></p>
    <section class="group-card" id="apps-list-card"></section>
  `;

  updateModeHint(container);
  renderAppListOnly(container);
}

function updateModeHint(container) {
  const mode = appState.status.splitTunnelMode || 'allow_selected';
  const selectedCount = appState.apps.filter((a) => a.selected).length;
  const hint = container.querySelector('#apps-mode-hint');
  if (hint) {
    hint.textContent =
      mode === 'allow_selected'
        ? `Через туннель: отмеченные (${selectedCount})`
        : `Исключены из туннеля: ${selectedCount}`;
  }
  const selSpan = container.querySelector('#filter-selected-btn span');
  if (selSpan) {
    selSpan.textContent = `Выбранные (${selectedCount})`;
  }
}

function renderAppListOnly(container) {
  const card = container.querySelector('#apps-list-card');
  if (!card) return;

  const q = appState.appsQuery.trim().toLowerCase();
  const onlySelected = appState.appsFilter === 'selected';
  const filtered = appState.apps.filter((a) => {
    if (onlySelected && !a.selected) return false;
    if (!q) return true;
    return a.appLabel.toLowerCase().includes(q) || a.packageName.toLowerCase().includes(q);
  });

  card.innerHTML = appState.appsLoading
    ? `<div class="list-row"><span class="row-sub">Загрузка приложений...</span></div>`
    : filtered.length === 0
      ? `<div class="list-row"><span class="row-sub">Приложения не найдены</span></div>`
      : filtered
          .map(
            (a) => `
            <div class="list-row">
              <div class="row-left">
                ${
                  isSafeDataImage(a.iconBase64)
                    ? `<img class="app-icon-img" src="${escapeAttr(a.iconBase64)}" alt="" loading="lazy" />`
                    : `<span class="icon-badge bg-gray">${icons.appFallback}</span>`
                }
                <div class="row-text">
                  <span class="row-title">${escapeHtml(a.appLabel)}</span>
                  <span class="row-sub">${escapeHtml(a.packageName)}</span>
                </div>
              </div>
              <button
                class="ios-switch ${a.selected ? 'on' : ''}"
                type="button"
                role="switch"
                aria-checked="${a.selected}"
                data-action="toggle-app"
                data-pkg="${escapeAttr(a.packageName)}"
                data-label="${escapeAttr(a.appLabel)}"
              ></button>
            </div>
          `
          )
          .join('');
}

function isSafeDataImage(value) {
  return (
    typeof value === 'string' &&
    /^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/.test(value)
  );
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
