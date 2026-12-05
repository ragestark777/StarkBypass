function resolveInvoke() {
  if (typeof window.__TAURI__?.core?.invoke === 'function') {
    return (cmd, args) => window.__TAURI__.core.invoke(cmd, args);
  }
  if (typeof window.__TAURI_INTERNALS__?.invoke === 'function') {
    return (cmd, args) => window.__TAURI_INTERNALS__.invoke(cmd, args);
  }
  return null;
}

export async function waitForTauri(timeoutMs = 5000) {
  if (document.readyState === 'loading') {
    await new Promise((resolve) =>
      document.addEventListener('DOMContentLoaded', resolve, { once: true })
    );
  }

  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (resolveInvoke()) {
      return true;
    }
    await new Promise((r) => setTimeout(r, 40));
  }
  return Boolean(resolveInvoke());
}

export async function invoke(cmd, args = {}) {
  let fn = resolveInvoke();
  if (!fn) {
    await waitForTauri(2000);
    fn = resolveInvoke();
  }
  if (!fn) {
    throw new Error('Tauri API unavailable');
  }
  return await fn(cmd, args);
}

export async function listen(event, handler) {
  if (typeof window.__TAURI__?.event?.listen === 'function') {
    return await window.__TAURI__.event.listen(event, handler);
  }

  const internals = window.__TAURI_INTERNALS__;
  if (internals && typeof internals.transformCallback === 'function') {
    const cbId = internals.transformCallback((payload) => handler(payload));
    const unlistenId = await invoke('plugin:event|listen', {
      event,
      target: { kind: 'Any' },
      handler: cbId,
    });
    return async () => {
      await invoke('plugin:event|unlisten', { event, eventId: unlistenId }).catch(() => {});
    };
  }

  return () => {};
}

let toastTimer = null;
export function showToast(message) {
  const el = document.getElementById('toast-banner');
  if (!el) return;
  el.textContent = message;
  el.classList.add('visible');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.classList.remove('visible');
  }, 2600);
}
