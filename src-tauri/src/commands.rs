use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;
#[cfg(target_os = "android")]
use tauri::Manager;
use tauri::{AppHandle, State};

use crate::auto_tuner::{self, AutoTuneReport, ServiceCheckResult};
use crate::byedpi::{self, ByeDpiParamPreset, DEFAULT_CIADPI_PARAMS, MAX_SAVED_PRESETS};
use crate::diagnostics;
use crate::jni_bridge;
use crate::socks5::{self, Socks5Target};
use crate::state::{AppState, DpiStrategy, HybridConfig, StatusSnapshot, VpnLifecycle};
use crate::tg_ws_proxy::{TgProxyConfig, TgProxyTestResult};
#[cfg(target_os = "android")]
use crate::state::NetworkContext;

#[cfg(target_os = "android")]
pub struct AndroidVpnPlugin(pub tauri::plugin::PluginHandle<tauri::Wry>);

#[cfg(target_os = "android")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StartVpnPayload {
    split_tunnel_mode: String,
    packages: Vec<String>,
    user_cleared_allow: bool,
}

#[cfg(target_os = "android")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CheckPackagesPayload {
    packages: Vec<String>,
}

#[cfg(target_os = "android")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ActionResult {
    started: Option<bool>,
    stopped: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledAppItem {
    pub package_name: String,
    pub app_label: String,
    pub icon_base64: String,
    pub selected: bool,
}

#[cfg(target_os = "android")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstalledAppsPluginResp {
    apps: Vec<InstalledAppRaw>,
}

#[cfg(target_os = "android")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstalledAppRaw {
    package_name: String,
    app_label: String,
    icon_base64: String,
}

const DEFAULT_MEDIA_SOCIAL_PACKAGES: &[(&str, &str)] = &[
    ("com.google.android.youtube", "YouTube"),
    ("com.google.android.apps.youtube.music", "YouTube Music"),
    ("app.revanced.android.youtube", "YouTube ReVanced"),
    ("org.schabi.newpipe", "NewPipe"),
    ("com.discord", "Discord"),
    ("org.telegram.messenger", "Telegram"),
    ("org.telegram.messenger.web", "Telegram Web"),
    ("org.thunderdog.challegram", "Telegram X"),
    ("com.android.chrome", "Chrome"),
    ("org.mozilla.firefox", "Firefox"),
    ("com.yandex.browser", "Яндекс Браузер"),
    ("com.brave.browser", "Brave"),
    ("com.opera.browser", "Opera"),
    ("com.microsoft.emmx", "Edge"),
];

fn active_rule_type(mode: &str) -> &'static str {
    if mode == "disallow_selected" {
        "disallow"
    } else {
        "allow"
    }
}

async fn ensure_default_allow_apps_synced(
    app: &AppHandle,
    state: &Arc<AppState>,
) -> Result<Vec<String>, String> {
    let user_customized = state
        .db
        .get_setting("apps_user_customized")
        .ok()
        .flatten()
        .as_deref()
        == Some("1");
    let synced = state
        .db
        .get_setting("allow_apps_installed_synced")
        .ok()
        .flatten()
        .as_deref()
        == Some("1");

    let existing: Vec<String> = state
        .db
        .list_app_rules(Some("allow"))
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|r| r.package_name)
        .collect();

    if !user_customized
        && (existing.is_empty()
            || !synced
            || !existing.iter().any(|p| p == "com.google.android.youtube"))
    {
        #[cfg(target_os = "android")]
        {
            let plugin = app.state::<AndroidVpnPlugin>();
            let pkg_list: Vec<String> = DEFAULT_MEDIA_SOCIAL_PACKAGES
                .iter()
                .map(|(p, _)| (*p).to_string())
                .collect();
            if let Ok(resp) = plugin
                .0
                .run_mobile_plugin::<InstalledAppsPluginResp>(
                    "getInstalledDefaultApps",
                    CheckPackagesPayload { packages: pkg_list },
                )
            {
                if !resp.apps.is_empty() {
                    let rules: Vec<(String, String)> = resp
                        .apps
                        .into_iter()
                        .map(|a| (a.package_name, a.app_label))
                        .collect();
                    state
                        .db
                        .replace_app_rules("allow", &rules)
                        .map_err(|e| e.to_string())?;
                    let _ = state.db.set_setting("allow_apps_installed_synced", "1");
                    diagnostics::record(
                        "INFO",
                        "vpn",
                        format!("Synced {} installed default apps into SQLite allow rules", rules.len()),
                    );
                    return Ok(rules.into_iter().map(|(p, _)| p).collect());
                }
            }
        }
        #[cfg(not(target_os = "android"))]
        let _ = app;

        let fallback_rules: Vec<(String, String)> = DEFAULT_MEDIA_SOCIAL_PACKAGES
            .iter()
            .map(|(p, l)| ((*p).to_string(), (*l).to_string()))
            .collect();
        if existing.is_empty() {
            state
                .db
                .replace_app_rules("allow", &fallback_rules)
                .map_err(|e| e.to_string())?;
            return Ok(fallback_rules.into_iter().map(|(p, _)| p).collect());
        }
    }

    Ok(existing)
}

#[tauri::command]
pub fn get_status(app: AppHandle, state: State<'_, Arc<AppState>>) -> StatusSnapshot {
    #[cfg(target_os = "android")]
    {
        if let Some(plugin) = app.try_state::<AndroidVpnPlugin>() {
            if let Ok(net) = plugin
                .0
                .run_mobile_plugin::<NetworkContext>("getCurrentNetwork", ())
            {
                let mut guard = state.network.write().unwrap_or_else(|e| e.into_inner());
                if guard.network_key != net.network_key {
                    *guard = net.clone();
                    drop(guard);
                    if let Ok(Some(saved)) = state.db.get_network_strategy(&net.network_key) {
                        *state.active_strategy.write().unwrap_or_else(|e| e.into_inner()) = saved;
                    }
                }
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = app;
    state.snapshot()
}

#[tauri::command]
pub async fn start_vpn(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<StatusSnapshot, String> {
    #[cfg(target_os = "android")]
    {
        let plugin = app.state::<AndroidVpnPlugin>();
        let mode = state.split_tunnel_mode.read().unwrap_or_else(|e| e.into_inner()).clone();
        let rule_type = active_rule_type(&mode);
        let packages: Vec<String> = if rule_type == "allow" {
            ensure_default_allow_apps_synced(&app, state.inner()).await?
        } else {
            state
                .db
                .list_app_rules(Some(rule_type))
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|r| r.package_name)
                .collect()
        };
        let user_customized = state
            .db
            .get_setting("apps_user_customized")
            .ok()
            .flatten()
            .as_deref()
            == Some("1");
        let user_cleared_allow =
            mode == "allow_selected" && packages.is_empty() && user_customized;

        if let Ok(net) = plugin
            .0
            .run_mobile_plugin::<NetworkContext>("getCurrentNetwork", ())
        {
            *state.network.write().unwrap_or_else(|e| e.into_inner()) = net;
        }

        let res: ActionResult = plugin
            .0
            .run_mobile_plugin(
                "startVpn",
                StartVpnPayload {
                    split_tunnel_mode: mode,
                    packages,
                    user_cleared_allow,
                },
            )
            .map_err(|e| format!("Android startVpn failed: {e}"))?;

        diagnostics::record(
            "INFO",
            "vpn",
            format!("startVpn requested: started={:?}", res.started),
        );
        Ok(state.snapshot())
    }

    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, state);
        Err("VpnService доступен только на Android".to_string())
    }
}

#[tauri::command]
pub async fn stop_vpn(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<StatusSnapshot, String> {
    #[cfg(target_os = "android")]
    {
        let plugin = app.state::<AndroidVpnPlugin>();
        let res: ActionResult = plugin
            .0
            .run_mobile_plugin("stopVpn", ())
            .map_err(|e| format!("Android stopVpn failed: {e}"))?;
        diagnostics::record(
            "INFO",
            "vpn",
            format!("stopVpn requested: stopped={:?}", res.stopped),
        );
        Ok(state.snapshot())
    }

    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Ok(StatusSnapshot {
            state: VpnLifecycle::Disconnected,
            ..state.snapshot()
        })
    }
}

async fn restart_vpn_if_active(app: &AppHandle, state: &Arc<AppState>) {
    let is_active = matches!(
        *state.vpn_state.read().unwrap_or_else(|e| e.into_inner()),
        VpnLifecycle::Connected | VpnLifecycle::Connecting
    );
    if !is_active {
        return;
    }
    #[cfg(target_os = "android")]
    {
        let plugin = app.state::<AndroidVpnPlugin>();
        let mode = state.split_tunnel_mode.read().unwrap_or_else(|e| e.into_inner()).clone();
        let rule_type = active_rule_type(&mode);
        let packages: Vec<String> = if rule_type == "allow" {
            ensure_default_allow_apps_synced(app, state)
                .await
                .unwrap_or_default()
        } else {
            state
                .db
                .list_app_rules(Some(rule_type))
                .unwrap_or_default()
                .into_iter()
                .map(|r| r.package_name)
                .collect()
        };
        let user_customized = state
            .db
            .get_setting("apps_user_customized")
            .ok()
            .flatten()
            .as_deref()
            == Some("1");
        let user_cleared_allow =
            mode == "allow_selected" && packages.is_empty() && user_customized;
        let _ = plugin.0.run_mobile_plugin::<ActionResult>(
            "startVpn",
            StartVpnPayload {
                split_tunnel_mode: mode,
                packages,
                user_cleared_allow,
            },
        );
        diagnostics::record("INFO", "vpn", "VPN restarted to apply updated split-tunneling rules");
    }
    #[cfg(not(target_os = "android"))]
    let _ = app;
}

#[tauri::command]
pub async fn get_installed_apps(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<InstalledAppItem>, String> {
    let mode = state.split_tunnel_mode.read().unwrap_or_else(|e| e.into_inner()).clone();
    let rule_type = active_rule_type(&mode);
    let selected_set: HashSet<String> = if rule_type == "allow" {
        ensure_default_allow_apps_synced(&app, state.inner())
            .await?
            .into_iter()
            .collect()
    } else {
        state
            .db
            .list_app_rules(Some(rule_type))
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|r| r.package_name)
            .collect()
    };

    #[cfg(target_os = "android")]
    {
        let plugin = app.state::<AndroidVpnPlugin>();
        let resp: InstalledAppsPluginResp = plugin
            .0
            .run_mobile_plugin("getInstalledApps", ())
            .map_err(|e| format!("Не удалось получить список приложений: {e}"))?;

        let mut items: Vec<InstalledAppItem> = resp
            .apps
            .into_iter()
            .map(|a| InstalledAppItem {
                selected: selected_set.contains(&a.package_name),
                package_name: a.package_name,
                app_label: a.app_label,
                icon_base64: a.icon_base64,
            })
            .collect();
        items.sort_by(|a, b| {
            b.selected
                .cmp(&a.selected)
                .then_with(|| a.app_label.to_lowercase().cmp(&b.app_label.to_lowercase()))
        });
        Ok(items)
    }

    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, selected_set);
        Ok(Vec::new())
    }
}

#[tauri::command]
pub async fn set_split_tunnel_mode(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    mode: String,
) -> Result<StatusSnapshot, String> {
    let normalized = if mode == "disallow_selected" {
        "disallow_selected".to_string()
    } else {
        "allow_selected".to_string()
    };
    *state.split_tunnel_mode.write().unwrap_or_else(|e| e.into_inner()) = normalized.clone();
    state
        .db
        .set_setting("split_tunnel_mode", &normalized)
        .map_err(|e| e.to_string())?;
    restart_vpn_if_active(&app, &state).await;
    jni_bridge::emit_status_event();
    Ok(state.snapshot())
}

#[tauri::command]
pub async fn toggle_app_rule(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    package_name: String,
    app_label: String,
    enabled: bool,
) -> Result<(), String> {
    let mode = state.split_tunnel_mode.read().unwrap_or_else(|e| e.into_inner()).clone();
    let rule_type = active_rule_type(&mode);
    let _ = state.db.set_setting("apps_user_customized", "1");
    state
        .db
        .upsert_app_rule(&package_name, &app_label, rule_type, enabled)
        .map_err(|e| e.to_string())?;
    restart_vpn_if_active(&app, &state).await;
    Ok(())
}

#[tauri::command]
pub async fn apply_app_preset(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    preset: String,
) -> Result<(), String> {
    let mode = state.split_tunnel_mode.read().unwrap_or_else(|e| e.into_inner()).clone();
    let rule_type = active_rule_type(&mode);

    if preset == "clear" {
        let _ = state.db.set_setting("apps_user_customized", "1");
        state
            .db
            .clear_app_rules(rule_type)
            .map_err(|e| e.to_string())?;
        restart_vpn_if_active(&app, &state).await;
        return Ok(());
    }

    if preset == "media_social" {
        let _ = state.db.set_setting("apps_user_customized", "0");
        let _ = state.db.set_setting("allow_apps_installed_synced", "0");
        #[cfg(target_os = "android")]
        {
            let plugin = app.state::<AndroidVpnPlugin>();
            let resp: InstalledAppsPluginResp = plugin
                .0
                .run_mobile_plugin("getInstalledApps", ())
                .map_err(|e| e.to_string())?;
            let defaults: HashSet<&str> = DEFAULT_MEDIA_SOCIAL_PACKAGES
                .iter()
                .map(|(p, _)| *p)
                .collect();
            let rules: Vec<(String, String)> = resp
                .apps
                .into_iter()
                .filter(|a| defaults.contains(a.package_name.as_str()))
                .map(|a| (a.package_name, a.app_label))
                .collect();
            state
                .db
                .replace_app_rules("allow", &rules)
                .map_err(|e| e.to_string())?;
            let _ = state.db.set_setting("allow_apps_installed_synced", "1");
        }
        *state.split_tunnel_mode.write().unwrap_or_else(|e| e.into_inner()) = "allow_selected".to_string();
        state
            .db
            .set_setting("split_tunnel_mode", "allow_selected")
            .map_err(|e| e.to_string())?;
        restart_vpn_if_active(&app, &state).await;
        jni_bridge::emit_status_event();
        return Ok(());
    }

    Err("Неизвестный пресет приложений".to_string())
}

#[tauri::command]
pub fn list_strategies(state: State<'_, Arc<AppState>>) -> Result<Vec<DpiStrategy>, String> {
    state.db.list_strategies().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn select_strategy(
    state: State<'_, Arc<AppState>>,
    strategy_id: String,
) -> Result<StatusSnapshot, String> {
    let strat = state
        .db
        .get_strategy(&strategy_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Стратегия не найдена".to_string())?;

    let net = state.network.read().unwrap_or_else(|e| e.into_inner()).clone();
    state
        .db
        .set_setting("last_strategy_id", &strat.id)
        .map_err(|e| e.to_string())?;
    state
        .db
        .bind_network_strategy(&net, &strat.id)
        .map_err(|e| e.to_string())?;
    *state.active_strategy.write().unwrap_or_else(|e| e.into_inner()) = strat.clone();

    diagnostics::record(
        "INFO",
        "strategy",
        format!("Selected strategy '{}' for {}", strat.name, net.display_name),
    );
    jni_bridge::emit_status_event();
    Ok(state.snapshot())
}

#[tauri::command]
pub fn save_custom_strategy(
    state: State<'_, Arc<AppState>>,
    mut strategy: DpiStrategy,
) -> Result<StatusSnapshot, String> {
    if strategy.id.trim().is_empty() {
        strategy.id = "custom_manual".to_string();
    }
    if strategy.name.trim().is_empty() {
        strategy.name = "Пользовательская стратегия".to_string();
    }
    strategy.fragment_size = strategy.fragment_size.clamp(1, 4);
    strategy.fake_ttl = 0;
    strategy.fake_repeats = 0;
    strategy.frag_delay_ms = strategy.frag_delay_ms.clamp(1, 10);

    state
        .db
        .save_strategy(&strategy)
        .map_err(|e| e.to_string())?;
    *state.active_strategy.write().unwrap_or_else(|e| e.into_inner()) = strategy.clone();
    state
        .db
        .set_setting("last_strategy_id", &strategy.id)
        .map_err(|e| e.to_string())?;
    let net = state.network.read().unwrap_or_else(|e| e.into_inner()).clone();
    state
        .db
        .bind_network_strategy(&net, &strategy.id)
        .map_err(|e| e.to_string())?;

    diagnostics::record(
        "INFO",
        "strategy",
        format!("Saved & activated custom strategy '{}'", strategy.name),
    );
    jni_bridge::emit_status_event();
    Ok(state.snapshot())
}

fn validate_doh_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err("Некорректная длина DoH-адреса (1..=256 символов)".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("DoH-адрес не должен содержать пробелы или управляющие символы".to_string());
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err("DoH адрес должен начинаться с https://".to_string());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("Некорректный хост DoH-сервера".to_string());
    }
    let host_only = if authority.starts_with('[') {
        authority
            .split_once(']')
            .map(|(h, _)| h.trim_start_matches('['))
            .unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host_only.is_empty()
        || !host_only
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':')
    {
        return Err("Некорректный хост DoH-сервера".to_string());
    }
    Ok(trimmed.to_string())
}

fn sanitize_doh_url_for_log(url: &str) -> String {
    let trimmed = url.trim();
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host_part = authority.rsplit('@').next().unwrap_or(authority);
        if !host_part.is_empty() {
            return format!("https://{host_part}");
        }
    }
    "<invalid-doh>".to_string()
}

fn validate_hybrid_host(raw: &str) -> Result<String, String> {
    let host = raw.trim();
    if host.is_empty() {
        return Err("Укажите хост SOCKS5-сервера".to_string());
    }
    if host.len() > 253
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':')
    {
        return Err("Некорректный хост SOCKS5-сервера".to_string());
    }
    Ok(host.to_string())
}

#[tauri::command]
pub async fn set_doh_url(
    state: State<'_, Arc<AppState>>,
    url: String,
) -> Result<StatusSnapshot, String> {
    let trimmed = validate_doh_url(&url)?;
    state
        .db
        .set_setting("doh_url", &trimmed)
        .map_err(|e| e.to_string())?;
    *state.doh_url.write().unwrap_or_else(|e| e.into_inner()) = trimmed.clone();
    state.doh_resolver.set_url(trimmed.clone()).await;
    diagnostics::record(
        "INFO",
        "doh",
        format!("DoH upstream changed to {}", sanitize_doh_url_for_log(&trimmed)),
    );
    jni_bridge::emit_status_event();
    Ok(state.snapshot())
}

#[tauri::command]
pub async fn run_auto_tune(state: State<'_, Arc<AppState>>) -> Result<AutoTuneReport, String> {
    auto_tuner::run_auto_tune(state.inner().clone()).await
}

#[tauri::command]
pub async fn probe_services(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<ServiceCheckResult>, String> {
    Ok(auto_tuner::check_quick_services(state.inner().clone()).await)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HybridTestResult {
    pub ok: bool,
    pub latency_ms: u64,
    pub message: String,
}

#[tauri::command]
pub fn get_hybrid_config(state: State<'_, Arc<AppState>>) -> HybridConfig {
    state.hybrid_config.read().unwrap_or_else(|e| e.into_inner()).clone()
}

#[tauri::command]
pub fn save_hybrid_config(
    state: State<'_, Arc<AppState>>,
    mut config: HybridConfig,
) -> Result<StatusSnapshot, String> {
    config.host = validate_hybrid_host(&config.host)?;
    if config.port == 0 {
        return Err("Порт SOCKS5 должен быть от 1 до 65535".to_string());
    }
    if config.username.len() > 255 || config.password.len() > 255 {
        return Err("Логин или пароль SOCKS5 длиннее 255 байт".to_string());
    }
    if !matches!(config.route_mode.as_str(), "youtube_tg" | "tg_only" | "all_tun") {
        config.route_mode = "youtube_tg".to_string();
    }

    let port_str = config.port.to_string();
    let enabled_str = if config.enabled { "1" } else { "0" };
    state
        .db
        .set_settings_batch(&[
            ("hybrid_enabled", enabled_str),
            ("hybrid_host", &config.host),
            ("hybrid_port", &port_str),
            ("hybrid_username", &config.username),
            ("hybrid_password", &config.password),
            ("hybrid_route_mode", &config.route_mode),
        ])
        .map_err(|e| e.to_string())?;

    state
        .doh_resolver
        .set_suppress_googlevideo_nxdomain(config.disables_googlevideo_nxdomain());
    *state.hybrid_config.write().unwrap_or_else(|e| e.into_inner()) = config.clone();

    diagnostics::record(
        "INFO",
        "hybrid",
        format!(
            "Hybrid SOCKS5 config saved: enabled={}, server=<redacted>, mode={}",
            config.enabled, config.route_mode
        ),
    );
    jni_bridge::emit_status_event();
    Ok(state.snapshot())
}

#[tauri::command]
pub async fn test_hybrid_socks5(
    host: String,
    port: u16,
    username: String,
    password: String,
) -> Result<HybridTestResult, String> {
    let host_trimmed = validate_hybrid_host(&host)?;
    if port == 0 {
        return Err("Порт SOCKS5 должен быть от 1 до 65535".to_string());
    }
    if username.len() > 255 || password.len() > 255 {
        return Err("Логин или пароль SOCKS5 длиннее 255 байт".to_string());
    }

    let started = std::time::Instant::now();
    let target = Socks5Target::Domain("youtubei.googleapis.com".to_string(), 443);
    match socks5::connect_via_socks5(&host_trimmed, port, &username, &password, target).await {
        Ok(stream) => {
            drop(stream);
            let latency_ms = started.elapsed().as_millis() as u64;
            diagnostics::record(
                "INFO",
                "hybrid",
                format!("SOCKS5 test <redacted> -> youtubei.googleapis.com:443 OK ({latency_ms} ms)"),
            );
            Ok(HybridTestResult {
                ok: true,
                latency_ms,
                message: format!("SOCKS5 доступен ({latency_ms} мс)"),
            })
        }
        Err(err) => {
            let latency_ms = started.elapsed().as_millis() as u64;
            diagnostics::record(
                "WARN",
                "hybrid",
                format!("SOCKS5 test <redacted> failed ({latency_ms} ms): {err}"),
            );
            Ok(HybridTestResult {
                ok: false,
                latency_ms,
                message: err,
            })
        }
    }
}

#[cfg(target_os = "android")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OpenUrlPayload {
    url: String,
}

#[tauri::command]
pub async fn start_tg_proxy(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<StatusSnapshot, String> {
    #[cfg(target_os = "android")]
    {
        let plugin = app.state::<AndroidVpnPlugin>();
        let _: ActionResult = plugin
            .0
            .run_mobile_plugin("startTgProxy", ())
            .map_err(|e| format!("Android startTgProxy failed: {e}"))?;
        // Give the service a brief moment to bind
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        Ok(state.snapshot())
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        state.tg_proxy.start()?;
        Ok(state.snapshot())
    }
}

#[tauri::command]
pub async fn stop_tg_proxy(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<StatusSnapshot, String> {
    #[cfg(target_os = "android")]
    {
        let plugin = app.state::<AndroidVpnPlugin>();
        let _: ActionResult = plugin
            .0
            .run_mobile_plugin("stopTgProxy", ())
            .map_err(|e| format!("Android stopTgProxy failed: {e}"))?;
        state.tg_proxy.stop();
        jni_bridge::emit_status_event();
        Ok(state.snapshot())
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        state.tg_proxy.stop();
        Ok(state.snapshot())
    }
}

#[tauri::command]
pub async fn save_tg_proxy_config(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    port: u16,
    cf_proxy_enabled: bool,
    custom_cf_domain: String,
) -> Result<StatusSnapshot, String> {
    if port == 0 {
        return Err("Порт Telegram WS-прокси должен быть от 1 до 65535".to_string());
    }
    let cur = state.tg_proxy.config();
    let custom_clean = custom_cf_domain.trim().to_string();
    if !custom_clean.is_empty()
        && (custom_clean.len() > 253
            || !custom_clean
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
    {
        return Err("Некорректный CF-домен (допустимы только латинские буквы, цифры, '.' и '-')".to_string());
    }
    let next = TgProxyConfig {
        port,
        secret: cur.secret,
        cf_proxy_enabled,
        custom_cf_domain: custom_clean.clone(),
    };
    let port_str = port.to_string();
    let cf_str = if cf_proxy_enabled { "1" } else { "0" };
    state
        .db
        .set_settings_batch(&[
            ("tg_proxy_port", &port_str),
            ("tg_proxy_cf_enabled", cf_str),
            ("tg_proxy_custom_cf", &custom_clean),
        ])
        .map_err(|e| e.to_string())?;

    let was_running = state.tg_proxy.is_running();
    state.tg_proxy.update_config(next);
    if was_running {
        #[cfg(target_os = "android")]
        {
            let plugin = app.state::<AndroidVpnPlugin>();
            let _ = plugin.0.run_mobile_plugin::<ActionResult>("startTgProxy", ());
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = app;
            let _ = state.tg_proxy.start();
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = app;
    jni_bridge::emit_status_event();
    Ok(state.snapshot())
}

#[tauri::command]
pub async fn test_tg_proxy(
    state: State<'_, Arc<AppState>>,
) -> Result<TgProxyTestResult, String> {
    Ok(state.tg_proxy.run_self_test().await)
}

#[tauri::command]
pub async fn open_tg_proxy_link(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<String, String> {
    let status = state.tg_proxy.status();
    let url = status.tg_link;
    #[cfg(target_os = "android")]
    {
        let plugin = app.state::<AndroidVpnPlugin>();
        let _: ActionResult = plugin
            .0
            .run_mobile_plugin("openExternalUrl", OpenUrlPayload { url: url.clone() })
            .map_err(|e| format!("Не удалось открыть Telegram: {e}"))?;
        Ok(url)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Ok(url)
    }
}

#[tauri::command]
pub fn set_warp_enabled(
    state: State<'_, Arc<AppState>>,
    enabled: bool,
) -> Result<StatusSnapshot, String> {
    state.warp.set_enabled(enabled);

    let vpn_connected = *state.vpn_state.read().unwrap_or_else(|e| e.into_inner()) == VpnLifecycle::Connected;
    let yt_pref = state
        .youtube_route_pref
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if vpn_connected
        && auto_tuner::should_eagerly_start_warp(
            state.is_local_only(),
            enabled,
            state.warp.is_discord_enabled(),
            &yt_pref,
        )
    {
        let net_key = state.network.read().unwrap_or_else(|e| e.into_inner()).network_key.clone();
        state.warp.start_async(net_key);
    }
    diagnostics::record("INFO", "warp", format!("YouTube WARP channel set to enabled={enabled}"));
    jni_bridge::emit_status_event();
    Ok(state.snapshot())
}

#[tauri::command]
pub fn set_warp_profile(
    state: State<'_, Arc<AppState>>,
    mode: String,
) -> Result<StatusSnapshot, String> {
    state.warp.set_profile_override(&mode)?;
    diagnostics::record("INFO", "warp", format!("WARP profile override set to {mode}"));
    jni_bridge::emit_status_event();
    Ok(state.snapshot())
}

#[tauri::command]
pub fn set_warp_discord_enabled(
    state: State<'_, Arc<AppState>>,
    enabled: bool,
) -> Result<StatusSnapshot, String> {
    state.warp.set_discord_enabled(enabled);
    let vpn_active = matches!(
        *state.vpn_state.read().unwrap_or_else(|e| e.into_inner()),
        VpnLifecycle::Connected | VpnLifecycle::Connecting
    );
    if vpn_active {
        let yt_pref = state
            .youtube_route_pref
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let should_run = auto_tuner::should_eagerly_start_warp(
            state.is_local_only(),
            state.warp.is_enabled(),
            enabled,
            &yt_pref,
        );
        if should_run && !state.warp.is_running() {
            let net_key = state.network.read().unwrap_or_else(|e| e.into_inner()).network_key.clone();
            state.warp.start_async(net_key);
        } else if !should_run && state.warp.is_running() {
            state.warp.stop();
        }
    }
    diagnostics::record(
        "INFO",
        "warp",
        format!("Discord via MASQUE H2 set to enabled={enabled}"),
    );
    jni_bridge::emit_status_event();
    Ok(state.snapshot())
}

#[tauri::command]
pub fn set_local_only(
    state: State<'_, Arc<AppState>>,
    enabled: bool,
) -> Result<StatusSnapshot, String> {
    state.set_local_only(enabled);
    let vpn_active = matches!(
        *state.vpn_state.read().unwrap_or_else(|e| e.into_inner()),
        VpnLifecycle::Connected | VpnLifecycle::Connecting
    );
    if vpn_active {
        if enabled {
            if state.warp.is_running() {
                state.warp.stop();
            }
        } else {
            let yt_pref = state
                .youtube_route_pref
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if auto_tuner::should_eagerly_start_warp(
                false,
                state.warp.is_enabled(),
                state.warp.is_discord_enabled(),
                &yt_pref,
            ) && !state.warp.is_running()
            {
                let net_key = state
                    .network
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .network_key
                    .clone();
                state.warp.start_async(net_key);
            }
        }
    }
    diagnostics::record("INFO", "byedpi", format!("Local-only mode (no WARP) set to {enabled}"));
    jni_bridge::emit_status_event();
    Ok(state.snapshot())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ByeDpiConfigSnapshot {
    pub params: String,
    pub default_params: String,
    pub presets: Vec<ByeDpiParamPreset>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ByeDpiImportResult {
    pub imported_count: usize,
    pub active_params: String,
    pub presets: Vec<ByeDpiParamPreset>,
    pub status: StatusSnapshot,
}

fn load_byedpi_presets(state: &AppState) -> Vec<ByeDpiParamPreset> {
    state
        .db
        .get_setting("byedpi_presets")
        .ok()
        .flatten()
        .and_then(|json| serde_json::from_str::<Vec<ByeDpiParamPreset>>(&json).ok())
        .unwrap_or_default()
}

fn save_byedpi_presets(state: &AppState, presets: &[ByeDpiParamPreset]) -> Result<(), String> {
    let capped: Vec<&ByeDpiParamPreset> = presets.iter().take(MAX_SAVED_PRESETS).collect();
    let json = serde_json::to_string(&capped).map_err(|e| e.to_string())?;
    state
        .db
        .set_setting("byedpi_presets", &json)
        .map_err(|e| e.to_string())
}

async fn restart_byedpi_only_if_vpn_active(state: &AppState) {
    let is_vpn_active = || {
        matches!(
            *state.vpn_state.read().unwrap_or_else(|e| e.into_inner()),
            VpnLifecycle::Connected | VpnLifecycle::Connecting
        )
    };
    if is_vpn_active() {
        state.byedpi.stop_async().await;
        if is_vpn_active() {
            state.byedpi.start_async();
        }
    }
}

#[tauri::command]
pub fn get_byedpi_config(state: State<'_, Arc<AppState>>) -> ByeDpiConfigSnapshot {
    ByeDpiConfigSnapshot {
        params: state.byedpi.params(),
        default_params: DEFAULT_CIADPI_PARAMS.to_string(),
        presets: load_byedpi_presets(state.inner()),
    }
}

#[tauri::command]
pub async fn save_byedpi_params(
    state: State<'_, Arc<AppState>>,
    params: String,
) -> Result<StatusSnapshot, String> {
    let trimmed = params.trim().to_string();
    byedpi::validate_ciadpi_params(&trimmed)?;
    state
        .db
        .set_setting("byedpi_params", &trimmed)
        .map_err(|e| e.to_string())?;
    state.byedpi.set_params(trimmed.clone());

    let mut presets = load_byedpi_presets(state.inner());
    if trimmed != DEFAULT_CIADPI_PARAMS && !presets.iter().any(|p| p.params == trimmed) {
        presets.insert(
            0,
            ByeDpiParamPreset {
                name: format!("Профиль {}", presets.len() + 1),
                params: trimmed,
            },
        );
        presets.truncate(MAX_SAVED_PRESETS);
        let _ = save_byedpi_presets(state.inner(), &presets);
    }

    restart_byedpi_only_if_vpn_active(state.inner()).await;
    diagnostics::record("INFO", "byedpi", "ByeDPI parameters updated");
    jni_bridge::emit_status_event();
    Ok(state.snapshot())
}

#[tauri::command]
pub async fn reset_byedpi_params(state: State<'_, Arc<AppState>>) -> Result<StatusSnapshot, String> {
    state
        .db
        .set_setting("byedpi_params", DEFAULT_CIADPI_PARAMS)
        .map_err(|e| e.to_string())?;
    state.byedpi.set_params(DEFAULT_CIADPI_PARAMS.to_string());
    restart_byedpi_only_if_vpn_active(state.inner()).await;
    diagnostics::record("INFO", "byedpi", "ByeDPI parameters reset to default");
    jni_bridge::emit_status_event();
    Ok(state.snapshot())
}

#[tauri::command]
pub fn export_byedpi_params(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let active = state.byedpi.params();
    let presets = load_byedpi_presets(state.inner());
    byedpi::export_byedpi_params_bundle(&active, &presets)
}

#[tauri::command]
pub async fn import_byedpi_params(
    state: State<'_, Arc<AppState>>,
    content: String,
) -> Result<ByeDpiImportResult, String> {
    let bundle = byedpi::parse_byedpi_params_import(&content)?;
    let mut presets = load_byedpi_presets(state.inner());
    let mut imported_count = 0usize;
    for item in bundle.presets {
        if !presets.iter().any(|p| p.params == item.params) {
            presets.insert(0, item);
            imported_count += 1;
        }
    }
    presets.truncate(MAX_SAVED_PRESETS);
    save_byedpi_presets(state.inner(), &presets)?;

    let active_params = bundle.active_params;
    if !active_params.is_empty() {
        state
            .db
            .set_setting("byedpi_params", &active_params)
            .map_err(|e| e.to_string())?;
        state.byedpi.set_params(active_params.clone());
        restart_byedpi_only_if_vpn_active(state.inner()).await;
    }

    diagnostics::record(
        "INFO",
        "byedpi",
        format!("Imported ByeDPI params (new_presets={imported_count})"),
    );
    jni_bridge::emit_status_event();
    Ok(ByeDpiImportResult {
        imported_count,
        active_params: state.byedpi.params(),
        presets,
        status: state.snapshot(),
    })
}

#[tauri::command]
pub fn delete_byedpi_preset(
    state: State<'_, Arc<AppState>>,
    params: String,
) -> Result<Vec<ByeDpiParamPreset>, String> {
    let mut presets = load_byedpi_presets(state.inner());
    presets.retain(|p| p.params != params);
    save_byedpi_presets(state.inner(), &presets)?;
    Ok(presets)
}

#[tauri::command]
pub fn set_quic_drop(
    state: State<'_, Arc<AppState>>,
    enabled: bool,
) -> Result<StatusSnapshot, String> {
    let strat_id = state
        .active_strategy
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .id
        .clone();
    state
        .db
        .set_strategy_quic_drop(&strat_id, enabled)
        .map_err(|e| e.to_string())?;
    state
        .active_strategy
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .quic_drop = enabled;
    diagnostics::record("INFO", "dpi", format!("Quick QUIC UDP:443 drop set to {enabled}"));
    jni_bridge::emit_status_event();
    Ok(state.snapshot())
}

#[tauri::command]
pub fn get_logs() -> Vec<diagnostics::LogEntry> {
    diagnostics::list_logs()
}

fn build_diagnostics_text(state: &AppState) -> String {
    let snap = state.snapshot();
    let strat = state.active_strategy.read().unwrap_or_else(|e| e.into_inner()).clone();

    let active_profile_upper = if snap.warp.active_profile == "cell" {
        "CELL"
    } else {
        "WI-FI"
    };
    let profile_mode_human = match snap.warp.profile_mode.as_str() {
        "cell" => "manual (cell)",
        "wifi" => "manual (wifi)",
        _ => "auto (Авто)",
    };
    let quic_mode = if snap.quic_drop { "Drop" } else { "Allow" };
    let direction = if snap.local_only {
        "Только локально (ByeDPI -> Локальный DPI, без WARP)"
    } else if snap.warp.enabled {
        "Туннель (WARP)"
    } else {
        "Direct (Локальный DPI)"
    };
    let endpoint = snap.warp.endpoint.as_deref().unwrap_or("none");

    let mut lines = vec![
        format!("StarkBypass Diagnostics (v{})", env!("CARGO_PKG_VERSION")),
        format!("VPN State: {:?}", snap.state),
    ];
    if let Some(err) = snap.last_error.as_deref().filter(|s| !s.is_empty()) {
        lines.push(format!("VPN Last Error: {err}"));
    }
    lines.extend([
        format!(
            "Network (App): {} (type={}, key={})",
            snap.network_name, snap.network_type, snap.network_key
        ),
        format!(
            "Profile: active={} ({}), mode={}",
            active_profile_upper, snap.warp.active_profile, profile_mode_human
        ),
        format!("QUIC 443: {}", quic_mode),
        format!("Direction: {}", direction),
        format!(
            "Strategy: {} (id={}, split={}, frag={}B, delay={}ms, http_host_mod={})",
            snap.strategy_name,
            snap.strategy_id,
            strat.split_mode,
            strat.fragment_size,
            strat.frag_delay_ms,
            strat.http_host_mod
        ),
        format!(
            "MASQUE H2 / WARP: enabled={}, state={}, workers={}/{}, endpoint={}",
            snap.warp.enabled,
            snap.warp.state,
            snap.warp.h2_active,
            snap.warp.h2_total,
            endpoint
        ),
    ]);
    if let Some(err) = snap.warp.last_error.as_deref().filter(|s| !s.is_empty()) {
        lines.push(format!("WARP Last Error: {err}"));
    }
    let yt_route_pref = state
        .youtube_route_pref
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let effective_yt_route = match snap.byedpi.active_yt_route.as_str() {
        "byedpi" => "byedpi",
        "local_dpi" => "local_dpi",
        "warp" if !snap.local_only => "warp",
        _ => match yt_route_pref.as_str() {
            "local_dpi" => "local_dpi",
            "warp" if !snap.local_only => "warp",
            _ => "byedpi",
        },
    };
    let yt_switch_reason = if snap.byedpi.last_yt_switch_reason.is_empty() {
        "initial"
    } else {
        snap.byedpi.last_yt_switch_reason.as_str()
    };
    let ciadpi_port_hits = state.byedpi.tun_ciadpi_port_hits();
    let local_only_line = if snap.local_only {
        format!(
            "Local Only: local_only=true, closed_without_response={}",
            snap.byedpi.local_only_failed_flows
        )
    } else {
        "Local Only: local_only=false".to_string()
    };
    lines.extend([
        format!(
            "ByeDPI (ciadpi): running={}, state={:?}, version={}, restarts={}, flows_routed={}, flows_fallback={}, tun_loop_packets={} (ciadpi_port_hits={})",
            snap.byedpi.running,
            snap.byedpi.state,
            snap.byedpi.version,
            snap.byedpi.restart_count,
            snap.byedpi.flows_routed,
            snap.byedpi.flows_fallback,
            snap.byedpi.tun_loop_packets,
            ciadpi_port_hits
        ),
        format!(
            "YouTube Route: yt_route={} (reason={}, saved={})",
            effective_yt_route, yt_switch_reason, yt_route_pref
        ),
        local_only_line,
    ]);
    if let Some(err) = snap.byedpi.last_error.as_deref().filter(|s| !s.is_empty()) {
        lines.push(format!("ByeDPI Last Error: {err}"));
    }
    lines.extend([
        format!(
            "WARP Counters: RX={} bytes, TX={} bytes, dedup={} bytes",
            snap.warp.rx_bytes, snap.warp.tx_bytes, snap.warp.dedup_tx_bytes
        ),
        state.warp.telemetry_summary().format_line(&yt_route_pref),
        crate::tls_verify::format_spki_diagnostics_line(),
        format!(
            "TUN Counters: RX={} bytes ({} B/s), TX={} bytes ({} B/s)",
            snap.rx_total, snap.rx_bytes_per_sec, snap.tx_total, snap.tx_bytes_per_sec
        ),
        format!("DoH: {}", sanitize_doh_url_for_log(&snap.doh_url)),
        format!("Split Mode: {}", snap.split_tunnel_mode),
        format!(
            "TG Proxy: running={}, port={}, conns={}, up={} bytes, down={} bytes",
            snap.tg_proxy.running,
            snap.tg_proxy.port,
            snap.tg_proxy.active_connections,
            snap.tg_proxy.bytes_up,
            snap.tg_proxy.bytes_down
        ),
    ]);
    if let Some(err) = snap.tg_proxy.last_error.as_deref().filter(|s| !s.is_empty()) {
        lines.push(format!("TG Proxy Last Error: {err}"));
    }

    let header = lines.join("\n");
    diagnostics::export_text(&header)
}

#[tauri::command]
pub fn export_diagnostics(state: State<'_, Arc<AppState>>) -> String {
    build_diagnostics_text(state.inner())
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ShareDiagnosticsPayload {
    text: String,
    title: String,
    file_name: String,
    app_network_name: String,
    app_network_type: String,
    app_network_key: String,
}

#[tauri::command]
pub async fn share_diagnostics(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    let snap = state.snapshot();
    let text = build_diagnostics_text(state.inner());
    #[cfg(target_os = "android")]
    {
        let plugin = app.state::<AndroidVpnPlugin>();
        let _: ActionResult = plugin
            .0
            .run_mobile_plugin(
                "shareDiagnostics",
                ShareDiagnosticsPayload {
                    text,
                    title: "Логи StarkBypass".to_string(),
                    file_name: "starkbypass-diagnostics.txt".to_string(),
                    app_network_name: snap.network_name,
                    app_network_type: snap.network_type,
                    app_network_key: snap.network_key,
                },
            )
            .map_err(|e| format!("Не удалось открыть меню отправки: {e}"))?;
        Ok(())
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, snap, text);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::byedpi::CIADPI_VERSION_TAG;
    use crate::db::Database;

    #[test]
    fn test_build_diagnostics_text_includes_byedpi_yt_route_and_local_only() {
        let db = Arc::new(Database::open_in_memory().expect("in-memory db"));
        let state = AppState::new(db);
        state.byedpi.record_flow_routed();
        state.byedpi.record_flow_routed();
        state.byedpi.record_flow_fallback();
        state.byedpi.record_tun_loop_packet(true);
        state.byedpi.set_active_yt_route("local_dpi", "byedpi_double_zero_rx");

        let text_default = build_diagnostics_text(&state);
        assert!(text_default.contains(&format!(
            "ByeDPI (ciadpi): running=false, state=Stopped, version={CIADPI_VERSION_TAG}, restarts=0, flows_routed=2, flows_fallback=1, tun_loop_packets=1 (ciadpi_port_hits=1)"
        )));
        assert!(text_default.contains("yt_route=local_dpi (reason=byedpi_double_zero_rx"));
        assert!(text_default.contains("Local Only: local_only=false"));
        assert!(!text_default.contains("closed_without_response="));

        // Enable local_only and verify closed_without_response counter is emitted
        state.set_local_only(true);
        state.byedpi.record_local_only_failed_flow();
        state.byedpi.record_local_only_failed_flow();
        state.byedpi.set_active_yt_route("warp", "previous_state");

        let text_local = build_diagnostics_text(&state);
        assert!(text_local.contains("Local Only: local_only=true, closed_without_response=2"));
        // Even if active_yt_route held "warp", local_only clamps reported yt_route away from warp
        assert!(!text_local.contains("YouTube Route: yt_route=warp"));
    }

    #[test]
    fn test_doh_url_validation_and_redaction_strips_tokens_and_userinfo() {
        assert!(validate_doh_url("https://1.1.1.1/dns-query").is_ok());
        assert!(validate_doh_url("http://1.1.1.1/dns-query").is_err());
        assert!(validate_doh_url("https://user:pass@1.1.1.1/dns-query").is_err());
        assert!(validate_doh_url("https://1.1.1.1/dns-query\nINJECTED").is_err());
        assert!(validate_doh_url(&format!("https://1.1.1.1/{}", "a".repeat(260))).is_err());

        assert_eq!(
            sanitize_doh_url_for_log("https://dns.nextdns.io/abc123profile?token=secret"),
            "https://dns.nextdns.io"
        );
        assert_eq!(
            sanitize_doh_url_for_log("https://user:pass@dns.example.com/path"),
            "https://dns.example.com"
        );
    }

    #[test]
    fn test_validate_hybrid_host_rejects_control_chars_and_oversized() {
        assert!(validate_hybrid_host("127.0.0.1").is_ok());
        assert!(validate_hybrid_host("proxy.example.com").is_ok());
        assert!(validate_hybrid_host("").is_err());
        assert!(validate_hybrid_host("proxy.example.com\nFAKE").is_err());
        assert!(validate_hybrid_host("host with spaces").is_err());
        assert!(validate_hybrid_host(&"a".repeat(254)).is_err());
    }
}
