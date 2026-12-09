use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::watch;

use crate::byedpi::{ByeDpiManager, ByeDpiStatus, DEFAULT_CIADPI_PARAMS};
use crate::db::Database;
use crate::doh_resolver::DohResolver;
use crate::tg_ws_proxy::{self, TgProxyConfig, TgProxyManager, TgProxyStatus};
use crate::warp::{WarpManager, WarpStatus};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnLifecycle {
    Disconnected,
    Connecting,
    Connected,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DpiStrategy {
    pub id: String,
    pub name: String,
    pub is_preset: bool,
    pub split_mode: String,
    pub fragment_size: u8,
    pub disorder: bool,
    pub fake_ttl: u8,
    pub fake_repeats: u8,
    #[serde(default = "default_frag_delay_ms")]
    pub frag_delay_ms: u8,
    pub quic_drop: bool,
    pub http_host_mod: bool,
}

fn default_frag_delay_ms() -> u8 {
    3
}

impl Default for DpiStrategy {
    fn default() -> Self {
        Self {
            id: "auto_balanced".to_string(),
            name: "Авто (Сбалансированный)".to_string(),
            is_preset: true,
            split_mode: "sni".to_string(),
            fragment_size: 2,
            disorder: true,
            fake_ttl: 0,
            fake_repeats: 0,
            frag_delay_ms: 3,
            quic_drop: true,
            http_host_mod: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkContext {
    pub network_key: String,
    pub display_name: String,
    pub network_type: String,
}

impl Default for NetworkContext {
    fn default() -> Self {
        Self {
            network_key: "default".to_string(),
            display_name: "Системная сеть".to_string(),
            network_type: "unknown".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HybridConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub route_mode: String,
}

impl Default for HybridConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: "127.0.0.1".to_string(),
            port: 10808,
            username: String::new(),
            password: String::new(),
            route_mode: "youtube_tg".to_string(),
        }
    }
}

impl HybridConfig {
    pub fn disables_googlevideo_nxdomain(&self) -> bool {
        self.enabled && self.route_mode != "tg_only"
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusSnapshot {
    pub state: VpnLifecycle,
    pub network_key: String,
    pub network_name: String,
    pub network_type: String,
    pub strategy_id: String,
    pub strategy_name: String,
    pub quic_drop: bool,
    pub rx_bytes_per_sec: u64,
    pub tx_bytes_per_sec: u64,
    pub rx_total: u64,
    pub tx_total: u64,
    pub connected_at_ms: u64,
    pub doh_url: String,
    pub split_tunnel_mode: String,
    pub hybrid_config: HybridConfig,
    pub tg_proxy: TgProxyStatus,
    pub warp: WarpStatus,
    pub byedpi: ByeDpiStatus,
    pub local_only: bool,
    pub last_error: Option<String>,
}

pub struct AppState {
    pub db: Arc<Database>,
    pub vpn_state: RwLock<VpnLifecycle>,
    pub last_error: RwLock<Option<String>>,
    pub tun_fd: AtomicI32,
    #[cfg_attr(not(unix), allow(dead_code))]
    pub engine_gen: AtomicU64,
    pub rx_total: AtomicU64,
    pub tx_total: AtomicU64,
    pub rx_speed: AtomicU64,
    pub tx_speed: AtomicU64,
    pub connected_at_ms: AtomicU64,
    pub active_strategy: RwLock<DpiStrategy>,
    pub network: RwLock<NetworkContext>,
    pub youtube_route_pref: RwLock<String>,
    pub local_only: AtomicBool,
    pub doh_url: RwLock<String>,
    pub doh_resolver: Arc<DohResolver>,
    pub split_tunnel_mode: RwLock<String>,
    pub hybrid_config: RwLock<HybridConfig>,
    pub tg_proxy: Arc<TgProxyManager>,
    pub warp: Arc<WarpManager>,
    pub byedpi: Arc<ByeDpiManager>,
    pub shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
}

impl AppState {
    pub fn new(db: Arc<Database>) -> Self {
        let initial_strategy = db.get_default_or_last_strategy().unwrap_or_default();
        let doh_url = db
            .get_setting("doh_url")
            .ok()
            .flatten()
            .unwrap_or_else(|| "https://1.1.1.1/dns-query".to_string());
        let split_mode = db
            .get_setting("split_tunnel_mode")
            .ok()
            .flatten()
            .unwrap_or_else(|| "allow_selected".to_string());

        let default_hybrid = HybridConfig::default();
        let hybrid_enabled = db
            .get_setting("hybrid_enabled")
            .ok()
            .flatten()
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(default_hybrid.enabled);
        let hybrid_host = db
            .get_setting("hybrid_host")
            .ok()
            .flatten()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or(default_hybrid.host);
        let hybrid_port = db
            .get_setting("hybrid_port")
            .ok()
            .flatten()
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|&p| p > 0)
            .unwrap_or(default_hybrid.port);
        let hybrid_username = db
            .get_setting("hybrid_username")
            .ok()
            .flatten()
            .unwrap_or(default_hybrid.username);
        let hybrid_password = db
            .get_setting("hybrid_password")
            .ok()
            .flatten()
            .unwrap_or(default_hybrid.password);
        let hybrid_route_mode = db
            .get_setting("hybrid_route_mode")
            .ok()
            .flatten()
            .filter(|v| matches!(v.as_str(), "youtube_tg" | "tg_only" | "all_tun"))
            .unwrap_or(default_hybrid.route_mode);

        let hybrid_config = HybridConfig {
            enabled: hybrid_enabled,
            host: hybrid_host,
            port: hybrid_port,
            username: hybrid_username,
            password: hybrid_password,
            route_mode: hybrid_route_mode,
        };
        let warp_enabled = db
            .get_setting("warp_enabled")
            .ok()
            .flatten()
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(true);

        let doh_resolver = Arc::new(DohResolver::new(doh_url.clone()));
        doh_resolver.set_suppress_googlevideo_nxdomain(
            hybrid_config.disables_googlevideo_nxdomain(),
        );
        let warp = Arc::new(WarpManager::new(
            db.clone(),
            doh_resolver.clone(),
            warp_enabled,
        ));

        let tg_port = db
            .get_setting("tg_proxy_port")
            .ok()
            .flatten()
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|&p| p > 0)
            .unwrap_or(1443);
        let tg_secret = match db
            .get_setting("tg_proxy_secret")
            .ok()
            .flatten()
            .filter(|s| s.len() == 32 && hex::decode(s).is_ok())
        {
            Some(s) => s,
            None => {
                let s = tg_ws_proxy::generate_random_secret();
                let _ = db.set_setting("tg_proxy_secret", &s);
                s
            }
        };
        let tg_cf_enabled = db
            .get_setting("tg_proxy_cf_enabled")
            .ok()
            .flatten()
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(true);
        let tg_custom_cf = db
            .get_setting("tg_proxy_custom_cf")
            .ok()
            .flatten()
            .unwrap_or_default();
        let tg_proxy = Arc::new(TgProxyManager::new(
            TgProxyConfig {
                port: tg_port,
                secret: tg_secret,
                cf_proxy_enabled: tg_cf_enabled,
                custom_cf_domain: tg_custom_cf,
            },
            doh_resolver.clone(),
        ));

        let byedpi_params = db
            .get_setting("byedpi_params")
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_CIADPI_PARAMS.to_string());
        let byedpi = Arc::new(ByeDpiManager::new(byedpi_params));

        let local_only = db
            .get_setting("local_only")
            .ok()
            .flatten()
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

        let default_net = NetworkContext::default();
        let initial_yt_route = db
            .get_network_youtube_route(&default_net.network_key)
            .ok()
            .flatten()
            .filter(|v| matches!(v.as_str(), "byedpi" | "local_dpi" | "warp"))
            .unwrap_or_else(|| "byedpi".to_string());

        Self {
            db,
            vpn_state: RwLock::new(VpnLifecycle::Disconnected),
            last_error: RwLock::new(None),
            tun_fd: AtomicI32::new(-1),
            engine_gen: AtomicU64::new(0),
            rx_total: AtomicU64::new(0),
            tx_total: AtomicU64::new(0),
            rx_speed: AtomicU64::new(0),
            tx_speed: AtomicU64::new(0),
            connected_at_ms: AtomicU64::new(0),
            active_strategy: RwLock::new(initial_strategy),
            network: RwLock::new(default_net),
            youtube_route_pref: RwLock::new(initial_yt_route),
            local_only: AtomicBool::new(local_only),
            doh_resolver,
            doh_url: RwLock::new(doh_url),
            split_tunnel_mode: RwLock::new(split_mode),
            hybrid_config: RwLock::new(hybrid_config),
            tg_proxy,
            warp,
            byedpi,
            shutdown_tx: Mutex::new(None),
        }
    }

    pub fn is_local_only(&self) -> bool {
        self.local_only.load(Ordering::Relaxed)
    }

    #[allow(dead_code)]
    pub fn set_local_only(&self, enabled: bool) {
        self.local_only.store(enabled, Ordering::Relaxed);
        let _ = self
            .db
            .set_setting("local_only", if enabled { "1" } else { "0" });
    }

    pub fn snapshot(&self) -> StatusSnapshot {
        let state = *self.vpn_state.read().unwrap_or_else(|e| e.into_inner());
        let net = self.network.read().unwrap_or_else(|e| e.into_inner()).clone();
        let strat = self.active_strategy.read().unwrap_or_else(|e| e.into_inner()).clone();
        let doh_url = self.doh_url.read().unwrap_or_else(|e| e.into_inner()).clone();
        let split_tunnel_mode = self.split_tunnel_mode.read().unwrap_or_else(|e| e.into_inner()).clone();
        let hybrid_config = self.hybrid_config.read().unwrap_or_else(|e| e.into_inner()).clone();
        let tg_proxy = self.tg_proxy.status();
        let warp = self.warp.status_for_network(&net.network_key);
        let byedpi = self.byedpi.status();
        let local_only = self.is_local_only();
        let last_error = self.last_error.read().unwrap_or_else(|e| e.into_inner()).clone();

        StatusSnapshot {
            state,
            network_key: net.network_key,
            network_name: net.display_name,
            network_type: net.network_type,
            strategy_id: strat.id,
            strategy_name: strat.name,
            quic_drop: strat.quic_drop,
            rx_bytes_per_sec: self.rx_speed.load(Ordering::Relaxed),
            tx_bytes_per_sec: self.tx_speed.load(Ordering::Relaxed),
            rx_total: self.rx_total.load(Ordering::Relaxed),
            tx_total: self.tx_total.load(Ordering::Relaxed),
            connected_at_ms: self.connected_at_ms.load(Ordering::Relaxed),
            doh_url,
            split_tunnel_mode,
            hybrid_config,
            tg_proxy,
            warp,
            byedpi,
            local_only,
            last_error,
        }
    }
}
