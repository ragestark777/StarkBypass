use base64::Engine as _;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::Rng;
use serde::{Deserialize, Serialize};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch, Notify};

use crate::db::Database;
use crate::diagnostics;
use crate::doh_resolver::DohResolver;
use crate::dpi_engine;
use crate::jni_bridge;
use crate::state::DpiStrategy;
use crate::warp_masque::{
    self, MasqueH2Tunnel, MASQUE_CANDIDATE_SNIS, MASQUE_H2_ENDPOINTS, MASQUE_H2_RESERVE_ENDPOINTS,
};

#[cfg_attr(not(unix), allow(dead_code))]
const WARP_DEFAULT_PEER_PUBKEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
#[cfg_attr(not(unix), allow(dead_code))]
const WARP_API_HOST: &str = "api.cloudflareclient.com";
#[cfg_attr(not(unix), allow(dead_code))]
const WARP_REG_URL: &str = "https://api.cloudflareclient.com/v0a2158/reg";
const WARP_MTU: usize = 1280;
const UDP_WORKER_COUNT: usize = 1;
const MASQUE_WORKER_COUNT: usize = 3;
const MASQUE_CELL_WORKER_COUNT: usize = 2;

#[cfg(test)]
pub(crate) fn masque_worker_count_for_network(network_key: &str) -> usize {
    if network_key.starts_with("cell_") {
        MASQUE_CELL_WORKER_COUNT
    } else {
        MASQUE_WORKER_COUNT
    }
}

const WARP_PORTS: &[u16] = &[
    4500, 1701, 500, 2408, 1018, 859, 890, 903, 942, 1070, 1387, 2371, 3138, 4177, 864, 878, 880,
    894, 908, 928, 934, 939, 943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1074, 1180,
    1843, 2506, 3476, 3581, 3854, 4198, 4233, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319,
    8742, 8854, 8886,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarpTelemetrySummary {
    pub dead_tx_without_rx: u64,
    pub dead_zero_rx_resets: u64,
    pub ttfb_sum_ms: u64,
    pub ttfb_samples: u64,
    pub local_dpi_fallbacks: u64,
    pub yt_fallback_gate_active: bool,
    pub active_combos: Vec<String>,
}

impl WarpTelemetrySummary {
    pub fn avg_ttfb_ms(&self) -> Option<u64> {
        self.ttfb_sum_ms.checked_div(self.ttfb_samples)
    }

    pub fn format_line(&self, yt_route_pref: &str) -> String {
        let dead_total = self
            .dead_tx_without_rx
            .saturating_add(self.dead_zero_rx_resets);
        let avg_ttfb = match self.avg_ttfb_ms() {
            Some(ms) => format!("{ms}ms"),
            None => "none".to_string(),
        };
        let gate_state = if self.yt_fallback_gate_active {
            "active"
        } else {
            "inactive"
        };
        let route = match yt_route_pref {
            "byedpi" => "byedpi",
            "local_dpi" => "local_dpi",
            _ => "warp",
        };
        let combos = if self.active_combos.is_empty() {
            "none".to_string()
        } else {
            self.active_combos.join(", ")
        };
        format!(
            "WARP Telemetry: dead_workers={dead_total} (tx_without_rx={}, zero_rx_resets={}), avg_ttfb={avg_ttfb}, local_dpi_fallbacks={}, yt_route={route} (gate={gate_state}), active_combos=[{combos}]",
            self.dead_tx_without_rx,
            self.dead_zero_rx_resets,
            self.local_dpi_fallbacks
        )
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WarpStatus {
    pub enabled: bool,
    pub discord_enabled: bool,
    pub state: String, // "disabled" | "connecting" | "connected" | "fallback"
    pub endpoint: Option<String>,
    pub last_error: Option<String>,
    pub profile_mode: String,   // "auto" | "cell" | "wifi"
    pub active_profile: String, // "cell" | "wifi"
    pub h2_active: usize,
    pub h2_total: usize,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub dedup_tx_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct WarpAccount {
    pub private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub reserved: [u8; 3],
    pub ipv4: Ipv4Addr,
}

#[cfg_attr(not(unix), allow(dead_code))]
pub enum WarpStreamMsg {
    Data(Vec<u8>),
    Eof,
    Reset,
}

#[cfg_attr(not(unix), allow(dead_code))]
pub struct WarpTcpStream {
    pub worker_id: String,
    pub to_warp_tx: mpsc::Sender<Vec<u8>>,
    pub from_warp_rx: mpsc::Receiver<WarpStreamMsg>,
    pub wake: Arc<Notify>,
}

struct ConnectReq {
    dst_ip: Ipv4Addr,
    dst_port: u16,
    is_media_stream: bool,
    reply_tx: oneshot::Sender<Result<WarpTcpStream, String>>,
}

struct ActiveWarpSession {
    handle: SocketHandle,
    _local_port: u16,
    to_warp_rx: mpsc::Receiver<Vec<u8>>,
    pending_to_warp: VecDeque<u8>,
    from_warp_tx: mpsc::Sender<WarpStreamMsg>,
    pending_connect: Option<oneshot::Sender<Result<WarpTcpStream, String>>>,
    client_stream_tx: Option<mpsc::Sender<Vec<u8>>>,
    client_stream_rx: Option<mpsc::Receiver<WarpStreamMsg>>,
    stream_counter: Option<Arc<AtomicUsize>>,
    media_stream_counter: Option<Arc<AtomicUsize>>,
    last_send_queue: usize,
    tx_stalled_since: Option<Instant>,
    rx_payload_bytes: u64,
    created_at: Instant,
    client_eof: bool,
    sent_eof: bool,
}

impl Drop for ActiveWarpSession {
    fn drop(&mut self) {
        if let Some(counter) = self.stream_counter.take() {
            let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_sub(1))
            });
        }
        if let Some(counter) = self.media_stream_counter.take() {
            let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_sub(1))
            });
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerKind {
    Udp,
    MasqueH2,
}

struct WorkerSlot {
    id: String,
    kind: WorkerKind,
    healthy: AtomicBool,
    connect_tx: RwLock<Option<mpsc::Sender<ConnectReq>>>,
    wake_notify: Arc<Notify>,
    endpoint_label: RwLock<Option<String>>,
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    dedup_tx_bytes: AtomicU64,
    recent_failures: AtomicU32,
    active_streams: Arc<AtomicUsize>,
    active_media_streams: Arc<AtomicUsize>,
}

impl WorkerSlot {
    fn new(id: String, kind: WorkerKind) -> Self {
        Self {
            id,
            kind,
            healthy: AtomicBool::new(false),
            connect_tx: RwLock::new(None),
            wake_notify: Arc::new(Notify::new()),
            endpoint_label: RwLock::new(None),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            dedup_tx_bytes: AtomicU64::new(0),
            recent_failures: AtomicU32::new(0),
            active_streams: Arc::new(AtomicUsize::new(0)),
            active_media_streams: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn set_active(&self, ep_label: String, conn_tx: mpsc::Sender<ConnectReq>) {
        *self.connect_tx.write().unwrap_or_else(|e| e.into_inner()) = Some(conn_tx);
        *self.endpoint_label.write().unwrap_or_else(|e| e.into_inner()) = Some(ep_label);
        self.recent_failures.store(0, Ordering::Relaxed);
        self.active_streams.store(0, Ordering::Relaxed);
        self.active_media_streams.store(0, Ordering::Relaxed);
        self.healthy.store(true, Ordering::SeqCst);
    }

    fn set_inactive(&self) {
        self.healthy.store(false, Ordering::SeqCst);
        *self.connect_tx.write().unwrap_or_else(|e| e.into_inner()) = None;
        *self.endpoint_label.write().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

pub struct WarpManager {
    db: Arc<Database>,
    doh: Arc<DohResolver>,
    enabled: AtomicBool,
    discord_via_warp: AtomicBool,
    state: RwLock<String>,
    endpoint: RwLock<Option<String>>,
    last_error: RwLock<Option<String>>,
    workers: RwLock<Vec<Arc<WorkerSlot>>>,
    active_endpoints: Mutex<HashSet<SocketAddr>>,
    active_masque_ips: Arc<Mutex<HashMap<u64, Ipv4Addr>>>,
    bad_masque_snis: Mutex<HashMap<(String, String), Instant>>,
    combo_memory: Mutex<MasqueComboMemory>,
    rx_closed_tracker: Mutex<RxClosedLifetimeTracker>,
    proactive_rotations_in_flight: Arc<AtomicUsize>,
    proactive_last_started_at: Mutex<Option<Instant>>,
    proactive_backoff_secs: AtomicU64,
    masque_res_seq: AtomicU64,
    prefer_masque_h2: AtomicBool,
    udp_low_byte_stalls: AtomicU32,
    rr_counter: AtomicUsize,
    ready_notify: Arc<Notify>,
    shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
    running: AtomicBool,
    current_network_key: RwLock<Option<String>>,
    profile_override: RwLock<String>,
    rt_handle: Mutex<Option<tokio::runtime::Handle>>,
    dead_tx_without_rx: AtomicU64,
    dead_zero_rx_resets: AtomicU64,
    ttfb_sum_ms: AtomicU64,
    ttfb_samples: AtomicU64,
    local_dpi_fallbacks: AtomicU64,
    yt_fallback_gate_active: AtomicBool,
}

impl WarpManager {
    pub fn new(db: Arc<Database>, doh: Arc<DohResolver>, initial_enabled: bool) -> Self {
        let saved_profile = db
            .get_setting("warp_profile_override")
            .ok()
            .flatten()
            .filter(|m| matches!(m.as_str(), "auto" | "cell" | "wifi"))
            .unwrap_or_else(|| "auto".to_string());
        let discord_enabled = db
            .get_setting("warp_discord_enabled")
            .ok()
            .flatten()
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        Self {
            db,
            doh,
            enabled: AtomicBool::new(initial_enabled),
            discord_via_warp: AtomicBool::new(discord_enabled),
            state: RwLock::new(if initial_enabled {
                "disconnected".to_string()
            } else {
                "disabled".to_string()
            }),
            endpoint: RwLock::new(None),
            last_error: RwLock::new(None),
            workers: RwLock::new(Vec::new()),
            active_endpoints: Mutex::new(HashSet::new()),
            active_masque_ips: Arc::new(Mutex::new(HashMap::new())),
            bad_masque_snis: Mutex::new(HashMap::new()),
            combo_memory: Mutex::new(MasqueComboMemory::new()),
            rx_closed_tracker: Mutex::new(RxClosedLifetimeTracker::new()),
            proactive_rotations_in_flight: Arc::new(AtomicUsize::new(0)),
            proactive_last_started_at: Mutex::new(None),
            proactive_backoff_secs: AtomicU64::new(PROACTIVE_ROTATE_MIN_COOLDOWN_SECS),
            masque_res_seq: AtomicU64::new(1),
            prefer_masque_h2: AtomicBool::new(false),
            udp_low_byte_stalls: AtomicU32::new(0),
            rr_counter: AtomicUsize::new(0),
            ready_notify: Arc::new(Notify::new()),
            shutdown_tx: Mutex::new(None),
            running: AtomicBool::new(false),
            current_network_key: RwLock::new(None),
            profile_override: RwLock::new(saved_profile),
            rt_handle: Mutex::new(None),
            dead_tx_without_rx: AtomicU64::new(0),
            dead_zero_rx_resets: AtomicU64::new(0),
            ttfb_sum_ms: AtomicU64::new(0),
            ttfb_samples: AtomicU64::new(0),
            local_dpi_fallbacks: AtomicU64::new(0),
            yt_fallback_gate_active: AtomicBool::new(false),
        }
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn record_local_dpi_fallback(&self) {
        self.local_dpi_fallbacks.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn set_yt_fallback_gate_active(&self, active: bool) {
        self.yt_fallback_gate_active.store(active, Ordering::Relaxed);
    }

    pub fn telemetry_summary(&self) -> WarpTelemetrySummary {
        let active_combos: Vec<String> = {
            let guard = self.workers.read().unwrap_or_else(|e| e.into_inner());
            guard
                .iter()
                .filter(|w| w.kind == WorkerKind::MasqueH2 && w.healthy.load(Ordering::Relaxed))
                .filter_map(|w| {
                    w.endpoint_label
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone()
                })
                .collect()
        };
        WarpTelemetrySummary {
            dead_tx_without_rx: self.dead_tx_without_rx.load(Ordering::Relaxed),
            dead_zero_rx_resets: self.dead_zero_rx_resets.load(Ordering::Relaxed),
            ttfb_sum_ms: self.ttfb_sum_ms.load(Ordering::Relaxed),
            ttfb_samples: self.ttfb_samples.load(Ordering::Relaxed),
            local_dpi_fallbacks: self.local_dpi_fallbacks.load(Ordering::Relaxed),
            yt_fallback_gate_active: self.yt_fallback_gate_active.load(Ordering::Relaxed),
            active_combos,
        }
    }

    pub fn set_runtime_handle(&self, handle: Option<tokio::runtime::Handle>) {
        *self.rt_handle.lock().unwrap_or_else(|e| e.into_inner()) = handle;
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    pub fn is_discord_enabled(&self) -> bool {
        self.discord_via_warp.load(Ordering::Relaxed)
    }

    pub fn set_discord_enabled(&self, enabled: bool) {
        self.discord_via_warp.store(enabled, Ordering::Relaxed);
        let _ = self
            .db
            .set_setting("warp_discord_enabled", if enabled { "1" } else { "0" });
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn should_route_domain_via_warp(&self, domain: &str) -> bool {
        is_youtube_domain(domain) || (self.is_discord_enabled() && is_discord_domain(domain))
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
        let _ = self
            .db
            .set_setting("warp_enabled", if enabled { "1" } else { "0" });
        if !enabled {
            self.stop();
            *self.state.write().unwrap_or_else(|e| e.into_inner()) = "disabled".to_string();
            *self.endpoint.write().unwrap_or_else(|e| e.into_inner()) = None;
            *self.last_error.write().unwrap_or_else(|e| e.into_inner()) = None;
        } else if !self.running.load(Ordering::Relaxed) {
            *self.state.write().unwrap_or_else(|e| e.into_inner()) = "disconnected".to_string();
        }
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn is_ready(&self) -> bool {
        if !self.enabled.load(Ordering::Relaxed) {
            return false;
        }
        let guard = self.workers.read().unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .any(|w| w.healthy.load(Ordering::Relaxed) && w.connect_tx.read().unwrap_or_else(|e| e.into_inner()).is_some())
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub async fn wait_until_ready(&self, timeout: Duration) -> bool {
        if self.is_ready() {
            return true;
        }
        if !self.enabled.load(Ordering::Relaxed) {
            return false;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.is_ready() {
                return true;
            }
            if !self.running.load(Ordering::Relaxed) || !self.enabled.load(Ordering::Relaxed) {
                return self.is_ready();
            }
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return self.is_ready();
            }
            let _ = tokio::time::timeout(rem.min(Duration::from_millis(250)), self.ready_notify.notified()).await;
        }
    }

    pub(crate) fn effective_is_cellular(&self, network_key: &str) -> bool {
        let mode = self.profile_override.read().unwrap_or_else(|e| e.into_inner());
        match mode.as_str() {
            "cell" => true,
            "wifi" => false,
            _ => network_key.starts_with("cell_"),
        }
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn is_auto_profile(&self) -> bool {
        self.profile_override
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_str()
            == "auto"
    }

    pub fn set_profile_override(self: &Arc<Self>, mode: &str) -> Result<(), String> {
        let norm = mode.trim().to_ascii_lowercase();
        if !matches!(norm.as_str(), "auto" | "cell" | "wifi") {
            return Err(format!("Unsupported profile mode: {mode}"));
        }
        *self.profile_override.write().unwrap_or_else(|e| e.into_inner()) = norm.clone();
        let _ = self.db.set_setting("warp_profile_override", &norm);

        if self.running.load(Ordering::SeqCst) && self.enabled.load(Ordering::Relaxed) {
            let net_opt = self.current_network_key.read().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(net_key) = net_opt {
                self.start_async(net_key);
            }
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub fn status(&self) -> WarpStatus {
        self.status_for_network("")
    }

    pub fn status_for_network(&self, fallback_network_key: &str) -> WarpStatus {
        let cur_net = self.current_network_key.read().unwrap_or_else(|e| e.into_inner()).clone();
        let eff_net = cur_net
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback_network_key);
        let profile_mode = self.profile_override.read().unwrap_or_else(|e| e.into_inner()).clone();
        let active_profile = if self.effective_is_cellular(eff_net) {
            "cell"
        } else {
            "wifi"
        }
        .to_string();

        let (h2_active, h2_total, rx_bytes, tx_bytes, dedup_tx_bytes) =
            if self.running.load(Ordering::Relaxed) {
                let guard = self.workers.read().unwrap_or_else(|e| e.into_inner());
                let mut act = 0usize;
                let mut tot = 0usize;
                let mut rx = 0u64;
                let mut tx = 0u64;
                let mut dedup = 0u64;
                for w in guard.iter() {
                    rx = rx.saturating_add(w.rx_bytes.load(Ordering::Relaxed));
                    tx = tx.saturating_add(w.tx_bytes.load(Ordering::Relaxed));
                    dedup = dedup.saturating_add(w.dedup_tx_bytes.load(Ordering::Relaxed));
                    if w.kind == WorkerKind::MasqueH2 {
                        tot += 1;
                        if w.healthy.load(Ordering::Relaxed) {
                            act += 1;
                        }
                    }
                }
                (act, tot, rx, tx, dedup)
            } else {
                (0, 0, 0, 0, 0)
            };

        WarpStatus {
            enabled: self.enabled.load(Ordering::Relaxed),
            discord_enabled: self.discord_via_warp.load(Ordering::Relaxed),
            state: self.state.read().unwrap_or_else(|e| e.into_inner()).clone(),
            endpoint: self.endpoint.read().unwrap_or_else(|e| e.into_inner()).clone(),
            last_error: self.last_error.read().unwrap_or_else(|e| e.into_inner()).clone(),
            profile_mode,
            active_profile,
            h2_active,
            h2_total,
            rx_bytes,
            tx_bytes,
            dedup_tx_bytes,
        }
    }

    pub fn start_async(self: &Arc<Self>, network_key: String) {
        if !self.enabled.load(Ordering::Relaxed) {
            return;
        }
        let handle = {
            let mut guard = self.rt_handle.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref existing) = *guard {
                Some(existing.clone())
            } else if let Ok(cur) = tokio::runtime::Handle::try_current() {
                *guard = Some(cur.clone());
                Some(cur)
            } else {
                None
            }
        };
        let Some(handle) = handle else {
            let msg = "WARP start skipped: TUN Tokio runtime is not active".to_string();
            diagnostics::record("WARN", "warp", &msg);
            *self.last_error.write().unwrap_or_else(|e| e.into_inner()) = Some(msg);
            return;
        };

        self.stop();

        let (sh_tx, sh_rx) = watch::channel(false);
        *self.shutdown_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(sh_tx);
        *self.current_network_key.write().unwrap_or_else(|e| e.into_inner()) = Some(network_key.clone());
        self.running.store(true, Ordering::SeqCst);
        self.prefer_masque_h2.store(false, Ordering::SeqCst);
        self.udp_low_byte_stalls.store(0, Ordering::SeqCst);
        self.active_endpoints.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.active_masque_ips.lock().unwrap_or_else(|e| e.into_inner()).clear();

        let h2_count = if self.effective_is_cellular(&network_key) {
            MASQUE_CELL_WORKER_COUNT
        } else {
            MASQUE_WORKER_COUNT
        };
        let mut slots = Vec::with_capacity(UDP_WORKER_COUNT + h2_count);
        for i in 0..UDP_WORKER_COUNT {
            slots.push(Arc::new(WorkerSlot::new(format!("udp-{i}"), WorkerKind::Udp)));
        }
        for i in 0..h2_count {
            slots.push(Arc::new(WorkerSlot::new(
                format!("masque-h2-{i}"),
                WorkerKind::MasqueH2,
            )));
        }
        *self.workers.write().unwrap_or_else(|e| e.into_inner()) = slots.clone();

        *self.state.write().unwrap_or_else(|e| e.into_inner()) = "connecting".to_string();
        *self.last_error.write().unwrap_or_else(|e| e.into_inner()) = None;
        jni_bridge::emit_status_event();

        // Spawn parallel UDP workers (each with its own WireGuard keypair)
        for (slot_idx, slot) in slots.iter().take(UDP_WORKER_COUNT).enumerate() {
            let mgr = self.clone();
            let net = network_key.clone();
            let sh = sh_rx.clone();
            let wslot = slot.clone();
            handle.spawn(async move {
                mgr.run_udp_worker(slot_idx, wslot, net, sh).await;
            });
        }

        // Spawn parallel MASQUE HTTP/2 TCP 443 workers in parallel (distinct edge IPs & ECDSA identities)
        for (h2_idx, h2_slot) in slots
            .iter()
            .skip(UDP_WORKER_COUNT)
            .take(h2_count)
            .enumerate()
        {
            let mgr = self.clone();
            let net = network_key.clone();
            let sh = sh_rx.clone();
            let slot_clone = h2_slot.clone();
            handle.spawn(async move {
                mgr.run_masque_h2_worker(h2_idx, slot_clone, net, sh).await;
            });
        }

        // Periodic pool RX/TX diagnostics logger
        let mgr = self.clone();
        let mut log_sh = sh_rx;
        handle.spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(3));
            let mut prev_rx = 0u64;
            let mut prev_tx = 0u64;
            let mut next_milestone = 256 * 1024u64;
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        let (tot_rx, tot_tx, active_desc) = mgr.pool_totals();
                        if tot_rx != prev_rx || tot_tx != prev_tx || tot_rx >= next_milestone {
                            while tot_rx >= next_milestone {
                                next_milestone += 256 * 1024;
                            }
                            prev_rx = tot_rx;
                            prev_tx = tot_tx;
                            diagnostics::record(
                                "INFO",
                                "warp",
                                format!("WARP pool RX={tot_rx}B TX={tot_tx}B [{active_desc}]"),
                            );
                        }
                    }
                    _ = log_sh.changed() => {
                        if *log_sh.borrow() {
                            break;
                        }
                    }
                }
            }
        });
    }

    pub fn stop(&self) {
        if let Some(tx) = self.shutdown_tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = tx.send(true);
        }
        {
            let mut guard = self.workers.write().unwrap_or_else(|e| e.into_inner());
            for w in guard.iter() {
                w.set_inactive();
            }
            guard.clear();
        }
        self.active_endpoints.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.active_masque_ips.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.bad_masque_snis.lock().unwrap_or_else(|e| e.into_inner()).clear();
        *self.current_network_key.write().unwrap_or_else(|e| e.into_inner()) = None;
        self.running.store(false, Ordering::SeqCst);
        if self.enabled.load(Ordering::Relaxed) {
            *self.state.write().unwrap_or_else(|e| e.into_inner()) = "disconnected".to_string();
        } else {
            *self.state.write().unwrap_or_else(|e| e.into_inner()) = "disabled".to_string();
        }
        *self.endpoint.write().unwrap_or_else(|e| e.into_inner()) = None;
    }

    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    pub fn on_network_changed(self: &Arc<Self>, new_network_key: String) {
        if !self.running.load(Ordering::SeqCst)
            || !self.enabled.load(Ordering::Relaxed)
            || new_network_key.is_empty()
            || new_network_key == "offline"
        {
            return;
        }
        let prev = self.current_network_key.read().unwrap_or_else(|e| e.into_inner()).clone();
        if prev.as_deref() == Some(new_network_key.as_str()) {
            return;
        }
        diagnostics::record(
            "INFO",
            "warp",
            format!(
                "WARP network changed ({} -> {}) -> restarting pool",
                prev.as_deref().unwrap_or("none"),
                new_network_key
            ),
        );
        self.start_async(new_network_key);
    }

    fn pool_totals(&self) -> (u64, u64, String) {
        let guard = self.workers.read().unwrap_or_else(|e| e.into_inner());
        let mut rx = 0u64;
        let mut tx = 0u64;
        let mut parts = Vec::new();
        for w in guard.iter() {
            let wrx = w.rx_bytes.load(Ordering::Relaxed);
            let wtx = w.tx_bytes.load(Ordering::Relaxed);
            let wdedup = w.dedup_tx_bytes.load(Ordering::Relaxed);
            rx = rx.saturating_add(wrx);
            tx = tx.saturating_add(wtx);
            let dedup_suffix = if wdedup > 0 {
                format!("/dedup={wdedup}B")
            } else {
                String::new()
            };
            if w.healthy.load(Ordering::Relaxed) {
                let ep = w
                    .endpoint_label
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
                    .unwrap_or_else(|| "?".to_string());
                parts.push(format!("{}={ep}:rx={wrx}B/tx={wtx}B{dedup_suffix}", w.id));
            } else if wtx > 0 {
                parts.push(format!("{}(down):rx={wrx}B/tx={wtx}B{dedup_suffix}", w.id));
            }
        }
        (rx, tx, parts.join(", "))
    }

    fn refresh_summary_state(&self) {
        if !self.enabled.load(Ordering::Relaxed) || !self.running.load(Ordering::Relaxed) {
            return;
        }
        let guard = self.workers.read().unwrap_or_else(|e| e.into_inner());
        let mut udp_eps = Vec::new();
        let mut h2_eps = Vec::new();
        for w in guard.iter() {
            if w.healthy.load(Ordering::Relaxed) {
                if let Some(ep) = w.endpoint_label.read().unwrap_or_else(|e| e.into_inner()).clone() {
                    match w.kind {
                        WorkerKind::Udp => udp_eps.push(ep),
                        WorkerKind::MasqueH2 => h2_eps.push(ep),
                    }
                }
            }
        }
        drop(guard);

        let total_healthy = udp_eps.len() + h2_eps.len();
        if total_healthy > 0 {
            let summary = match (udp_eps.len(), h2_eps.len()) {
                (u, h) if u > 0 && h > 0 => format!("pool({u} UDP + {h} H2:443)"),
                (1, 0) => udp_eps[0].clone(),
                (u, 0) => format!("pool({u} UDP)"),
                (0, _) => h2_eps[0].clone(),
                _ => "pool".to_string(),
            };
            *self.endpoint.write().unwrap_or_else(|e| e.into_inner()) = Some(summary);
            *self.state.write().unwrap_or_else(|e| e.into_inner()) = "connected".to_string();
            *self.last_error.write().unwrap_or_else(|e| e.into_inner()) = None;
            self.ready_notify.notify_waiters();
        } else {
            *self.endpoint.write().unwrap_or_else(|e| e.into_inner()) = None;
            *self.state.write().unwrap_or_else(|e| e.into_inner()) = "connecting".to_string();
        }
        jni_bridge::emit_status_event();
    }

    fn note_udp_low_byte_stall(&self) {
        let count = self.udp_low_byte_stalls.fetch_add(1, Ordering::SeqCst) + 1;
        if count >= 1 && !self.prefer_masque_h2.swap(true, Ordering::SeqCst) {
            diagnostics::record(
                "WARN",
                "warp",
                format!("TSPUs cut UDP after low bytes ({count}x) -> routing YouTube exclusively via healthy MASQUE HTTP/2 pool"),
            );
        }
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub async fn connect_tcp(
        &self,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        is_media_stream: bool,
    ) -> Result<WarpTcpStream, String> {
        self.connect_tcp_excluding(dst_ip, dst_port, is_media_stream, None)
            .await
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub async fn connect_tcp_excluding(
        &self,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        is_media_stream: bool,
        exclude_worker_id: Option<&str>,
    ) -> Result<WarpTcpStream, String> {
        let ready: Vec<Arc<WorkerSlot>> = {
            let guard = self.workers.read().unwrap_or_else(|e| e.into_inner());
            guard
                .iter()
                .filter(|w| {
                    w.healthy.load(Ordering::Relaxed)
                        && w.connect_tx.read().unwrap_or_else(|e| e.into_inner()).is_some()
                        && exclude_worker_id.is_none_or(|ex| w.id != ex)
                })
                .cloned()
                .collect()
        };

        if ready.is_empty() {
            return Err(if exclude_worker_id.is_some() {
                "WARP pool has no other healthy worker".to_string()
            } else {
                "WARP pool has no ready workers".to_string()
            });
        }

        let h2_ready: Vec<Arc<WorkerSlot>> = ready
            .iter()
            .filter(|w| w.kind == WorkerKind::MasqueH2)
            .cloned()
            .collect();

        // Whenever at least one MASQUE H2 worker is healthy, keep all YouTube streams on MASQUE H2
        // and never send initial youtubei/www requests onto degraded UDP workers.
        let mut candidates = if !h2_ready.is_empty() {
            h2_ready
        } else {
            ready
        };

        let is_cellular = self
            .current_network_key
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_deref()
            .map(|k| self.effective_is_cellular(k))
            .unwrap_or_else(|| self.effective_is_cellular(""));

        let rr = self.rr_counter.fetch_add(1, Ordering::Relaxed);
        sort_warp_workers_for_request(&mut candidates, is_cellular, is_media_stream, rr);

        let connect_wait = if is_cellular {
            Duration::from_millis(8200)
        } else {
            Duration::from_millis(3600)
        };

        let mut last_err = "WARP connect failed".to_string();
        for worker in candidates.into_iter().take(3) {
            let Some(tx) = worker.connect_tx.read().unwrap_or_else(|e| e.into_inner()).clone() else {
                continue;
            };
            let (reply_tx, reply_rx) = oneshot::channel();
            if tx
                .send(ConnectReq {
                    dst_ip,
                    dst_port,
                    is_media_stream,
                    reply_tx,
                })
                .await
                .is_err()
            {
                if !self.is_running() {
                    return Err("WARP stopped".to_string());
                }
                worker.recent_failures.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            worker.wake_notify.notify_one();

            match tokio::time::timeout(connect_wait, reply_rx).await {
                Ok(Ok(Ok(mut stream))) => {
                    worker.recent_failures.store(0, Ordering::Relaxed);
                    stream.worker_id = worker.id.clone();
                    return Ok(stream);
                }
                Ok(Ok(Err(e))) => {
                    if !self.is_running() {
                        return Err("WARP stopped".to_string());
                    }
                    worker.recent_failures.fetch_add(1, Ordering::Relaxed);
                    last_err = format!("{}: {e}", worker.id);
                }
                Ok(Err(_)) => {
                    if !self.is_running() {
                        return Err("WARP stopped".to_string());
                    }
                    worker.recent_failures.fetch_add(1, Ordering::Relaxed);
                    last_err = format!("{}: connect canceled", worker.id);
                }
                Err(_) => {
                    worker.recent_failures.fetch_add(1, Ordering::Relaxed);
                    last_err = format!("{}: TCP handshake timeout", worker.id);
                }
            }
        }

        Err(last_err)
    }

    /// Fallback DNS query over TCP:53 to 1.1.1.1 routed through the active WARP / MASQUE H2 pool.
    /// Used only when all direct DoH endpoints fail while WARP is ready.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub async fn resolve_dns_wire_via_tunnel(&self, query_wire: &[u8]) -> Option<Vec<u8>> {
        if query_wire.len() < 12 || query_wire.len() > u16::MAX as usize || !self.is_ready() {
            return None;
        }
        let mut stream = tokio::time::timeout(
            Duration::from_millis(2500),
            self.connect_tcp(Ipv4Addr::new(1, 1, 1, 1), 53, false),
        )
        .await
        .ok()?
        .ok()?;

        let mut framed = Vec::with_capacity(2 + query_wire.len());
        framed.extend_from_slice(&(query_wire.len() as u16).to_be_bytes());
        framed.extend_from_slice(query_wire);
        if stream.to_warp_tx.send(framed).await.is_err() {
            return None;
        }
        stream.wake.notify_one();

        let mut buf = Vec::with_capacity(512);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(2500);
        while tokio::time::Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(rem, stream.from_warp_rx.recv()).await {
                Ok(Some(WarpStreamMsg::Data(chunk))) => {
                    buf.extend_from_slice(&chunk);
                    if buf.len() >= 2 {
                        let expected = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                        if expected >= 12 && buf.len() >= 2 + expected {
                            let resp = &buf[2..2 + expected];
                            if validate_dns_wire_response(query_wire, resp) {
                                return Some(resp.to_vec());
                            }
                            diagnostics::record(
                                "WARN",
                                "warp",
                                "Rejected invalid DNS fallback response from 1.1.1.1:53 via tunnel",
                            );
                            return None;
                        }
                    }
                    if buf.len() > 8192 {
                        return None;
                    }
                }
                _ => break,
            }
        }
        None
    }

    fn has_healthy_h2(&self) -> bool {
        let guard = self.workers.read().unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .any(|w| w.kind == WorkerKind::MasqueH2 && w.healthy.load(Ordering::Relaxed))
    }

    async fn run_udp_worker(
        self: Arc<Self>,
        slot_idx: usize,
        slot: Arc<WorkerSlot>,
        network_key: String,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        // Give MASQUE HTTP/2 workers 6s head start so UDP doesn't burn handshake/TX probes unnecessarily
        tokio::select! {
            _ = shutdown_rx.changed() => return,
            _ = tokio::time::sleep(Duration::from_secs(6)) => {}
        }

        let mut account_opt: Option<WarpAccount> = None;
        let mut excluded_endpoints: HashSet<SocketAddr> = HashSet::new();
        let mut consecutive_low_byte_stalls: u32 = 0;
        while !*shutdown_rx.borrow() && self.enabled.load(Ordering::Relaxed) {
            if self.has_healthy_h2() {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(15)) => {}
                }
                continue;
            }

            let account = match account_opt.as_ref() {
                Some(acc) => acc.clone(),
                None => match self.ensure_registered_slot(slot_idx).await {
                    Ok(acc) => {
                        account_opt = Some(acc.clone());
                        acc
                    }
                    Err(e) => {
                        diagnostics::record(
                            "WARN",
                            "warp",
                            format!("[{}] WARP registration failed: {e}", slot.id),
                        );
                        tokio::select! {
                            _ = shutdown_rx.changed() => break,
                            _ = tokio::time::sleep(Duration::from_secs(15)) => {}
                        }
                        continue;
                    }
                },
            };
            let Some((udp_sock, tunn, chosen_ep)) = self
                .select_and_handshake(
                    slot_idx,
                    &account,
                    &network_key,
                    &excluded_endpoints,
                    &mut shutdown_rx,
                )
                .await
            else {
                if *shutdown_rx.borrow() || !self.enabled.load(Ordering::Relaxed) {
                    break;
                }
                excluded_endpoints.clear();
                let wait_secs = if self.has_healthy_h2() { 30 } else { 2 };
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(wait_secs)) => {}
                }
                continue;
            };

            let ep_str = chosen_ep.to_string();
            diagnostics::record(
                "INFO",
                "warp",
                format!(
                    "[{}] connected: endpoint={ep_str}, ipv4={}, mtu={WARP_MTU}",
                    slot.id, account.ipv4
                ),
            );
            if slot_idx == 0 {
                let cache_key = format!("warp_endpoint_{network_key}");
                let _ = self.db.set_setting(&cache_key, &ep_str);
            }

            let (conn_tx, conn_rx) = mpsc::channel::<ConnectReq>(128);
            slot.set_active(ep_str, conn_tx);
            self.refresh_summary_state();

            let outcome = self
                .clone()
                .run_smoltcp_wg_loop(
                    slot.clone(),
                    account.clone(),
                    udp_sock,
                    tunn,
                    chosen_ep,
                    conn_rx,
                    shutdown_rx.clone(),
                )
                .await;

            slot.set_inactive();
            self.active_endpoints.lock().unwrap_or_else(|e| e.into_inner()).remove(&chosen_ep);
            self.refresh_summary_state();

            if !outcome.stalled || *shutdown_rx.borrow() || !self.enabled.load(Ordering::Relaxed) {
                break;
            }

            if outcome.rx_bytes < 65_536 {
                self.note_udp_low_byte_stall();
                consecutive_low_byte_stalls = consecutive_low_byte_stalls.saturating_add(1);
            } else {
                consecutive_low_byte_stalls = 0;
            }

            excluded_endpoints.insert(chosen_ep);
            if excluded_endpoints.len() >= 24 {
                excluded_endpoints.clear();
            }
            diagnostics::record(
                "WARN",
                "warp",
                format!(
                    "[{}] endpoint {chosen_ep} stalled (rx={}B, tx={}B) -> rotating...",
                    slot.id, outcome.rx_bytes, outcome.tx_bytes
                ),
            );

            if consecutive_low_byte_stalls > 0 && self.has_healthy_h2() {
                let backoff_secs = match consecutive_low_byte_stalls {
                    1 => 10,
                    2 => 30,
                    3 => 60,
                    _ => 120,
                };
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                }
            }
        }
    }

    fn has_other_healthy_h2(&self, exclude_id: &str) -> bool {
        let guard = self.workers.read().unwrap_or_else(|e| e.into_inner());
        guard.iter().any(|w| {
            w.kind == WorkerKind::MasqueH2
                && w.id != exclude_id
                && w.healthy.load(Ordering::Relaxed)
                && w.connect_tx.read().unwrap_or_else(|e| e.into_inner()).is_some()
        })
    }

    fn mark_masque_sni_bad(&self, network_key: &str, sni: &str) {
        let now = Instant::now();
        let mut guard = self.bad_masque_snis.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() > 128 {
            guard.retain(|_, &mut until| until > now);
        }
        guard.insert(
            (network_key.to_string(), sni.to_string()),
            now + Duration::from_secs(90),
        );
    }

    fn clear_masque_sni_bad(&self, network_key: &str, sni: &str) {
        self.bad_masque_snis
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(network_key.to_string(), sni.to_string()));
    }

    fn ensure_combo_memory_loaded(&self, network_key: &str) {
        let already_loaded = self
            .combo_memory
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_network_loaded(network_key);
        if already_loaded {
            return;
        }
        let rows = self
            .db
            .load_masque_combo_stats(network_key, MASQUE_COMBO_MAX_ENTRIES_PER_NET)
            .unwrap_or_default();
        self.combo_memory
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .load_network_records(network_key, rows);
    }

    fn record_combo_outcome(
        &self,
        network_key: &str,
        endpoint: (Ipv4Addr, u16),
        sni: &str,
        useful_tcp_rx: u64,
        uptime_secs: u64,
        reason: &str,
    ) {
        self.ensure_combo_memory_loaded(network_key);
        let to_persist = self
            .combo_memory
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_outcome(
                network_key,
                endpoint,
                sni,
                useful_tcp_rx,
                uptime_secs,
                reason,
                current_unix_secs(),
            );
        if let Some(rec) = to_persist {
            let _ = self
                .db
                .upsert_masque_combo_stat(&rec, MASQUE_COMBO_MAX_ENTRIES_PER_NET);
        }
    }

    fn order_masque_snis_with_cooldown(
        &self,
        network_key: &str,
        list: Vec<(String, String, bool)>,
        now: Instant,
    ) -> Vec<(String, String, bool)> {
        let guard = self.bad_masque_snis.lock().unwrap_or_else(|e| e.into_inner());
        let mut fresh = Vec::with_capacity(list.len());
        let mut cooled = Vec::new();
        for item in list {
            let is_cooled = guard
                .get(&(network_key.to_string(), item.0.clone()))
                .map(|&until| until > now)
                .unwrap_or(false);
            if is_cooled {
                cooled.push(item);
            } else {
                fresh.push(item);
            }
        }
        fresh.extend(cooled);
        fresh
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_next_masque_tunnel(
        &self,
        worker_idx: usize,
        slot: &Arc<WorkerSlot>,
        account: &warp_masque::MasqueAccount,
        network_key: &str,
        is_cellular: bool,
        sni_offset: usize,
        ep_offset: usize,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> MasqueConnectAttempt {
        let sni_cache_key = format!("warp_masque_sni_{network_key}");
        let sni_ok_key = format!("warp_masque_sni_ok_{network_key}");

        let now_unix = current_unix_secs();
        let saved_profile = load_masque_profile(&self.db, network_key, now_unix);
        let saved_ep = saved_profile.as_ref().and_then(|s| s.edge_ep);

        let mut sni_list: Vec<(String, String, bool)> = Vec::new();
        if let Some(ref saved) = saved_profile {
            if saved.verified {
                sni_list.push((saved.sni.clone(), saved.mode.clone(), true));
            }
        }
        let cand_len = MASQUE_CANDIDATE_SNIS.len();
        for i in 0..cand_len {
            let sni = MASQUE_CANDIDATE_SNIS[(sni_offset + i) % cand_len];
            if !sni_list.iter().any(|(existing, _, _)| existing == sni) {
                sni_list.push((sni.to_string(), "direct".to_string(), false));
            }
        }
        if let Some(ref saved) = saved_profile {
            if !sni_list.iter().any(|(existing, _, _)| existing == &saved.sni) {
                sni_list.push((saved.sni.clone(), saved.mode.clone(), false));
            }
        }
        let sni_list = self.order_masque_snis_with_cooldown(network_key, sni_list, Instant::now());
        self.ensure_combo_memory_loaded(network_key);
        let explore_roll: u8 = rand::thread_rng().gen_range(0..100);
        let sni_list = self
            .combo_memory
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .best_sni_order_with_exploration(
                network_key,
                sni_list,
                MASQUE_H2_ENDPOINTS,
                current_unix_secs(),
                explore_roll,
            );

        // Pass 1: primary 162.159.198.x endpoints (2 attempts for verified/cached SNI, 1 for unverified
        // candidates so dead SNIs fail over in ~6s instead of 18s). Also picks up any SNI newly verified
        // by a sibling worker mid-search.
        // Pass 2: only if ALL SNIs failed on primary 162.159.198.x, try 1 reserve endpoint per SNI.
        let mut tried_verified_snis: HashSet<String> = HashSet::new();
        for use_reserve in [false, true] {
            for (orig_sni, orig_mode, orig_skip_28k) in &sni_list {
                // Mid-search sibling pickup: if another worker just verified a working SNI, try it immediately
                let mut candidates_to_run: Vec<(String, String, bool)> = Vec::with_capacity(2);
                if !use_reserve {
                    if let Some(fresh_prof) =
                        load_masque_profile(&self.db, network_key, current_unix_secs())
                    {
                        if fresh_prof.verified
                            && fresh_prof.sni != *orig_sni
                            && tried_verified_snis.insert(fresh_prof.sni.clone())
                        {
                            candidates_to_run.push((fresh_prof.sni, fresh_prof.mode, true));
                        }
                    }
                }
                candidates_to_run.push((orig_sni.clone(), orig_mode.clone(), *orig_skip_28k));

                for (sni, preferred_mode, skip_28k_probe) in candidates_to_run {
                    let max_eps_per_sni = if use_reserve {
                        1usize
                    } else if skip_28k_probe {
                        2usize
                    } else {
                        1usize
                    };
                    let modes: [&str; 2] = if preferred_mode == "tls_record" {
                        ["tls_record", "direct"]
                    } else {
                        ["direct", "tls_record"]
                    };
                    let mut tried_eps: HashSet<(Ipv4Addr, u16)> = HashSet::new();
                    let ep_pool = if use_reserve {
                        MASQUE_H2_RESERVE_ENDPOINTS
                    } else {
                        MASQUE_H2_ENDPOINTS
                    };
                    for _ in 0..max_eps_per_sni {
                        let preferred_ep = self
                            .combo_memory
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .best_endpoint_for_sni(
                                network_key,
                                &sni,
                                ep_pool,
                                &tried_eps,
                                current_unix_secs(),
                            )
                            .or(if use_reserve { None } else { saved_ep });
                        let Some(((ip, port), edge_guard)) = reserve_next_masque_endpoint(
                            &self.active_masque_ips,
                            &self.masque_res_seq,
                            worker_idx,
                            ep_offset,
                            preferred_ep,
                            &tried_eps,
                            use_reserve,
                        ) else {
                            break;
                        };
                        tried_eps.insert((ip, port));

                        let mut sni_capped = false;
                        for mode in modes {
                            if *shutdown_rx.borrow() || !self.enabled.load(Ordering::Relaxed) {
                                return MasqueConnectAttempt::Shutdown;
                            }
                            match warp_masque::connect_masque_h2(
                                account,
                                ip,
                                port,
                                &sni,
                                mode,
                                is_cellular,
                            )
                            .await
                            {
                                Ok(mut tun) => {
                                    let already_verified = skip_28k_probe
                                        || (self
                                            .db
                                            .get_setting(&sni_ok_key)
                                            .ok()
                                            .flatten()
                                            .as_deref()
                                            == Some("1")
                                            && self
                                                .db
                                                .get_setting(&sni_cache_key)
                                                .ok()
                                                .flatten()
                                                .as_deref()
                                                == Some(sni.as_str()));
                                    if !already_verified {
                                        match warp_masque::verify_masque_not_16kb_capped(
                                            &mut tun, &self.doh,
                                        )
                                        .await
                                        {
                                            Ok(()) => {
                                                save_masque_profile(
                                                    &self.db,
                                                    network_key,
                                                    &sni,
                                                    mode,
                                                    (ip, port),
                                                    current_unix_secs(),
                                                );
                                            }
                                            Err(e) => {
                                                diagnostics::record(
                                                    "WARN",
                                                    "warp_h2",
                                                    format!(
                                                        "[{}] {ip}:{port}[{sni}]({mode}) failed 28KB check ({e}) -> trying next SNI",
                                                        slot.id
                                                    ),
                                                );
                                                self.mark_masque_sni_bad(network_key, &sni);
                                                self.record_combo_outcome(
                                                    network_key,
                                                    (ip, port),
                                                    &sni,
                                                    0,
                                                    0,
                                                    "verify_stalled",
                                                );
                                                sni_capped = true;
                                                break;
                                            }
                                        }
                                    }
                                    self.clear_masque_sni_bad(network_key, &sni);
                                    return MasqueConnectAttempt::Connected(tun, edge_guard);
                                }
                                Err(e) => {
                                    diagnostics::record(
                                        "WARN",
                                        "warp_h2",
                                        format!(
                                            "[{}] {ip}:{port}[{sni}]({mode}) failed: {e}",
                                            slot.id
                                        ),
                                    );
                                    if is_network_unreachable_error(&e) {
                                        return MasqueConnectAttempt::NetworkUnreachable;
                                    }
                                }
                            }
                        }
                        if sni_capped {
                            break;
                        }
                    }
                    if !use_reserve {
                        self.mark_masque_sni_bad(network_key, &sni);
                    }
                }
            }
        }

        MasqueConnectAttempt::Exhausted
    }

    async fn run_masque_h2_worker(
        self: Arc<Self>,
        worker_idx: usize,
        slot: Arc<WorkerSlot>,
        network_key: String,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut account_opt: Option<warp_masque::MasqueAccount> = None;
        let is_cellular = self.effective_is_cellular(&network_key);
        let sni_ok_key = format!("warp_masque_sni_ok_{network_key}");
        let mut sni_offset = worker_idx;
        let mut ep_offset = 0usize;
        let mut backoff_ms = 500u64;
        let mut consecutive_fast_rotations = 0u32;
        let mut net_unreach_attempts = 0u32;
        let mut pending_replacement: Option<tokio::task::JoinHandle<MasqueConnectAttempt>> = None;

        while !*shutdown_rx.borrow() && self.enabled.load(Ordering::Relaxed) {
            let account = match account_opt.as_ref() {
                Some(acc) => acc.clone(),
                None => match warp_masque::ensure_masque_account(&self.db, &self.doh, worker_idx)
                    .await
                {
                    Ok(acc) => {
                        account_opt = Some(acc.clone());
                        acc
                    }
                    Err(e) => {
                        let msg = format!("[{}] MASQUE enrollment failed: {e}", slot.id);
                        diagnostics::record("WARN", "warp_h2", &msg);
                        if !self.has_healthy_h2() {
                            *self.last_error.write().unwrap_or_else(|e| e.into_inner()) = Some(msg);
                            jni_bridge::emit_status_event();
                        }
                        tokio::select! {
                            _ = shutdown_rx.changed() => break,
                            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                        }
                        continue;
                    }
                },
            };

            let attempt = if let Some(handle) = pending_replacement.take() {
                tokio::select! {
                    res = handle => res.unwrap_or(MasqueConnectAttempt::Exhausted),
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        MasqueConnectAttempt::Exhausted
                    }
                }
            } else {
                self.connect_next_masque_tunnel(
                    worker_idx,
                    &slot,
                    &account,
                    &network_key,
                    is_cellular,
                    sni_offset,
                    ep_offset,
                    &mut shutdown_rx,
                )
                .await
            };

            let (tun, _edge_guard) = match attempt {
                MasqueConnectAttempt::Connected(t, guard) => {
                    backoff_ms = 500;
                    net_unreach_attempts = 0;
                    (t, guard)
                }
                MasqueConnectAttempt::Shutdown => break,
                MasqueConnectAttempt::NetworkUnreachable => {
                    let wait_ms = network_unreachable_backoff_ms(net_unreach_attempts);
                    net_unreach_attempts = net_unreach_attempts.saturating_add(1);
                    diagnostics::record(
                        "INFO",
                        "warp_h2",
                        format!(
                            "[{}] network unreachable -> waiting {wait_ms}ms before retry",
                            slot.id
                        ),
                    );
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                    }
                    continue;
                }
                MasqueConnectAttempt::Exhausted => {
                    net_unreach_attempts = 0;
                    if !self.has_healthy_h2() {
                        *self.last_error.write().unwrap_or_else(|e| e.into_inner()) = Some(format!(
                            "[{}] все кандидаты MASQUE H2 недоступны, повтор...",
                            slot.id
                        ));
                        jni_bridge::emit_status_event();
                    }
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                    }
                    backoff_ms = (backoff_ms * 2).min(8000);
                    sni_offset = sni_offset.wrapping_add(1);
                    continue;
                }
            };

            let label = tun.endpoint_label.clone();
            let used_sni = tun.sni.clone();
            let used_mode = tun.split_mode.clone();
            diagnostics::record(
                "INFO",
                "warp_h2",
                format!(
                    "[{}] MASQUE HTTP/2 TCP connected: {label}, ipv4={}",
                    slot.id, tun.ipv4
                ),
            );

            let (conn_tx, conn_rx) = mpsc::channel::<ConnectReq>(128);
            slot.set_active(label, conn_tx);
            self.proactive_backoff_secs
                .store(PROACTIVE_ROTATE_MIN_COOLDOWN_SECS, Ordering::Relaxed);
            self.refresh_summary_state();

            let outcome = self
                .clone()
                .run_smoltcp_masque_loop(
                    worker_idx,
                    slot.clone(),
                    account.clone(),
                    network_key.clone(),
                    sni_offset,
                    ep_offset,
                    tun,
                    conn_rx,
                    shutdown_rx.clone(),
                    is_cellular,
                )
                .await;

            let used_ep = (_edge_guard.ip, _edge_guard.port);
            slot.set_inactive();
            drop(_edge_guard);
            self.refresh_summary_state();

            if !*shutdown_rx.borrow() {
                if outcome.reason == "tx_without_rx" {
                    self.dead_tx_without_rx.fetch_add(1, Ordering::Relaxed);
                } else if outcome.reason == "zero_rx_resets" {
                    self.dead_zero_rx_resets.fetch_add(1, Ordering::Relaxed);
                } else if outcome.reason == "rx_closed" && outcome.tx_bytes > 0 {
                    self.rx_closed_tracker
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_rx_closed(&network_key, outcome.uptime);
                }
                self.record_combo_outcome(
                    &network_key,
                    used_ep,
                    &used_sni,
                    outcome.useful_rx_bytes,
                    outcome.uptime.as_secs(),
                    outcome.reason,
                );
            }

            if !outcome.stalled || *shutdown_rx.borrow() || !self.enabled.load(Ordering::Relaxed) {
                if let Some(h) = outcome.replacement_handle {
                    h.abort();
                }
                break;
            }
            if should_invalidate_masque_sni_cache(&outcome) {
                let _ = self.db.set_setting(&sni_ok_key, "0");
                sni_offset = sni_offset.wrapping_add(1);
            } else {
                ep_offset = ep_offset.wrapping_add(1);
            }
            if outcome.reason == "proactive_rotate" {
                consecutive_fast_rotations = 0;
            } else if outcome.reason == "tx_without_rx" || outcome.uptime < Duration::from_secs(15) {
                consecutive_fast_rotations = consecutive_fast_rotations.saturating_add(1).min(6);
            } else {
                consecutive_fast_rotations = 0;
            }
            let rot_backoff_ms = fast_rotation_backoff_ms(consecutive_fast_rotations);
            if rot_backoff_ms > 0 {
                if let Some(h) = outcome.replacement_handle {
                    h.abort();
                }
                pending_replacement = None;
            } else {
                pending_replacement = outcome.replacement_handle;
            }
            diagnostics::record(
                "WARN",
                "warp_h2",
                format!(
                    "[{}] H2 loop ended ({}) in {used_sni}/{used_mode} after {}s, rx={}B (tcp_payload={}B), tx={}B, backoff={}ms -> rotating...",
                    slot.id,
                    outcome.reason,
                    outcome.uptime.as_secs(),
                    outcome.rx_bytes,
                    outcome.useful_rx_bytes,
                    outcome.tx_bytes,
                    rot_backoff_ms
                ),
            );
            if rot_backoff_ms > 0 {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(rot_backoff_ms)) => {}
                }
            }
        }

        if let Some(h) = pending_replacement {
            h.abort();
        }
    }

    async fn ensure_registered_slot(&self, slot_idx: usize) -> Result<WarpAccount, String> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let suffix = if slot_idx == 0 {
            String::new()
        } else {
            format!("_{slot_idx}")
        };
        let k_priv = format!("warp_private_key{suffix}");
        let k_cid = format!("warp_client_id{suffix}");
        let k_v4 = format!("warp_ipv4{suffix}");
        let k_peer = format!("warp_peer_pubkey{suffix}");

        if let (Ok(Some(priv_b64)), Ok(Some(cid_b64))) =
            (self.db.get_setting(&k_priv), self.db.get_setting(&k_cid))
        {
            if let (Ok(priv_bytes), Ok(cid_bytes)) = (b64.decode(&priv_b64), b64.decode(&cid_b64)) {
                if priv_bytes.len() == 32 && cid_bytes.len() >= 3 {
                    let mut private_key = [0u8; 32];
                    private_key.copy_from_slice(&priv_bytes);
                    let reserved = [cid_bytes[0], cid_bytes[1], cid_bytes[2]];
                    let ipv4 = self
                        .db
                        .get_setting(&k_v4)
                        .ok()
                        .flatten()
                        .and_then(|s| s.parse::<Ipv4Addr>().ok())
                        .unwrap_or(Ipv4Addr::new(172, 16, 0, 2));
                    let peer_b64 = self
                        .db
                        .get_setting(&k_peer)
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| WARP_DEFAULT_PEER_PUBKEY.to_string());
                    let peer_bytes = b64
                        .decode(&peer_b64)
                        .or_else(|_| b64.decode(WARP_DEFAULT_PEER_PUBKEY))
                        .map_err(|e| format!("peer pubkey decode: {e}"))?;
                    let mut peer_public_key = [0u8; 32];
                    if peer_bytes.len() == 32 {
                        peer_public_key.copy_from_slice(&peer_bytes);
                        return Ok(WarpAccount {
                            private_key,
                            peer_public_key,
                            reserved,
                            ipv4,
                        });
                    }
                }
            }
        }

        diagnostics::record(
            "INFO",
            "warp",
            format!("Registering Cloudflare WARP profile slot {slot_idx}..."),
        );
        let secret = StaticSecret::random_from_rng(OsRng);
        let pubkey = PublicKey::from(&secret);
        let priv_bytes = secret.to_bytes();
        let pub_b64 = b64.encode(pubkey.as_bytes());
        let priv_b64 = b64.encode(priv_bytes);

        let body = serde_json::json!({
            "key": pub_b64,
            "install_id": "",
            "fcm_token": "",
            "tos": "2024-01-01T00:00:00.000Z",
            "model": "Android",
            "serial_number": "",
            "locale": "en_US"
        });

        let reg_resp = match post_warp_registration(None, &body).await {
            Ok(r) => r,
            Err(first_err) => {
                let mut ips = self.doh.resolve_a(WARP_API_HOST).await;
                if ips.is_empty() {
                    ips.push(Ipv4Addr::new(162, 159, 137, 105));
                    ips.push(Ipv4Addr::new(162, 159, 138, 105));
                }
                let mut last_err = first_err;
                let mut ok_resp = None;
                for ip in ips.into_iter().take(4) {
                    for split_mode in ["tls_record", "sni_oob", "sni"] {
                        match post_warp_registration_dpi_split(ip, split_mode, &body).await {
                            Ok(r) => {
                                ok_resp = Some(r);
                                break;
                            }
                            Err(e) => {
                                last_err = e;
                            }
                        }
                    }
                    if ok_resp.is_some() {
                        break;
                    }
                }
                ok_resp.ok_or(last_err)?
            }
        };

        let client_id_b64 = reg_resp.config.client_id;
        let cid_bytes = b64
            .decode(&client_id_b64)
            .map_err(|e| format!("client_id base64 error: {e}"))?;
        if cid_bytes.len() < 3 {
            return Err("client_id shorter than 3 bytes".to_string());
        }
        let reserved = [cid_bytes[0], cid_bytes[1], cid_bytes[2]];

        let ipv4 = reg_resp
            .config
            .interface
            .addresses
            .v4
            .split('/')
            .next()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
            .unwrap_or(Ipv4Addr::new(172, 16, 0, 2));

        let peer_b64 = reg_resp
            .config
            .peers
            .first()
            .map(|p| p.public_key.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| WARP_DEFAULT_PEER_PUBKEY.to_string());
        let peer_bytes = b64
            .decode(&peer_b64)
            .map_err(|e| format!("peer pubkey decode: {e}"))?;
        if peer_bytes.len() != 32 {
            return Err("Invalid WARP peer public key length".to_string());
        }
        let mut peer_public_key = [0u8; 32];
        peer_public_key.copy_from_slice(&peer_bytes);

        let _ = self.db.set_setting(&k_priv, &priv_b64);
        let _ = self.db.set_setting(&k_cid, &client_id_b64);
        let _ = self.db.set_setting(&k_v4, &ipv4.to_string());
        let _ = self.db.set_setting(&k_peer, &peer_b64);

        Ok(WarpAccount {
            private_key: priv_bytes,
            peer_public_key,
            reserved,
            ipv4,
        })
    }

    async fn select_and_handshake(
        &self,
        slot_idx: usize,
        account: &WarpAccount,
        network_key: &str,
        excluded: &HashSet<SocketAddr>,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> Option<(UdpSocket, Box<Tunn>, SocketAddr)> {
        if slot_idx == 0 {
            let cache_key = format!("warp_endpoint_{network_key}");
            if let Ok(Some(cached_str)) = self.db.get_setting(&cache_key) {
                if let Ok(ep) = cached_str.parse::<SocketAddr>() {
                    let in_use = self.active_endpoints.lock().unwrap_or_else(|e| e.into_inner()).contains(&ep);
                    if !excluded.contains(&ep) && !in_use {
                        if let Some((sock, tunn)) =
                            probe_warp_endpoint(account, ep, Duration::from_millis(900)).await
                        {
                            self.active_endpoints.lock().unwrap_or_else(|e| e.into_inner()).insert(ep);
                            return Some((sock, tunn, ep));
                        }
                    }
                }
            }
        }

        let candidates: Vec<SocketAddr> = {
            let in_use = self.active_endpoints.lock().unwrap_or_else(|e| e.into_inner());
            build_candidate_endpoints(44, slot_idx)
                .into_iter()
                .filter(|ep| !excluded.contains(ep) && !in_use.contains(ep))
                .collect()
        };

        for wave in candidates.chunks(10) {
            if *shutdown_rx.borrow() {
                return None;
            }

            let (win_tx, mut win_rx) = mpsc::channel::<(UdpSocket, Box<Tunn>, SocketAddr)>(1);
            let mut handles = Vec::with_capacity(wave.len());
            for &ep in wave {
                let acc = account.clone();
                let tx = win_tx.clone();
                handles.push(tokio::spawn(async move {
                    if let Some((sock, tunn)) =
                        probe_warp_endpoint(&acc, ep, Duration::from_millis(1200)).await
                    {
                        let _ = tx.try_send((sock, tunn, ep));
                    }
                }));
            }
            drop(win_tx);

            let winner = tokio::select! {
                _ = shutdown_rx.changed() => None,
                res = win_rx.recv() => res,
            };
            for h in handles {
                h.abort();
            }
            if let Some((_probe_sock, _probe_tunn, winning_ep)) = winner {
                drop(_probe_sock);
                drop(_probe_tunn);
                tokio::time::sleep(Duration::from_millis(200)).await;
                if let Some((fresh_sock, fresh_tunn)) =
                    probe_warp_endpoint(account, winning_ep, Duration::from_millis(1200)).await
                {
                    self.active_endpoints.lock().unwrap_or_else(|e| e.into_inner()).insert(winning_ep);
                    return Some((fresh_sock, fresh_tunn, winning_ep));
                }
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_smoltcp_wg_loop(
        self: Arc<Self>,
        slot: Arc<WorkerSlot>,
        account: WarpAccount,
        mut udp_sock: UdpSocket,
        mut tunn: Box<Tunn>,
        chosen_ep: SocketAddr,
        mut conn_rx: mpsc::Receiver<ConnectReq>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> LoopOutcome {
        let mut device = VirtualWarpDevice::new();
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut device,
            SmolInstant::now(),
        );
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(account.ipv4), 24));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(account.ipv4);

        let mut sockets = SocketSet::new(vec![]);
        let mut sessions: HashMap<u16, ActiveWarpSession> = HashMap::new();
        let mut next_ephemeral: u16 = 40000;

        let mut prev_udp_sock: Option<(UdpSocket, Instant)> = None;
        let mut udp_rx_buf = vec![0u8; 4096];
        let mut prev_rx_buf = vec![0u8; 4096];
        let mut wg_scratch = vec![0u8; 4096];
        let mut padded_buf = Vec::with_capacity(WARP_MTU);

        let mut consecutive_connect_timeouts: u32 = 0;
        let mut stalled = false;

        let mut sock_rx_bytes: u64 = 0;
        let mut sock_tx_bytes: u64 = 0;
        let mut total_rx_bytes: u64 = 0;
        let mut total_tx_bytes: u64 = 0;
        let mut last_rx_at = Instant::now();
        let mut last_tx_at = Instant::now();
        let mut tx_pkts_since_rx: u32 = 0;
        let mut learned_roam_limit: Option<u64> = None;
        let mut roams_without_rx: u32 = 0;
        let mut last_roam_at = Instant::now();

        let mut poll_tick = tokio::time::interval(Duration::from_millis(5));
        poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut wg_timer_tick = tokio::time::interval(Duration::from_millis(250));
        wg_timer_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_req = conn_rx.recv() => {
                    let Some(req) = maybe_req else { break; };
                    handle_connect_req(
                        req,
                        &mut iface,
                        &mut sockets,
                        &mut sessions,
                        &mut next_ephemeral,
                        &slot.active_streams,
                        &slot.active_media_streams,
                        false,
                    );
                }
                udp_res = udp_sock.recv(&mut udp_rx_buf) => {
                    if let Ok(mut n) = udp_res {
                        loop {
                            let got_data = handle_inbound_wg_packet(
                                &mut udp_rx_buf[..n],
                                &mut tunn,
                                &mut wg_scratch,
                                &udp_sock,
                                account.reserved,
                                &mut device,
                            ).await;
                            if got_data > 0 {
                                sock_rx_bytes += got_data as u64;
                                total_rx_bytes += got_data as u64;
                                slot.rx_bytes.fetch_add(got_data as u64, Ordering::Relaxed);
                                last_rx_at = Instant::now();
                                tx_pkts_since_rx = 0;
                                roams_without_rx = 0;
                                consecutive_connect_timeouts = 0;
                            }
                            match udp_sock.try_recv(&mut udp_rx_buf) {
                                Ok(more) => n = more,
                                Err(_) => break,
                            }
                        }
                    }
                }
                prev_res = async {
                    match prev_udp_sock.as_ref() {
                        Some((ps, _)) => ps.recv(&mut prev_rx_buf).await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let Ok(n) = prev_res {
                        let got_data = handle_inbound_wg_packet(
                            &mut prev_rx_buf[..n],
                            &mut tunn,
                            &mut wg_scratch,
                            &udp_sock,
                            account.reserved,
                            &mut device,
                        ).await;
                        if got_data > 0 {
                            total_rx_bytes += got_data as u64;
                            slot.rx_bytes.fetch_add(got_data as u64, Ordering::Relaxed);
                            last_rx_at = Instant::now();
                            tx_pkts_since_rx = 0;
                            roams_without_rx = 0;
                            consecutive_connect_timeouts = 0;
                        }
                    }
                }
                _ = wg_timer_tick.tick() => {
                    if let TunnResult::WriteToNetwork(wg_pkt) = tunn.update_timers(&mut wg_scratch) {
                        if !wg_pkt.is_empty() && wg_pkt[0] == 1 {
                            send_handshake_junk(&udp_sock, 3..=5).await;
                        }
                        stamp_reserved(wg_pkt, account.reserved);
                        let _ = udp_sock.send(wg_pkt).await;
                    }
                }
                _ = slot.wake_notify.notified() => {}
                _ = poll_tick.tick() => {}
            }

            if let Some((_, dropped_at)) = prev_udp_sock.as_ref() {
                if dropped_at.elapsed() > Duration::from_millis(600) {
                    prev_udp_sock = None;
                }
            }

            while let Ok(req) = conn_rx.try_recv() {
                handle_connect_req(
                    req,
                    &mut iface,
                    &mut sockets,
                    &mut sessions,
                    &mut next_ephemeral,
                    &slot.active_streams,
                    &slot.active_media_streams,
                    false,
                );
            }

            iface.poll(SmolInstant::now(), &mut device, &mut sockets);
            let pump_stats = pump_smoltcp_sessions(
                &mut sockets,
                &mut sessions,
                &slot.wake_notify,
                false,
            );
            consecutive_connect_timeouts =
                consecutive_connect_timeouts.saturating_add(pump_stats.connect_timeouts);
            iface.poll(SmolInstant::now(), &mut device, &mut sockets);

            // Encrypt with inner padding & send outgoing IPv4 packets through WireGuard
            while let Some(ip_pkt) = device.tx_queue.pop_front() {
                pad_ipv4_for_wg(&ip_pkt, &mut padded_buf);
                if let TunnResult::WriteToNetwork(wg_pkt) =
                    tunn.encapsulate(&padded_buf, &mut wg_scratch)
                {
                    if !wg_pkt.is_empty() && wg_pkt[0] == 1 {
                        send_handshake_junk(&udp_sock, 3..=5).await;
                    }
                    stamp_reserved(wg_pkt, account.reserved);
                    if udp_sock.send(wg_pkt).await.is_ok() {
                        let wire_len = wg_pkt.len() as u64;
                        sock_tx_bytes += wire_len;
                        total_tx_bytes += wire_len;
                        slot.tx_bytes.fetch_add(wire_len, Ordering::Relaxed);
                        last_tx_at = Instant::now();
                        tx_pkts_since_rx = tx_pkts_since_rx.saturating_add(1);
                    }
                }
            }

            // Proactive or reactive source-port roaming to evade per-flow ~10-16KB TSPU cutoffs
            let proactive_hit = learned_roam_limit
                .map(|lim| sock_rx_bytes + sock_tx_bytes >= lim)
                .unwrap_or(false)
                && last_roam_at.elapsed() >= Duration::from_millis(200);
            let reactive_stall = !sessions.is_empty()
                && tx_pkts_since_rx >= 5
                && last_rx_at.elapsed() >= Duration::from_millis(1200)
                && last_tx_at.elapsed() <= Duration::from_secs(3)
                && last_roam_at.elapsed() >= Duration::from_millis(800);

            if proactive_hit || reactive_stall {
                if reactive_stall && learned_roam_limit.is_none() && sock_rx_bytes + sock_tx_bytes >= 2048 {
                    let lim = ((sock_rx_bytes + sock_tx_bytes) * 3 / 4).clamp(6144, 11264);
                    learned_roam_limit = Some(lim);
                    diagnostics::record(
                        "INFO",
                        "warp",
                        format!(
                            "[{}] learned TSPU flow cutoff ~{}B -> proactive source-port roaming at {lim}B",
                            slot.id,
                            sock_rx_bytes + sock_tx_bytes
                        ),
                    );
                }

                if let Some(new_sock) = bind_and_connect_protected_udp(chosen_ep).await {
                    let old_sock = std::mem::replace(&mut udp_sock, new_sock);
                    prev_udp_sock = Some((old_sock, Instant::now()));
                    sock_rx_bytes = 0;
                    sock_tx_bytes = 0;
                    last_roam_at = Instant::now();
                    if reactive_stall {
                        roams_without_rx = roams_without_rx.saturating_add(1);
                    }

                    // Send junk + authenticated WireGuard keepalive so Cloudflare switches downlink port immediately
                    send_handshake_junk(&udp_sock, 1..=2).await;
                    if let TunnResult::WriteToNetwork(ka_pkt) = tunn.encapsulate(&[], &mut wg_scratch) {
                        stamp_reserved(ka_pkt, account.reserved);
                        let _ = udp_sock.send(ka_pkt).await;
                    }
                } else {
                    roams_without_rx = roams_without_rx.saturating_add(1);
                }
            }

            if roams_without_rx >= 3 || consecutive_connect_timeouts >= 5 {
                stalled = true;
                abort_all_sessions(&mut sockets, &mut sessions);
                break;
            }
        }

        LoopOutcome {
            stalled,
            rx_bytes: total_rx_bytes,
            useful_rx_bytes: total_rx_bytes,
            tx_bytes: total_tx_bytes,
            uptime: Duration::from_secs(0),
            reason: if roams_without_rx >= 3 {
                "udp_roams_exhausted"
            } else if consecutive_connect_timeouts >= 5 {
                "udp_connect_timeouts"
            } else {
                "shutdown"
            },
            replacement_handle: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_smoltcp_masque_loop(
        self: Arc<Self>,
        worker_idx: usize,
        slot: Arc<WorkerSlot>,
        account: warp_masque::MasqueAccount,
        network_key: String,
        sni_offset: usize,
        ep_offset: usize,
        mut tun: MasqueH2Tunnel,
        mut conn_rx: mpsc::Receiver<ConnectReq>,
        mut shutdown_rx: watch::Receiver<bool>,
        is_cellular: bool,
    ) -> LoopOutcome {
        let loop_started_at = Instant::now();
        let mut device = VirtualWarpDevice::new();
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut device,
            SmolInstant::now(),
        );
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(tun.ipv4), 24));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(tun.ipv4);

        let mut sockets = SocketSet::new(vec![]);
        let mut sessions: HashMap<u16, ActiveWarpSession> = HashMap::new();
        let mut next_ephemeral: u16 = 45000;
        let mut recent_tx_segs: HashMap<TcpTxSegKey, Instant> = HashMap::new();
        let dedup_window = masque_tx_dedup_window(is_cellular);

        let mut total_rx_bytes: u64 = 0;
        let mut useful_rx_bytes: u64 = 0;
        let mut total_tx_bytes: u64 = 0;
        let mut consecutive_connect_timeouts: u32 = 0;
        let mut consecutive_zero_rx_resets: u32 = 0;
        let mut throttle_win_start = Instant::now();
        let mut throttle_win_rx_start: u64 = 0;
        let mut throttle_win_tx_start: u64 = 0;
        let mut throttle_win_zero_rx_resets: u32 = 0;
        let mut last_useful_rx_at = Instant::now();
        let mut last_tx_at = Instant::now();
        let mut first_tx_at: Option<Instant> = None;
        let mut first_useful_rx_ttfb: Option<Duration> = None;
        let mut tx_no_rx_detector = TxWithoutRxDetector::new(
            Instant::now(),
            MASQUE_TX_WITHOUT_RX_WINDOW,
            MASQUE_TX_WITHOUT_RX_MIN_BYTES,
        );
        let mut last_liveness_probe_at: Option<Instant> = None;
        let mut tx_pkts_since_useful_rx: u32 = 0;
        let mut stalled = false;
        let mut draining = false;
        let mut drain_deadline: Option<Instant> = None;
        let mut replacement_handle: Option<tokio::task::JoinHandle<MasqueConnectAttempt>> = None;
        let mut _proactive_guard: Option<ProactiveSlotGuard> = None;

        let mut poll_tick = tokio::time::interval(Duration::from_millis(5));
        poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut exit_reason: &'static str = "shutdown";
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_req = conn_rx.recv(), if !draining => {
                    let Some(req) = maybe_req else { break; };
                    handle_connect_req(
                        req,
                        &mut iface,
                        &mut sockets,
                        &mut sessions,
                        &mut next_ephemeral,
                        &slot.active_streams,
                        &slot.active_media_streams,
                        is_cellular,
                    );
                }
                maybe_pkt = tun.rx_pkt_rx.recv() => {
                    match maybe_pkt {
                        Some(ip_pkt) => {
                            let len = ip_pkt.len() as u64;
                            total_rx_bytes += len;
                            slot.rx_bytes.fetch_add(len, Ordering::Relaxed);
                            let payload_len = ipv4_useful_tcp_rx_payload_len(&ip_pkt);
                            if payload_len > 0 {
                                let now_rx = Instant::now();
                                if first_useful_rx_ttfb.is_none() {
                                    let origin = first_tx_at.unwrap_or(loop_started_at);
                                    let ttfb = now_rx.saturating_duration_since(origin);
                                    first_useful_rx_ttfb = Some(ttfb);
                                    let ttfb_ms = u64::try_from(ttfb.as_millis()).unwrap_or(u64::MAX);
                                    self.ttfb_sum_ms
                                        .fetch_add(ttfb_ms, Ordering::Relaxed);
                                    self.ttfb_samples.fetch_add(1, Ordering::Relaxed);
                                }
                                useful_rx_bytes += payload_len as u64;
                                last_useful_rx_at = now_rx;
                                tx_pkts_since_useful_rx = 0;
                                consecutive_connect_timeouts = 0;
                                consecutive_zero_rx_resets = 0;
                            }
                            device.rx_queue.push_back(ip_pkt);
                            while let Ok(more) = tun.rx_pkt_rx.try_recv() {
                                let mlen = more.len() as u64;
                                total_rx_bytes += mlen;
                                slot.rx_bytes.fetch_add(mlen, Ordering::Relaxed);
                                let mpayload = ipv4_useful_tcp_rx_payload_len(&more);
                                if mpayload > 0 {
                                    let now_rx = Instant::now();
                                    if first_useful_rx_ttfb.is_none() {
                                        let origin = first_tx_at.unwrap_or(loop_started_at);
                                        let ttfb = now_rx.saturating_duration_since(origin);
                                        first_useful_rx_ttfb = Some(ttfb);
                                        let ttfb_ms = u64::try_from(ttfb.as_millis()).unwrap_or(u64::MAX);
                                        self.ttfb_sum_ms
                                            .fetch_add(ttfb_ms, Ordering::Relaxed);
                                        self.ttfb_samples.fetch_add(1, Ordering::Relaxed);
                                    }
                                    useful_rx_bytes += mpayload as u64;
                                    last_useful_rx_at = now_rx;
                                    tx_pkts_since_useful_rx = 0;
                                    consecutive_connect_timeouts = 0;
                                    consecutive_zero_rx_resets = 0;
                                }
                                device.rx_queue.push_back(more);
                            }
                        }
                        None => {
                            stalled = true;
                            if !draining {
                                exit_reason = "rx_closed";
                            }
                            abort_all_sessions(&mut sockets, &mut sessions);
                            break;
                        }
                    }
                }
                _ = slot.wake_notify.notified() => {}
                _ = poll_tick.tick() => {}
            }

            if !draining {
                while let Ok(req) = conn_rx.try_recv() {
                    handle_connect_req(
                        req,
                        &mut iface,
                        &mut sockets,
                        &mut sessions,
                        &mut next_ephemeral,
                        &slot.active_streams,
                        &slot.active_media_streams,
                        is_cellular,
                    );
                }
            }

            iface.poll(SmolInstant::now(), &mut device, &mut sockets);
            let pump_stats = pump_smoltcp_sessions(
                &mut sockets,
                &mut sessions,
                &slot.wake_notify,
                is_cellular,
            );
            consecutive_connect_timeouts =
                consecutive_connect_timeouts.saturating_add(pump_stats.connect_timeouts);
            consecutive_zero_rx_resets =
                consecutive_zero_rx_resets.saturating_add(pump_stats.zero_rx_resets);
            throttle_win_zero_rx_resets =
                throttle_win_zero_rx_resets.saturating_add(pump_stats.zero_rx_resets);
            iface.poll(SmolInstant::now(), &mut device, &mut sockets);

            while let Some(ip_pkt) = device.tx_queue.pop_front() {
                let len = ip_pkt.len() as u64;
                if let Some(key) = extract_tcp_tx_seg_key(&ip_pkt) {
                    let now = Instant::now();
                    if let Some(&prev_at) = recent_tx_segs.get(&key) {
                        if now.duration_since(prev_at) < dedup_window {
                            slot.dedup_tx_bytes.fetch_add(len, Ordering::Relaxed);
                            continue;
                        }
                    }
                    if recent_tx_segs.len() > 2048 {
                        let retain_for = dedup_window + Duration::from_secs(1);
                        recent_tx_segs.retain(|_, ts| now.duration_since(*ts) < retain_for);
                    }
                    recent_tx_segs.insert(key, now);
                }
                if tun.tx_pkt_tx.send(ip_pkt).await.is_err() {
                    stalled = true;
                    if !draining {
                        exit_reason = "tx_closed";
                    }
                    break;
                }
                total_tx_bytes += len;
                slot.tx_bytes.fetch_add(len, Ordering::Relaxed);
                let now_tx = Instant::now();
                if first_tx_at.is_none() {
                    first_tx_at = Some(now_tx);
                }
                last_tx_at = now_tx;
                tx_pkts_since_useful_rx = tx_pkts_since_useful_rx.saturating_add(1);
            }

            if stalled {
                abort_all_sessions(&mut sockets, &mut sessions);
                break;
            }

            if draining {
                let replacement_ready = replacement_handle
                    .as_ref()
                    .map(|h| h.is_finished())
                    .unwrap_or(false);
                let deadline_hit = drain_deadline
                    .map(|dl| Instant::now() >= dl)
                    .unwrap_or(true);
                if sessions.is_empty() || replacement_ready || deadline_hit {
                    stalled = true;
                    abort_all_sessions(&mut sockets, &mut sessions);
                    break;
                }
                continue;
            }

            if should_send_masque_liveness_probe(
                !sessions.is_empty(),
                draining,
                tx_pkts_since_useful_rx,
                last_useful_rx_at.elapsed(),
                last_tx_at.elapsed(),
                last_liveness_probe_at.map(|t| t.elapsed()),
            ) {
                last_liveness_probe_at = Some(Instant::now());
                let probe_pkt = build_masque_liveness_probe_pkt(tun.ipv4);
                let _ = tun.tx_pkt_tx.try_send(probe_pkt);
            }

            let mut health = evaluate_masque_worker_health(
                !sessions.is_empty(),
                tx_pkts_since_useful_rx,
                last_useful_rx_at.elapsed(),
                last_tx_at.elapsed(),
                consecutive_connect_timeouts,
                consecutive_zero_rx_resets,
                is_cellular,
            );

            if health == MasqueHealthDecision::Healthy {
                if let Some(trigger) = tx_no_rx_detector.observe(
                    Instant::now(),
                    !sessions.is_empty(),
                    total_tx_bytes,
                    useful_rx_bytes,
                ) {
                    let ttfb_str = first_useful_rx_ttfb
                        .map(|d| format!("{}ms", d.as_millis()))
                        .unwrap_or_else(|| "none".to_string());
                    diagnostics::record(
                        "WARN",
                        "warp_h2",
                        format!(
                            "[{}] fast dead-worker (tx_without_rx): tx=+{}B, tcp_rx=0B over {}ms (ttfb={ttfb_str}, sni={}) -> rotating",
                            slot.id,
                            trigger.tx_delta,
                            trigger.elapsed.as_millis(),
                            tun.sni,
                        ),
                    );
                    self.mark_masque_sni_bad(&network_key, &tun.sni);
                    health = MasqueHealthDecision::Rotate("tx_without_rx");
                }
            }

            if sessions.is_empty() {
                throttle_win_start = Instant::now();
                throttle_win_rx_start = useful_rx_bytes;
                throttle_win_tx_start = total_tx_bytes;
                throttle_win_zero_rx_resets = 0;
            } else if health == MasqueHealthDecision::Healthy
                && is_cellular
                && throttle_win_start.elapsed() >= Duration::from_secs(12)
            {
                let win_elapsed = throttle_win_start.elapsed();
                let win_rx = useful_rx_bytes.saturating_sub(throttle_win_rx_start);
                let win_tx = total_tx_bytes.saturating_sub(throttle_win_tx_start);
                let has_media = slot.active_media_streams.load(Ordering::Relaxed) > 0;
                if evaluate_masque_worker_throttle(
                    is_cellular,
                    true,
                    has_media,
                    win_elapsed,
                    win_rx,
                    win_tx,
                    throttle_win_zero_rx_resets,
                ) {
                    // Staggered rotation: only rotate a throttled CELL worker when a sibling is healthy
                    // so we never drop the pool to 0/2 simultaneously.
                    if self.has_other_healthy_h2(&slot.id) {
                        diagnostics::record(
                            "WARN",
                            "warp_h2",
                            format!(
                                "[{}] detected throttled SNI {} (12s win: rx={}B, tx={}B, resets={}) -> rotating",
                                slot.id, tun.sni, win_rx, win_tx, throttle_win_zero_rx_resets
                            ),
                        );
                        self.mark_masque_sni_bad(&network_key, &tun.sni);
                        health = MasqueHealthDecision::Rotate("throttled");
                    }
                } else {
                    throttle_win_start = Instant::now();
                    throttle_win_rx_start = useful_rx_bytes;
                    throttle_win_tx_start = total_tx_bytes;
                    throttle_win_zero_rx_resets = 0;
                }
            }

            if health == MasqueHealthDecision::Healthy {
                let uptime = loop_started_at.elapsed();
                let threshold = self
                    .rx_closed_tracker
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .proactive_rotate_threshold(&network_key);
                let since_last = self
                    .proactive_last_started_at
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .map(|t| t.elapsed());
                let backoff =
                    Duration::from_secs(self.proactive_backoff_secs.load(Ordering::Relaxed));
                let in_flight = self.proactive_rotations_in_flight.load(Ordering::Relaxed);
                if should_trigger_proactive_rotation(
                    uptime,
                    threshold,
                    self.has_other_healthy_h2(&slot.id),
                    in_flight,
                    since_last,
                    backoff,
                ) {
                    if let Some(guard) = ProactiveSlotGuard::try_acquire(
                        &self.proactive_rotations_in_flight,
                        PROACTIVE_ROTATE_MAX_CONCURRENT,
                    ) {
                        *self
                            .proactive_last_started_at
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
                        let next_backoff = (backoff.as_secs().saturating_mul(2))
                            .clamp(PROACTIVE_ROTATE_MIN_COOLDOWN_SECS, PROACTIVE_ROTATE_MAX_BACKOFF_SECS);
                        self.proactive_backoff_secs
                            .store(next_backoff, Ordering::Relaxed);
                        _proactive_guard = Some(guard);
                        diagnostics::record(
                            "INFO",
                            "warp_h2",
                            format!(
                                "[{}] proactive make-before-break rotation at {}s (learned rx_closed threshold={}s, sni={})",
                                slot.id,
                                uptime.as_secs(),
                                threshold.map(|d| d.as_secs()).unwrap_or(0),
                                tun.sni,
                            ),
                        );
                        health = MasqueHealthDecision::Rotate("proactive_rotate");
                    }
                }
            }

            if let MasqueHealthDecision::Rotate(reason) = health {
                exit_reason = reason;
                // Step 1 (Drain): immediately stop routing new streams to this degraded slot
                slot.set_inactive();
                self.refresh_summary_state();
                // Reject pending handshakes right away so callers retry on a healthy sibling worker
                fail_pending_connects(&mut sockets, &mut sessions);

                if sessions.is_empty() {
                    stalled = true;
                    break;
                }

                // Step 2 (Make-before-break): keep draining active sessions while replacement connects in parallel
                let probe_outcome = LoopOutcome {
                    stalled: true,
                    rx_bytes: total_rx_bytes,
                    useful_rx_bytes,
                    tx_bytes: total_tx_bytes,
                    uptime: loop_started_at.elapsed(),
                    reason: exit_reason,
                    replacement_handle: None,
                };
                let (next_sni_off, next_ep_off) = if should_invalidate_masque_sni_cache(&probe_outcome)
                {
                    let sni_ok_key = format!("warp_masque_sni_ok_{network_key}");
                    let _ = self.db.set_setting(&sni_ok_key, "0");
                    (sni_offset.wrapping_add(1), ep_offset)
                } else {
                    (sni_offset, ep_offset.wrapping_add(1))
                };

                let mgr_clone = self.clone();
                let slot_clone = slot.clone();
                let acc_clone = account.clone();
                let net_clone = network_key.clone();
                let mut sh_clone = shutdown_rx.clone();
                replacement_handle = Some(tokio::spawn(async move {
                    mgr_clone
                        .connect_next_masque_tunnel(
                            worker_idx,
                            &slot_clone,
                            &acc_clone,
                            &net_clone,
                            is_cellular,
                            next_sni_off,
                            next_ep_off,
                            &mut sh_clone,
                        )
                        .await
                }));

                let drain_ms = if self.has_other_healthy_h2(&slot.id) {
                    2500
                } else {
                    4500
                };
                draining = true;
                drain_deadline = Some(Instant::now() + Duration::from_millis(drain_ms));
                diagnostics::record(
                    "INFO",
                    "warp_h2",
                    format!(
                        "[{}] draining {} active stream(s) ({exit_reason}) while preparing replacement tunnel",
                        slot.id,
                        sessions.len()
                    ),
                );
            }
        }

        LoopOutcome {
            stalled,
            rx_bytes: total_rx_bytes,
            useful_rx_bytes,
            tx_bytes: total_tx_bytes,
            uptime: loop_started_at.elapsed(),
            reason: exit_reason,
            replacement_handle,
        }
    }
}

struct MasqueEdgeReservation {
    active_ips: Arc<Mutex<HashMap<u64, Ipv4Addr>>>,
    id: u64,
    ip: Ipv4Addr,
    port: u16,
}

impl Drop for MasqueEdgeReservation {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active_ips.lock() {
            guard.remove(&self.id);
        }
    }
}

fn reserve_next_masque_endpoint(
    active_ips: &Arc<Mutex<HashMap<u64, Ipv4Addr>>>,
    seq: &AtomicU64,
    worker_idx: usize,
    ep_offset: usize,
    saved_ep: Option<(Ipv4Addr, u16)>,
    tried_eps: &HashSet<(Ipv4Addr, u16)>,
    use_reserve: bool,
) -> Option<((Ipv4Addr, u16), MasqueEdgeReservation)> {
    let mut guard = active_ips.lock().unwrap_or_else(|e| e.into_inner());
    let in_use: HashSet<Ipv4Addr> = guard.values().copied().collect();
    let mut ep_list = if use_reserve {
        select_masque_reserve_endpoints(worker_idx, ep_offset, &in_use)
    } else {
        select_masque_candidate_endpoints(worker_idx, ep_offset, &in_use)
    };
    if !use_reserve {
        if let Some(ep) = saved_ep {
            if !in_use.contains(&ep.0) {
                if let Some(pos) = ep_list.iter().position(|&e| e == ep) {
                    ep_list.remove(pos);
                }
                ep_list.insert(0, ep);
            }
        }
    }
    let chosen = ep_list.into_iter().find(|ep| !tried_eps.contains(ep))?;
    let id = seq.fetch_add(1, Ordering::Relaxed);
    guard.insert(id, chosen.0);
    Some((
        chosen,
        MasqueEdgeReservation {
            active_ips: Arc::clone(active_ips),
            id,
            ip: chosen.0,
            port: chosen.1,
        },
    ))
}

enum MasqueConnectAttempt {
    Connected(MasqueH2Tunnel, MasqueEdgeReservation),
    NetworkUnreachable,
    Exhausted,
    Shutdown,
}

struct LoopOutcome {
    stalled: bool,
    rx_bytes: u64,
    useful_rx_bytes: u64,
    tx_bytes: u64,
    uptime: Duration,
    reason: &'static str,
    replacement_handle: Option<tokio::task::JoinHandle<MasqueConnectAttempt>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MasqueHealthDecision {
    Healthy,
    Rotate(&'static str),
}

fn masque_tx_dedup_window(is_cellular: bool) -> Duration {
    if is_cellular {
        // MASQUE H2 runs over reliable TCP; a 1.5s dedup window stops smoltcp's 300/600/1200ms
        // RTO retransmits from causing TCP-over-TCP meltdown on high-RTT cellular links.
        Duration::from_millis(1500)
    } else {
        Duration::from_millis(80)
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
fn sort_warp_workers_for_request(
    candidates: &mut [Arc<WorkerSlot>],
    is_cellular: bool,
    is_media_stream: bool,
    rr: usize,
) {
    if is_cellular && candidates.len() >= 2 {
        // Soft affinity on cellular: spread concurrent googlevideo media streams across both
        // MASQUE H2 workers while still preferring h2-0 for the first media stream and h2-1 for API.
        if is_media_stream {
            candidates.sort_by_key(|w| {
                (
                    w.recent_failures.load(Ordering::Relaxed).min(5) as u8,
                    w.active_media_streams.load(Ordering::Relaxed),
                    u8::from(w.id != "masque-h2-0"),
                    w.active_streams.load(Ordering::Relaxed),
                )
            });
        } else {
            candidates.sort_by_key(|w| {
                (
                    w.recent_failures.load(Ordering::Relaxed).min(5) as u8,
                    u8::from(w.id != "masque-h2-1"),
                    w.active_media_streams.load(Ordering::Relaxed),
                    w.active_streams.load(Ordering::Relaxed),
                )
            });
        }
    } else {
        if candidates.len() > 1 {
            let rot = rr % candidates.len();
            candidates.rotate_left(rot);
        }
        // On Wi-Fi, balance heavy media streams across all workers first so 1080p playback
        // doesn't pile onto one H2 worker while others only hold idle keep-alive API streams.
        candidates.sort_by_key(|w| {
            (
                w.recent_failures.load(Ordering::Relaxed).min(5) as u8,
                w.active_media_streams.load(Ordering::Relaxed),
                w.active_streams.load(Ordering::Relaxed),
            )
        });
    }
}

/// Orders primary MASQUE H2 endpoints so parallel workers spread across distinct edge IPs first,
/// falling back to shared IPs only if unused ones are exhausted.
fn select_masque_candidate_endpoints(
    worker_idx: usize,
    ep_offset: usize,
    in_use_ips: &HashSet<Ipv4Addr>,
) -> Vec<(Ipv4Addr, u16)> {
    order_endpoints_by_usage(MASQUE_H2_ENDPOINTS, worker_idx, ep_offset, in_use_ips)
}

/// Orders reserve MASQUE H2 endpoints (adjacent Cloudflare /24 subnets) for fallback only.
fn select_masque_reserve_endpoints(
    worker_idx: usize,
    ep_offset: usize,
    in_use_ips: &HashSet<Ipv4Addr>,
) -> Vec<(Ipv4Addr, u16)> {
    order_endpoints_by_usage(
        MASQUE_H2_RESERVE_ENDPOINTS,
        worker_idx,
        ep_offset,
        in_use_ips,
    )
}

fn order_endpoints_by_usage(
    source: &[(Ipv4Addr, u16)],
    worker_idx: usize,
    ep_offset: usize,
    in_use_ips: &HashSet<Ipv4Addr>,
) -> Vec<(Ipv4Addr, u16)> {
    let mut rotated: Vec<(Ipv4Addr, u16)> = source.to_vec();
    let ep_len = rotated.len();
    if ep_len > 1 {
        rotated.rotate_left((worker_idx + ep_offset) % ep_len);
    }
    let mut unused = Vec::with_capacity(ep_len);
    let mut used = Vec::new();
    for ep in rotated {
        if in_use_ips.contains(&ep.0) {
            used.push(ep);
        } else {
            unused.push(ep);
        }
    }
    unused.extend(used);
    unused
}

fn is_network_unreachable_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("network is unreachable")
        || lower.contains("os error 101")
        || lower.contains("enetunreach")
        || lower.contains("no route to host")
        || lower.contains("os error 113")
        || lower.contains("ehostunreach")
}

fn network_unreachable_backoff_ms(attempt: u32) -> u64 {
    match attempt {
        0 => 700,
        1 => 1400,
        2 => 2500,
        _ => 3000,
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
pub fn is_retryable_warp_connect_err(err: &str) -> bool {
    err.contains("WARP tunnel rotated")
        || err.contains("connect canceled")
        || err.contains("no ready workers")
        || err.contains("WARP TCP connect failed")
}

const MASQUE_VERIFIED_TTL_SECS: u64 = 6 * 3600;

#[derive(Debug, Clone, PartialEq, Eq)]
struct SavedMasqueProfile {
    sni: String,
    mode: String,
    edge_ep: Option<(Ipv4Addr, u16)>,
    verified: bool,
}

fn current_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn save_masque_profile(
    db: &Database,
    network_key: &str,
    sni: &str,
    mode: &str,
    edge_ep: (Ipv4Addr, u16),
    now_unix: u64,
) {
    let _ = db.set_setting(&format!("warp_masque_sni_{network_key}"), sni);
    let _ = db.set_setting(&format!("warp_masque_mode_{network_key}"), mode);
    let _ = db.set_setting(
        &format!("warp_masque_ep_{network_key}"),
        &format!("{}:{}", edge_ep.0, edge_ep.1),
    );
    let _ = db.set_setting(
        &format!("warp_masque_ts_{network_key}"),
        &now_unix.to_string(),
    );
    let _ = db.set_setting(&format!("warp_masque_sni_ok_{network_key}"), "1");
}

fn load_masque_profile(
    db: &Database,
    network_key: &str,
    now_unix: u64,
) -> Option<SavedMasqueProfile> {
    let sni = db
        .get_setting(&format!("warp_masque_sni_{network_key}"))
        .ok()
        .flatten()
        .filter(|s| !s.is_empty())?;
    let mode = db
        .get_setting(&format!("warp_masque_mode_{network_key}"))
        .ok()
        .flatten()
        .filter(|m| m == "direct" || m == "tls_record")
        .unwrap_or_else(|| "direct".to_string());
    let edge_ep = db
        .get_setting(&format!("warp_masque_ep_{network_key}"))
        .ok()
        .flatten()
        .and_then(|s| s.parse::<SocketAddrV4>().ok())
        .map(|sa| (*sa.ip(), sa.port()));
    let ok_flag = db
        .get_setting(&format!("warp_masque_sni_ok_{network_key}"))
        .ok()
        .flatten()
        .map(|v| v == "1")
        .unwrap_or(false);
    let verified_ts = db
        .get_setting(&format!("warp_masque_ts_{network_key}"))
        .ok()
        .flatten()
        .and_then(|s| s.parse::<u64>().ok());
    let fresh = match verified_ts {
        Some(ts) => now_unix.saturating_sub(ts) <= MASQUE_VERIFIED_TTL_SECS,
        None => true,
    };
    Some(SavedMasqueProfile {
        sni,
        mode,
        edge_ep,
        verified: ok_flag && fresh,
    })
}

/// Sends a lightweight 60B DNS ping ONLY when a worker has active TX without useful RX,
/// producing zero background traffic/battery overhead when idle.
fn should_send_masque_liveness_probe(
    has_active_sessions: bool,
    draining: bool,
    tx_pkts_since_useful_rx: u32,
    since_useful_rx: Duration,
    since_last_tx: Duration,
    since_last_probe: Option<Duration>,
) -> bool {
    if !has_active_sessions || draining {
        return false;
    }
    if tx_pkts_since_useful_rx < 6
        || since_useful_rx < Duration::from_secs(5)
        || since_last_tx > Duration::from_secs(4)
    {
        return false;
    }
    since_last_probe
        .map(|d| d >= Duration::from_secs(6))
        .unwrap_or(true)
}

fn build_masque_liveness_probe_pkt(src_ipv4: Ipv4Addr) -> Vec<u8> {
    let dns_query: [u8; 32] = [
        0xAB, 0xCF, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, b'w', b'w',
        b'w', 0x06, b'g', b'o', b'o', b'g', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01,
        0x00, 0x01,
    ];
    crate::tun_router::build_ipv4_udp_packet(
        src_ipv4,
        54323,
        Ipv4Addr::new(1, 1, 1, 1),
        53,
        &dns_query,
    )
}

/// Per-network memory of working and penalized `(endpoint, sni)` pairs (persisted to SQLite with throttling).
const MASQUE_COMBO_GOOD_TCP_RX_MIN_BYTES: u64 = 32 * 1024;
const MASQUE_COMBO_PENALTY_STEP: u32 = 100;
const MASQUE_COMBO_PENALTY_MAX: u32 = 600;
const MASQUE_COMBO_PENALTY_DECAY_PER_SEC: u32 = 1;
const MASQUE_COMBO_MAX_ENTRIES_PER_NET: usize = 64;
const MASQUE_COMBO_MAX_NETWORKS: usize = 16;
const MASQUE_COMBO_DB_WRITE_MIN_INTERVAL_SECS: u64 = 10;
const MASQUE_COMBO_EXPLORE_THRESHOLD: u8 = 20;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MasqueComboKey {
    endpoint: (Ipv4Addr, u16),
    sni: String,
}

#[derive(Debug, Clone)]
struct MasqueComboStats {
    good_rx_count: u32,
    best_rx_bytes: u64,
    best_uptime_secs: u64,
    penalty: u32,
    last_reason: String,
    penalty_updated_unix: u64,
    last_touched_unix: u64,
    last_persisted_unix: u64,
}

impl MasqueComboStats {
    fn effective_penalty(&self, now_unix: u64) -> u32 {
        let elapsed_secs = now_unix.saturating_sub(self.penalty_updated_unix);
        let decay = (elapsed_secs.min(u32::MAX as u64) as u32)
            .saturating_mul(MASQUE_COMBO_PENALTY_DECAY_PER_SEC);
        self.penalty.saturating_sub(decay)
    }
}

/// Pure scoring function for an `(endpoint, sni)` pair at `now_unix`:
/// - Rewards high TCP RX (`best_rx_bytes`), long lifetime (`best_uptime_secs`), and repeated good runs
/// - Penalizes `throttled`, `tx_without_rx`, `zero_rx_resets`, `verify_stalled` with time-decaying penalty
/// - Unknown pairs have neutral score `0`.
fn compute_combo_score(stats: &MasqueComboStats, now_unix: u64) -> i64 {
    let rx_bonus = (stats.best_rx_bytes / 65_536).min(200) as i64;
    let uptime_bonus = (stats.best_uptime_secs / 5).min(60) as i64;
    let count_bonus = (stats.good_rx_count.saturating_mul(15)).min(90) as i64;
    let penalty_cost = (stats.effective_penalty(now_unix) as i64).saturating_mul(2);
    rx_bonus + uptime_bonus + count_bonus - penalty_cost
}

fn is_penalized_combo_reason(reason: &str) -> bool {
    matches!(
        reason,
        "throttled" | "tx_without_rx" | "zero_rx_resets" | "verify_stalled"
    )
}

#[derive(Debug, Default)]
struct MasqueComboMemory {
    by_network: HashMap<String, HashMap<MasqueComboKey, MasqueComboStats>>,
    loaded_networks: HashSet<String>,
}

impl MasqueComboMemory {
    fn new() -> Self {
        Self {
            by_network: HashMap::new(),
            loaded_networks: HashSet::new(),
        }
    }

    fn is_network_loaded(&self, network_key: &str) -> bool {
        self.loaded_networks.contains(network_key)
    }

    fn load_network_records(
        &mut self,
        network_key: &str,
        records: Vec<crate::db::MasqueComboRecord>,
    ) {
        self.loaded_networks.insert(network_key.to_string());
        if records.is_empty() {
            return;
        }
        let bucket = self.ensure_network_bucket(network_key);
        for rec in records {
            let Ok(sa) = rec.endpoint.parse::<SocketAddrV4>() else {
                continue;
            };
            let key = MasqueComboKey {
                endpoint: (*sa.ip(), sa.port()),
                sni: rec.sni,
            };
            if bucket.contains_key(&key) {
                continue;
            }
            Self::evict_if_full(bucket);
            bucket.insert(
                key,
                MasqueComboStats {
                    good_rx_count: rec.good_rx_count,
                    best_rx_bytes: rec.best_rx_bytes,
                    best_uptime_secs: rec.best_uptime_secs,
                    penalty: rec.penalty.min(MASQUE_COMBO_PENALTY_MAX),
                    last_reason: rec.last_reason,
                    penalty_updated_unix: rec.penalty_updated_unix,
                    last_touched_unix: rec.last_touched_unix,
                    last_persisted_unix: rec.last_touched_unix,
                },
            );
        }
    }

    fn ensure_network_bucket(
        &mut self,
        network_key: &str,
    ) -> &mut HashMap<MasqueComboKey, MasqueComboStats> {
        if !self.by_network.contains_key(network_key)
            && self.by_network.len() >= MASQUE_COMBO_MAX_NETWORKS
        {
            if let Some(oldest_net) = self
                .by_network
                .iter()
                .min_by_key(|(_, m)| m.values().map(|v| v.last_touched_unix).max())
                .map(|(k, _)| k.clone())
            {
                self.by_network.remove(&oldest_net);
                self.loaded_networks.remove(&oldest_net);
            }
        }
        self.by_network.entry(network_key.to_string()).or_default()
    }

    fn evict_if_full(bucket: &mut HashMap<MasqueComboKey, MasqueComboStats>) {
        if bucket.len() >= MASQUE_COMBO_MAX_ENTRIES_PER_NET {
            if let Some(oldest_key) = bucket
                .iter()
                .min_by_key(|(_, v)| v.last_touched_unix)
                .map(|(k, _)| k.clone())
            {
                bucket.remove(&oldest_key);
            }
        }
    }

    /// Records the outcome of a worker or verify probe for `(endpoint, sni)`.
    /// Returns `Some(MasqueComboRecord)` when the updated stat should be persisted to SQLite
    /// (write-throttled per pair to `MASQUE_COMBO_DB_WRITE_MIN_INTERVAL_SECS`).
    #[allow(clippy::too_many_arguments)]
    fn record_outcome(
        &mut self,
        network_key: &str,
        endpoint: (Ipv4Addr, u16),
        sni: &str,
        useful_tcp_rx: u64,
        uptime_secs: u64,
        reason: &str,
        now_unix: u64,
    ) -> Option<crate::db::MasqueComboRecord> {
        let is_good = useful_tcp_rx >= MASQUE_COMBO_GOOD_TCP_RX_MIN_BYTES;
        let is_bad = is_penalized_combo_reason(reason);
        if !is_good && !is_bad {
            return None;
        }

        let bucket = self.ensure_network_bucket(network_key);
        let key = MasqueComboKey {
            endpoint,
            sni: sni.to_string(),
        };
        if !bucket.contains_key(&key) {
            Self::evict_if_full(bucket);
        }
        let entry = bucket.entry(key).or_insert(MasqueComboStats {
            good_rx_count: 0,
            best_rx_bytes: 0,
            best_uptime_secs: 0,
            penalty: 0,
            last_reason: String::new(),
            penalty_updated_unix: now_unix,
            last_touched_unix: now_unix,
            last_persisted_unix: 0,
        });

        let eff = entry.effective_penalty(now_unix);
        if is_good {
            entry.good_rx_count = entry.good_rx_count.saturating_add(1);
            entry.best_rx_bytes = entry.best_rx_bytes.max(useful_tcp_rx);
            entry.best_uptime_secs = entry.best_uptime_secs.max(uptime_secs);
            entry.penalty = eff / 2;
        }
        if is_bad {
            let base = if is_good { entry.penalty } else { eff };
            entry.penalty = base
                .saturating_add(MASQUE_COMBO_PENALTY_STEP)
                .min(MASQUE_COMBO_PENALTY_MAX);
        }
        entry.last_reason = reason.to_string();
        entry.penalty_updated_unix = now_unix;
        entry.last_touched_unix = now_unix;

        let should_persist = entry.last_persisted_unix == 0
            || now_unix.saturating_sub(entry.last_persisted_unix)
                >= MASQUE_COMBO_DB_WRITE_MIN_INTERVAL_SECS;
        if should_persist {
            entry.last_persisted_unix = now_unix;
            Some(crate::db::MasqueComboRecord {
                network_key: network_key.to_string(),
                endpoint: format!("{}:{}", endpoint.0, endpoint.1),
                sni: sni.to_string(),
                good_rx_count: entry.good_rx_count,
                best_rx_bytes: entry.best_rx_bytes,
                best_uptime_secs: entry.best_uptime_secs,
                penalty: entry.penalty,
                last_reason: entry.last_reason.clone(),
                penalty_updated_unix: entry.penalty_updated_unix,
                last_touched_unix: entry.last_touched_unix,
            })
        } else {
            None
        }
    }

    fn pair_score(
        bucket: Option<&HashMap<MasqueComboKey, MasqueComboStats>>,
        endpoint: (Ipv4Addr, u16),
        sni: &str,
        now_unix: u64,
    ) -> (i64, u64) {
        let Some(stats) = bucket.and_then(|b| {
            b.get(&MasqueComboKey {
                endpoint,
                sni: sni.to_string(),
            })
        }) else {
            return (0, 0);
        };
        let score = compute_combo_score(stats, now_unix);
        // Tie-breaker when all pairs are penalized: older penalty preferred (larger elapsed)
        let elapsed = now_unix.saturating_sub(stats.penalty_updated_unix);
        (score, elapsed)
    }

    /// Sorts candidate SNIs by best `(endpoint, sni)` score descending.
    /// When `explore_roll < MASQUE_COMBO_EXPLORE_THRESHOLD` (20%) and there are >= 2 candidates,
    /// promotes the best non-penalized runner-up (or index 1) to slot 0 to avoid getting stuck on one pair.
    fn best_sni_order_with_exploration(
        &self,
        network_key: &str,
        candidates: Vec<(String, String, bool)>,
        endpoints: &[(Ipv4Addr, u16)],
        now_unix: u64,
        explore_roll: u8,
    ) -> Vec<(String, String, bool)> {
        let bucket = self.by_network.get(network_key);
        if bucket.is_none() || endpoints.is_empty() {
            return candidates;
        }
        let mut indexed: Vec<_> = candidates
            .into_iter()
            .enumerate()
            .map(|(idx, item)| {
                let best = endpoints
                    .iter()
                    .map(|&ep| Self::pair_score(bucket, ep, &item.0, now_unix))
                    .max()
                    .unwrap_or((0, 0));
                (idx, best, item)
            })
            .collect();
        // Sort by highest score desc, then oldest penalty elapsed desc, then original index asc
        indexed.sort_by(|a, b| {
            b.1 .0
                .cmp(&a.1 .0)
                .then_with(|| b.1 .1.cmp(&a.1 .1))
                .then_with(|| a.0.cmp(&b.0))
        });

        if explore_roll < MASQUE_COMBO_EXPLORE_THRESHOLD && indexed.len() >= 2 {
            // Prefer exploring an unpenalized runner-up (score >= 0) in positions 1..=3 if available
            let upper = indexed.len().min(4);
            let pick = (1..upper)
                .find(|&i| indexed[i].1 .0 >= 0)
                .unwrap_or(1);
            indexed.swap(0, pick);
        }

        indexed.into_iter().map(|(_, _, item)| item).collect()
    }

    fn best_endpoint_for_sni(
        &self,
        network_key: &str,
        sni: &str,
        endpoints: &[(Ipv4Addr, u16)],
        tried: &HashSet<(Ipv4Addr, u16)>,
        now_unix: u64,
    ) -> Option<(Ipv4Addr, u16)> {
        let bucket = self.by_network.get(network_key)?;
        endpoints
            .iter()
            .copied()
            .enumerate()
            .filter(|(_, ep)| !tried.contains(ep))
            .max_by(|(idx_a, ep_a), (idx_b, ep_b)| {
                let sa = Self::pair_score(Some(bucket), *ep_a, sni, now_unix);
                let sb = Self::pair_score(Some(bucket), *ep_b, sni, now_unix);
                sa.0.cmp(&sb.0)
                    .then_with(|| sa.1.cmp(&sb.1))
                    .then_with(|| idx_b.cmp(idx_a))
            })
            .map(|(_, ep)| ep)
    }
}

/// Data-driven tracker for recurring `rx_closed` connection lifetime limits per network.
/// Derives proactive make-before-break rotation threshold strictly from observed samples (no hardcoded ISP timeout).
const RX_CLOSED_MIN_SAMPLES: usize = 3;
const RX_CLOSED_MAX_SAMPLES: usize = 12;
const RX_CLOSED_SAMPLE_MIN_SECS: u64 = 10;
const RX_CLOSED_SAMPLE_MAX_SECS: u64 = 600;
const RX_CLOSED_MAX_SPREAD_RATIO_PCT: u64 = 35;
const PROACTIVE_ROTATE_LEAD_SECS: u64 = 5;
const PROACTIVE_ROTATE_MIN_AGE_SECS: u64 = 8;
const PROACTIVE_ROTATE_MAX_CONCURRENT: usize = 1;
const PROACTIVE_ROTATE_MIN_COOLDOWN_SECS: u64 = 8;
const PROACTIVE_ROTATE_MAX_BACKOFF_SECS: u64 = 60;

#[derive(Debug, Default)]
struct RxClosedLifetimeTracker {
    by_network: HashMap<String, VecDeque<u64>>,
}

impl RxClosedLifetimeTracker {
    fn new() -> Self {
        Self {
            by_network: HashMap::new(),
        }
    }

    fn record_rx_closed(&mut self, network_key: &str, uptime: Duration) {
        let secs = uptime.as_secs();
        if !(RX_CLOSED_SAMPLE_MIN_SECS..=RX_CLOSED_SAMPLE_MAX_SECS).contains(&secs) {
            return;
        }
        if !self.by_network.contains_key(network_key)
            && self.by_network.len() >= MASQUE_COMBO_MAX_NETWORKS
        {
            if let Some(first_key) = self.by_network.keys().next().cloned() {
                self.by_network.remove(&first_key);
            }
        }
        let samples = self.by_network.entry(network_key.to_string()).or_default();
        if samples.len() >= RX_CLOSED_MAX_SAMPLES {
            samples.pop_front();
        }
        samples.push_back(secs);
    }

    /// Returns a proactive rotation threshold `(median - lead)` when >= 3 `rx_closed` samples
    /// cluster consistently around a recurring connection lifetime limit.
    fn proactive_rotate_threshold(&self, network_key: &str) -> Option<Duration> {
        let samples = self.by_network.get(network_key)?;
        if samples.len() < RX_CLOSED_MIN_SAMPLES {
            return None;
        }
        let mut sorted: Vec<u64> = samples.iter().copied().collect();
        sorted.sort_unstable();
        let n = sorted.len();
        let median = sorted[n / 2];
        let p25 = sorted[n / 4];
        let p75 = sorted[(3 * n) / 4];
        let spread = p75.saturating_sub(p25);
        if spread.saturating_mul(100) > median.saturating_mul(RX_CLOSED_MAX_SPREAD_RATIO_PCT) {
            return None;
        }
        let target_secs = median
            .saturating_sub(PROACTIVE_ROTATE_LEAD_SECS)
            .max(PROACTIVE_ROTATE_MIN_AGE_SECS);
        Some(Duration::from_secs(target_secs))
    }
}

struct ProactiveSlotGuard {
    counter: Arc<AtomicUsize>,
}

impl ProactiveSlotGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>, max_concurrent: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::SeqCst);
        loop {
            if cur >= max_concurrent {
                return None;
            }
            match counter.compare_exchange(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => {
                    return Some(Self {
                        counter: Arc::clone(counter),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ProactiveSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Pure decision function for proactive make-before-break rotation.
fn should_trigger_proactive_rotation(
    uptime: Duration,
    threshold: Option<Duration>,
    has_other_healthy: bool,
    in_flight: usize,
    since_last_proactive: Option<Duration>,
    backoff: Duration,
) -> bool {
    let Some(th) = threshold else {
        return false;
    };
    if uptime < th || !has_other_healthy || in_flight >= PROACTIVE_ROTATE_MAX_CONCURRENT {
        return false;
    }
    since_last_proactive.is_none_or(|d| d >= backoff)
}

/// Window and minimum TX growth for fast dead-worker detection (`tx_without_rx`) on both Wi-Fi and cellular.
const MASQUE_TX_WITHOUT_RX_WINDOW: Duration = Duration::from_secs(5);
const MASQUE_TX_WITHOUT_RX_MIN_BYTES: u64 = 8 * 1024;
const MASQUE_FAST_ROTATE_BACKOFF_CAP_MS: u64 = 8_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TxWithoutRxTrigger {
    elapsed: Duration,
    tx_delta: u64,
}

/// Pure, clock-injected detector for workers whose TX grows while useful TCP RX stalls at 0.
#[derive(Debug, Clone)]
struct TxWithoutRxDetector {
    window: Duration,
    min_tx_bytes: u64,
    win_start: Instant,
    win_tx_start: u64,
    win_tcp_rx_start: u64,
}

impl TxWithoutRxDetector {
    fn new(now: Instant, window: Duration, min_tx_bytes: u64) -> Self {
        Self {
            window,
            min_tx_bytes,
            win_start: now,
            win_tx_start: 0,
            win_tcp_rx_start: 0,
        }
    }

    fn reset(&mut self, now: Instant, total_tx: u64, useful_tcp_rx: u64) {
        self.win_start = now;
        self.win_tx_start = total_tx;
        self.win_tcp_rx_start = useful_tcp_rx;
    }

    fn observe(
        &mut self,
        now: Instant,
        has_active_sessions: bool,
        total_tx: u64,
        useful_tcp_rx: u64,
    ) -> Option<TxWithoutRxTrigger> {
        if !has_active_sessions {
            self.reset(now, total_tx, useful_tcp_rx);
            return None;
        }
        if useful_tcp_rx > self.win_tcp_rx_start {
            self.reset(now, total_tx, useful_tcp_rx);
            return None;
        }
        let elapsed = now.saturating_duration_since(self.win_start);
        let tx_delta = total_tx.saturating_sub(self.win_tx_start);
        if elapsed >= self.window {
            if tx_delta >= self.min_tx_bytes {
                return Some(TxWithoutRxTrigger { elapsed, tx_delta });
            }
            self.reset(now, total_tx, useful_tcp_rx);
        }
        None
    }
}

/// Storm-protection backoff for consecutive fast worker rotations:
/// 1st fast rotation is immediate (0ms), subsequent ones back off exponentially up to 8s.
fn fast_rotation_backoff_ms(consecutive_fast_rotations: u32) -> u64 {
    if consecutive_fast_rotations <= 1 {
        return 0;
    }
    let shift = (consecutive_fast_rotations - 2).min(4);
    (500u64 << shift).min(MASQUE_FAST_ROTATE_BACKOFF_CAP_MS)
}

/// Returns useful TCP L4 payload length for IPv4 packets (excluding RST and ALL UDP packets).
/// Used by MASQUE worker stall/TX-without-RX detection so 1.1.1.1:53 UDP liveness probe replies
/// never mask a dead TCP data plane or reset `consecutive_zero_rx_resets`.
fn ipv4_useful_tcp_rx_payload_len(ip_pkt: &[u8]) -> usize {
    if ip_pkt.len() < 20 || (ip_pkt[0] >> 4) != 4 || ip_pkt[9] != 6 {
        return 0;
    }
    ipv4_useful_rx_payload_len(ip_pkt)
}

/// Returns useful L4 payload length for IPv4 packets.
/// Pure TCP ACK / SYN-ACK / FIN-ACK / RST packets return 0 so zombie workers
/// that only receive control packets cannot mask a stall.
fn ipv4_useful_rx_payload_len(ip_pkt: &[u8]) -> usize {
    if ip_pkt.len() < 20 || (ip_pkt[0] >> 4) != 4 {
        return 0;
    }
    let ihl = ((ip_pkt[0] & 0x0F) as usize) * 4;
    let total_len = u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]) as usize;
    let pkt_end = total_len.min(ip_pkt.len());
    if ihl < 20 || pkt_end < ihl {
        return 0;
    }
    match ip_pkt[9] {
        6 => {
            if pkt_end < ihl + 20 {
                return 0;
            }
            let tcp = &ip_pkt[ihl..pkt_end];
            let doff = ((tcp[12] >> 4) as usize) * 4;
            if doff < 20 || ihl + doff > pkt_end {
                return 0;
            }
            let flags = tcp[13];
            if (flags & 0x04) != 0 {
                return 0;
            }
            pkt_end - ihl - doff
        }
        17 => {
            if pkt_end < ihl + 8 {
                return 0;
            }
            pkt_end - ihl - 8
        }
        _ => 0,
    }
}

fn evaluate_masque_worker_health(
    has_active_sessions: bool,
    tx_pkts_since_useful_rx: u32,
    since_useful_rx: Duration,
    since_last_tx: Duration,
    consecutive_connect_timeouts: u32,
    consecutive_zero_rx_resets: u32,
    is_cellular: bool,
) -> MasqueHealthDecision {
    let rx_recently_active = since_useful_rx < Duration::from_secs(4);
    if consecutive_connect_timeouts >= 6
        || (consecutive_connect_timeouts >= 4 && !rx_recently_active)
    {
        return MasqueHealthDecision::Rotate("connect_timeouts");
    }
    if consecutive_zero_rx_resets >= 6 || (consecutive_zero_rx_resets >= 3 && !rx_recently_active) {
        return MasqueHealthDecision::Rotate("zero_rx_resets");
    }
    let stall_grace = if is_cellular {
        Duration::from_secs(12)
    } else {
        Duration::from_secs(10)
    };
    let mid_stream_stall = has_active_sessions
        && tx_pkts_since_useful_rx >= 12
        && since_useful_rx >= stall_grace
        && since_last_tx <= Duration::from_secs(5);
    if mid_stream_stall {
        return MasqueHealthDecision::Rotate("mid_stream_stall");
    }
    MasqueHealthDecision::Healthy
}

fn evaluate_masque_worker_throttle(
    is_cellular: bool,
    has_active_sessions: bool,
    has_active_media_streams: bool,
    window_elapsed: Duration,
    window_useful_rx: u64,
    window_tx: u64,
    window_zero_rx_resets: u32,
) -> bool {
    if !is_cellular || !has_active_sessions || window_elapsed < Duration::from_secs(12) {
        return false;
    }
    // Case A: heavy TX with crawling RX (< 15 KB/s over 12s) and TX >= RX (shaped/dropping tunnel)
    if window_tx >= 32_768 && window_useful_rx < 180_000 && window_tx >= window_useful_rx {
        return true;
    }
    // Case B: repeated zero-RX resets while crawling (< 15 KB/s over 12s)
    if window_zero_rx_resets >= 2 && window_useful_rx < 180_000 {
        return true;
    }
    // Case C: active video/media stream crawling under 10 KB/s (< 120 KB in 12s) despite real TX
    has_active_media_streams && window_tx >= 12_288 && window_useful_rx < 120_000
}

fn should_invalidate_masque_sni_cache(outcome: &LoopOutcome) -> bool {
    if outcome.reason == "proactive_rotate" {
        return false;
    }
    if outcome.tx_bytes == 0 && outcome.reason == "rx_closed" {
        return false;
    }
    if outcome.reason == "throttled" {
        return true;
    }
    if outcome.useful_rx_bytes < 65_536 {
        return true;
    }
    if matches!(
        outcome.reason,
        "zero_rx_resets" | "mid_stream_stall" | "connect_timeouts" | "tx_without_rx"
    ) && outcome.uptime < Duration::from_secs(45)
    {
        return true;
    }
    matches!(
        outcome.reason,
        "zero_rx_resets" | "mid_stream_stall" | "tx_without_rx"
    ) && outcome.useful_rx_bytes < 131_072
}

async fn handle_inbound_wg_packet(
    pkt: &mut [u8],
    tunn: &mut Tunn,
    wg_scratch: &mut [u8],
    reply_sock: &UdpSocket,
    reserved: [u8; 3],
    device: &mut VirtualWarpDevice,
) -> usize {
    if pkt.len() < 4 {
        return 0;
    }
    if matches!(pkt[0], 1..=4) {
        pkt[1] = 0;
        pkt[2] = 0;
        pkt[3] = 0;
    }
    let mut rx_data_bytes = 0usize;
    let mut dec = tunn.decapsulate(None, pkt, wg_scratch);
    loop {
        match dec {
            TunnResult::WriteToTunnelV4(ip_pkt, _) => {
                rx_data_bytes += ip_pkt.len();
                device.rx_queue.push_back(ip_pkt.to_vec());
                break;
            }
            TunnResult::WriteToNetwork(resp) => {
                stamp_reserved(resp, reserved);
                let _ = reply_sock.send(resp).await;
                dec = tunn.decapsulate(None, &[], wg_scratch);
            }
            _ => break,
        }
    }
    rx_data_bytes
}

async fn bind_and_connect_protected_udp(endpoint: SocketAddr) -> Option<UdpSocket> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    #[cfg(unix)]
    if !jni_bridge::protect_socket(sock.as_raw_fd()) {
        return None;
    }
    sock.connect(endpoint).await.ok()?;
    Some(sock)
}

pub fn pad_ipv4_for_wg(ip_pkt: &[u8], dst: &mut Vec<u8>) {
    dst.clear();
    dst.extend_from_slice(ip_pkt);
    let max_pad = WARP_MTU.saturating_sub(ip_pkt.len());
    if max_pad >= 16 {
        let pad_len = rand::thread_rng().gen_range(16..=max_pad.min(192));
        dst.resize(ip_pkt.len() + pad_len, 0u8);
    }
}

fn fail_pending_connects(
    sockets: &mut SocketSet<'static>,
    sessions: &mut HashMap<u16, ActiveWarpSession>,
) {
    let pending_ports: Vec<u16> = sessions
        .iter()
        .filter(|(_, s)| s.pending_connect.is_some())
        .map(|(&p, _)| p)
        .collect();
    for port in pending_ports {
        if let Some(mut sess) = sessions.remove(&port) {
            if let Some(reply) = sess.pending_connect.take() {
                let _ = reply.send(Err("WARP tunnel rotated".to_string()));
            }
            let sock = sockets.get_mut::<tcp::Socket>(sess.handle);
            sock.abort();
            sockets.remove(sess.handle);
        }
    }
}

fn abort_all_sessions(
    sockets: &mut SocketSet<'static>,
    sessions: &mut HashMap<u16, ActiveWarpSession>,
) {
    for (_, mut sess) in sessions.drain() {
        if let Some(reply) = sess.pending_connect.take() {
            let _ = reply.send(Err("WARP tunnel rotated".to_string()));
        }
        let _ = sess.from_warp_tx.try_send(WarpStreamMsg::Reset);
        let sock = sockets.get_mut::<tcp::Socket>(sess.handle);
        sock.abort();
        sockets.remove(sess.handle);
    }
}

#[derive(Default)]
struct PumpStats {
    connect_timeouts: u32,
    zero_rx_resets: u32,
}

fn pump_smoltcp_sessions(
    sockets: &mut SocketSet<'static>,
    sessions: &mut HashMap<u16, ActiveWarpSession>,
    wake_notify: &Arc<Notify>,
    is_cellular: bool,
) -> PumpStats {
    let mut dead_ports = Vec::new();
    let mut stats = PumpStats::default();
    let now = Instant::now();
    let connect_timeout = if is_cellular {
        Duration::from_millis(8000)
    } else {
        Duration::from_millis(3500)
    };
    let tx_stall_timeout = if is_cellular {
        Duration::from_secs(12)
    } else {
        Duration::from_secs(5)
    };

    for (&port, sess) in sessions.iter_mut() {
        let sock = sockets.get_mut::<tcp::Socket>(sess.handle);

        if sess.from_warp_tx.is_closed() {
            sock.abort();
            dead_ports.push(port);
            continue;
        }

        if sess.pending_connect.is_some() {
            if sock.state() == tcp::State::Established {
                if let (Some(reply), Some(tx), Some(rx)) = (
                    sess.pending_connect.take(),
                    sess.client_stream_tx.take(),
                    sess.client_stream_rx.take(),
                ) {
                    let _ = reply.send(Ok(WarpTcpStream {
                        worker_id: String::new(),
                        to_warp_tx: tx,
                        from_warp_rx: rx,
                        wake: wake_notify.clone(),
                    }));
                }
            } else if sock.state() == tcp::State::Closed
                || now.duration_since(sess.created_at) > connect_timeout
            {
                if let Some(reply) = sess.pending_connect.take() {
                    let _ = reply.send(Err("WARP TCP connect failed".to_string()));
                }
                stats.connect_timeouts = stats.connect_timeouts.saturating_add(1);
                sock.abort();
                dead_ports.push(port);
                continue;
            }
        }

        let sq = sock.send_queue();
        if sq == 0 || sq < sess.last_send_queue {
            sess.tx_stalled_since = None;
        } else {
            let stalled_at = *sess.tx_stalled_since.get_or_insert(now);
            if now.duration_since(stalled_at) > tx_stall_timeout {
                if sess.rx_payload_bytes == 0 {
                    stats.zero_rx_resets = stats.zero_rx_resets.saturating_add(1);
                }
                let _ = sess.from_warp_tx.try_send(WarpStreamMsg::Reset);
                sock.abort();
                dead_ports.push(port);
                continue;
            }
        }
        sess.last_send_queue = sq;

        // Client -> WARP
        while sess.pending_to_warp.len() < 131_072 {
            match sess.to_warp_rx.try_recv() {
                Ok(chunk) => sess.pending_to_warp.extend(chunk),
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    sess.client_eof = true;
                    break;
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
            }
        }

        while !sess.pending_to_warp.is_empty() && sock.can_send() {
            let (a, b) = sess.pending_to_warp.as_slices();
            let slice = if !a.is_empty() { a } else { b };
            if slice.is_empty() {
                break;
            }
            match sock.send_slice(slice) {
                Ok(sent) if sent > 0 => {
                    sess.pending_to_warp.drain(..sent);
                }
                _ => break,
            }
        }

        if sess.client_eof && sess.pending_to_warp.is_empty() && sock.is_open() {
            sock.close();
        }

        // WARP -> Client
        if sock.can_recv() && sess.from_warp_tx.capacity() > 0 {
            let mut out = Vec::new();
            let _ = sock.recv(|data| {
                out.extend_from_slice(data);
                (data.len(), ())
            });
            if !out.is_empty() {
                sess.rx_payload_bytes = sess.rx_payload_bytes.saturating_add(out.len() as u64);
                if sess.from_warp_tx.try_send(WarpStreamMsg::Data(out)).is_err() {
                    sock.abort();
                    dead_ports.push(port);
                    continue;
                }
            }
        }

        if matches!(
            sock.state(),
            tcp::State::CloseWait | tcp::State::Closing | tcp::State::LastAck
        ) && !sock.can_recv()
            && !sess.sent_eof
        {
            let _ = sess.from_warp_tx.try_send(WarpStreamMsg::Eof);
            sess.sent_eof = true;
        }

        if matches!(sock.state(), tcp::State::Closed | tcp::State::TimeWait) {
            if sess.pending_connect.is_none()
                && sock.state() == tcp::State::Closed
                && sess.rx_payload_bytes == 0
                && !sess.client_eof
            {
                stats.zero_rx_resets = stats.zero_rx_resets.saturating_add(1);
            }
            if !sess.sent_eof {
                let _ = sess.from_warp_tx.try_send(WarpStreamMsg::Eof);
                sess.sent_eof = true;
            }
            dead_ports.push(port);
        }
    }

    for port in dead_ports {
        if let Some(sess) = sessions.remove(&port) {
            sockets.remove(sess.handle);
        }
    }

    stats
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TcpTxSegKey {
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    payload_len: u16,
}

fn extract_tcp_tx_seg_key(ip_pkt: &[u8]) -> Option<TcpTxSegKey> {
    if ip_pkt.len() < 40 || (ip_pkt[0] >> 4) != 4 || ip_pkt[9] != 6 {
        return None;
    }
    let ihl = ((ip_pkt[0] & 0x0F) as usize) * 4;
    let total_len = u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]) as usize;
    let pkt_end = total_len.min(ip_pkt.len());
    if ihl < 20 || pkt_end < ihl + 20 {
        return None;
    }
    let tcp = &ip_pkt[ihl..pkt_end];
    let doff = ((tcp[12] >> 4) as usize) * 4;
    if doff < 20 || ihl + doff > pkt_end {
        return None;
    }
    let flags = tcp[13];
    // Never deduplicate FIN (0x01), SYN (0x02), or RST (0x04) so TCP handshakes & teardown retransmits always pass
    if (flags & 0x07) != 0 {
        return None;
    }
    let payload_len = (pkt_end - ihl - doff) as u16;
    if payload_len == 0 {
        return None;
    }
    let dst_ip = Ipv4Addr::new(ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]);
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    Some(TcpTxSegKey {
        src_port,
        dst_ip,
        dst_port,
        seq,
        payload_len,
    })
}

#[allow(clippy::too_many_arguments)]
fn handle_connect_req(
    req: ConnectReq,
    iface: &mut Interface,
    sockets: &mut SocketSet<'static>,
    sessions: &mut HashMap<u16, ActiveWarpSession>,
    next_ephemeral: &mut u16,
    stream_counter: &Arc<AtomicUsize>,
    media_stream_counter: &Arc<AtomicUsize>,
    is_cellular: bool,
) {
    let mut chosen_port = None;
    for _ in 0..2000 {
        let p = *next_ephemeral;
        *next_ephemeral = if *next_ephemeral >= 62000 {
            40000
        } else {
            *next_ephemeral + 1
        };
        if !sessions.contains_key(&p) {
            chosen_port = Some(p);
            break;
        }
    }
    let Some(local_port) = chosen_port else {
        let _ = req
            .reply_tx
            .send(Err("No free WARP ephemeral ports".to_string()));
        return;
    };

    let (rx_buf_sz, tx_buf_sz) = if is_cellular {
        (65_536, 16_384)
    } else {
        (262_144, 262_144)
    };
    let rx_buf = tcp::SocketBuffer::new(vec![0u8; rx_buf_sz]);
    let tx_buf = tcp::SocketBuffer::new(vec![0u8; tx_buf_sz]);
    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
    sock.set_congestion_control(tcp::CongestionControl::Cubic);
    sock.set_ack_delay(if is_cellular {
        Some(smoltcp::time::Duration::from_millis(15))
    } else {
        None
    });
    sock.set_timeout(Some(smoltcp::time::Duration::from_secs(12)));
    if let Err(e) = sock.connect(
        iface.context(),
        (IpAddress::Ipv4(req.dst_ip), req.dst_port),
        local_port,
    ) {
        let _ = req
            .reply_tx
            .send(Err(format!("smoltcp connect error: {e:?}")));
        return;
    }

    let handle = sockets.add(sock);
    let (to_warp_tx, to_warp_rx) = mpsc::channel::<Vec<u8>>(256);
    let (from_warp_tx, from_warp_rx) = mpsc::channel::<WarpStreamMsg>(256);
    stream_counter.fetch_add(1, Ordering::Relaxed);
    let media_counter = if req.is_media_stream {
        media_stream_counter.fetch_add(1, Ordering::Relaxed);
        Some(Arc::clone(media_stream_counter))
    } else {
        None
    };

    sessions.insert(
        local_port,
        ActiveWarpSession {
            handle,
            _local_port: local_port,
            to_warp_rx,
            pending_to_warp: VecDeque::new(),
            from_warp_tx,
            pending_connect: Some(req.reply_tx),
            client_stream_tx: Some(to_warp_tx),
            client_stream_rx: Some(from_warp_rx),
            stream_counter: Some(Arc::clone(stream_counter)),
            media_stream_counter: media_counter,
            last_send_queue: 0,
            tx_stalled_since: None,
            rx_payload_bytes: 0,
            created_at: Instant::now(),
            client_eof: false,
            sent_eof: false,
        },
    );
}

#[derive(Deserialize)]
struct WarpRegResponse {
    config: WarpRegConfig,
}

#[derive(Deserialize)]
struct WarpRegConfig {
    client_id: String,
    interface: WarpRegInterface,
    peers: Vec<WarpRegPeer>,
}

#[derive(Deserialize)]
struct WarpRegInterface {
    addresses: WarpRegAddresses,
}

#[derive(Deserialize)]
struct WarpRegAddresses {
    v4: String,
}

#[derive(Deserialize)]
struct WarpRegPeer {
    public_key: String,
}

async fn post_warp_registration(
    override_ip: Option<Ipv4Addr>,
    body: &serde_json::Value,
) -> Result<WarpRegResponse, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .connect_timeout(Duration::from_secs(2));

    if let Some(ip) = override_ip {
        builder = builder.resolve(WARP_API_HOST, SocketAddr::new(IpAddr::V4(ip), 443));
    }

    let client = builder
        .build()
        .map_err(|e| format!("reqwest client build: {e}"))?;

    let resp = client
        .post(WARP_REG_URL)
        .header("User-Agent", "okhttp/3.12.1")
        .header("CF-Client-Version", "a-6.11-2223")
        .header("Content-Type", "application/json; charset=UTF-8")
        .json(body)
        .send()
        .await
        .map_err(|e| format!("WARP reg request: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("WARP reg HTTP {}", resp.status()));
    }

    resp.json::<WarpRegResponse>()
        .await
        .map_err(|e| format!("WARP reg parse: {e}"))
}

async fn post_warp_registration_dpi_split(
    ip: Ipv4Addr,
    split_mode: &str,
    body: &serde_json::Value,
) -> Result<WarpRegResponse, String> {
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpSocket;

    let tcp_sock = TcpSocket::new_v4().map_err(|e| format!("tcp socket: {e}"))?;
    #[cfg(unix)]
    if !jni_bridge::protect_socket(tcp_sock.as_raw_fd()) {
        return Err("protect_socket failed for WARP reg".to_string());
    }
    let remote = SocketAddr::V4(SocketAddrV4::new(ip, 443));
    let mut tcp = tokio::time::timeout(Duration::from_secs(4), tcp_sock.connect(remote))
        .await
        .map_err(|_| format!("connect {remote} timeout"))?
        .map_err(|e| format!("connect {remote}: {e}"))?;
    let _ = tcp.set_nodelay(true);

    let (client_io, mut bridge_io) = tokio::io::duplex(32768);
    let strategy = DpiStrategy {
        id: "warp_reg_split".to_string(),
        name: "WARP Reg".to_string(),
        is_preset: false,
        split_mode: split_mode.to_string(),
        fragment_size: 1,
        disorder: true,
        fake_ttl: 0,
        fake_repeats: 0,
        frag_delay_ms: 3,
        quic_drop: true,
        http_host_mod: false,
    };

    let pump = tokio::spawn(async move {
        let mut first_buf = vec![0u8; 4096];
        let Ok(n) = bridge_io.read(&mut first_buf).await else {
            return;
        };
        if n == 0 {
            return;
        }
        if dpi_engine::send_initial_payload(&mut tcp, remote, &first_buf[..n], &strategy)
            .await
            .is_err()
        {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut bridge_io, &mut tcp).await;
    });

    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let server_name = ServerName::try_from(WARP_API_HOST.to_string())
        .map_err(|e| format!("server name: {e}"))?;

    let mut tls = tokio::time::timeout(
        Duration::from_secs(5),
        connector.connect(server_name, client_io),
    )
    .await
    .map_err(|_| "TLS handshake timeout".to_string())?
    .map_err(|e| format!("TLS handshake: {e}"))?;

    let body_str = serde_json::to_string(body).map_err(|e| format!("json: {e}"))?;
    let req = format!(
        "POST /v0a2158/reg HTTP/1.1\r\nHost: {WARP_API_HOST}\r\nUser-Agent: okhttp/3.12.1\r\nCF-Client-Version: a-6.11-2223\r\nContent-Type: application/json; charset=UTF-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body_str.len(),
        body_str
    );

    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("HTTP write: {e}"))?;
    tls.flush().await.map_err(|e| format!("HTTP flush: {e}"))?;

    let mut raw_resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut raw_resp)).await;
    pump.abort();

    let Some(hdr_end) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(format!("malformed HTTP response ({}B)", raw_resp.len()));
    };
    let headers = String::from_utf8_lossy(&raw_resp[..hdr_end]);
    let body_raw = &raw_resp[hdr_end + 4..];
    let status_line = headers.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") && !status_line.contains(" 201 ") {
        return Err(format!("HTTP status: {status_line}"));
    }

    let json_bytes = if headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked_body(body_raw)
    } else {
        body_raw.to_vec()
    };
    let json_body = String::from_utf8_lossy(&json_bytes);

    serde_json::from_str::<WarpRegResponse>(json_body.trim())
        .map_err(|e| format!("JSON parse: {e}"))
}

fn decode_chunked_body(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = input;
    while let Some(crlf) = rest.windows(2).position(|w| w == b"\r\n") {
        let len_line = String::from_utf8_lossy(&rest[..crlf]);
        let after_len = &rest[crlf + 2..];
        let hex_str = len_line.split(';').next().unwrap_or("").trim();
        let Ok(len) = usize::from_str_radix(hex_str, 16) else {
            break;
        };
        if len == 0 || after_len.len() < len {
            break;
        }
        out.extend_from_slice(&after_len[..len]);
        rest = after_len[len..]
            .strip_prefix(b"\r\n")
            .unwrap_or(&after_len[len..]);
    }
    out
}

fn build_candidate_endpoints(limit: usize, slot_idx: usize) -> Vec<SocketAddr> {
    let mut rng = rand::thread_rng();
    let mut ips: Vec<Ipv4Addr> = Vec::with_capacity(40);
    for last in 1..=10u8 {
        ips.push(Ipv4Addr::new(162, 159, 192, last));
        ips.push(Ipv4Addr::new(162, 159, 193, last));
        ips.push(Ipv4Addr::new(188, 114, 96, last));
        ips.push(Ipv4Addr::new(188, 114, 97, last));
    }
    ips.shuffle(&mut rng);

    let mut ports: Vec<u16> = WARP_PORTS.to_vec();
    if ports.len() > 6 {
        // Rotate priority ports per slot so parallel workers spread across 4500/1701/500/2408/1018
        let rot = slot_idx % 5;
        ports[..5].rotate_left(rot);
        ports[5..].shuffle(&mut rng);
    }

    let mut out = Vec::with_capacity(limit);
    let mut seen = HashSet::new();
    for i in 0..limit {
        let ip = ips[i % ips.len()];
        let port = ports[i % ports.len()];
        let sa = SocketAddr::V4(SocketAddrV4::new(ip, port));
        if seen.insert(sa) {
            out.push(sa);
        }
    }
    out
}

fn stamp_reserved(pkt: &mut [u8], reserved: [u8; 3]) {
    if pkt.len() >= 4 && matches!(pkt[0], 1..=4) {
        pkt[1] = reserved[0];
        pkt[2] = reserved[1];
        pkt[3] = reserved[2];
    }
}

async fn send_handshake_junk(sock: &UdpSocket, count_range: std::ops::RangeInclusive<usize>) {
    let count: usize = rand::thread_rng().gen_range(count_range);
    for _ in 0..count {
        let junk = {
            let mut rng = rand::thread_rng();
            let len = rng.gen_range(24..=112);
            let mut buf = vec![0u8; len];
            rng.fill(&mut buf[..]);
            buf[0] = rng.gen_range(0x10..=0xFE);
            buf
        };
        let _ = sock.send(&junk).await;
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

async fn probe_warp_endpoint(
    account: &WarpAccount,
    endpoint: SocketAddr,
    timeout: Duration,
) -> Option<(UdpSocket, Box<Tunn>)> {
    let sock = bind_and_connect_protected_udp(endpoint).await?;

    let mut tunn = Tunn::new(
        StaticSecret::from(account.private_key),
        PublicKey::from(account.peer_public_key),
        None,
        Some(25),
        rand::thread_rng().gen::<u32>() & 0x00FF_FFFF,
        None,
    )
    .ok()?;

    let mut init_buf = vec![0u8; 256];
    let init_len = match tunn.format_handshake_initiation(&mut init_buf, true) {
        TunnResult::WriteToNetwork(pkt) => {
            stamp_reserved(pkt, account.reserved);
            pkt.len()
        }
        _ => return None,
    };

    send_handshake_junk(&sock, 3..=5).await;
    if sock.send(&init_buf[..init_len]).await.is_err() {
        return None;
    }

    let mut recv_buf = vec![0u8; 2048];
    let mut dec_buf = vec![0u8; 2048];
    let mut handshake_ok = false;
    let deadline = tokio::time::Instant::now() + timeout;

    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, sock.recv(&mut recv_buf)).await {
            Ok(Ok(n)) if n >= 4 => {
                let pkt = &mut recv_buf[..n];
                let msg_type = pkt[0];
                if matches!(msg_type, 1..=4) {
                    pkt[1] = 0;
                    pkt[2] = 0;
                    pkt[3] = 0;
                }
                match tunn.decapsulate(None, pkt, &mut dec_buf) {
                    TunnResult::WriteToNetwork(resp) => {
                        stamp_reserved(resp, account.reserved);
                        let _ = sock.send(resp).await;
                        if msg_type == 2 {
                            handshake_ok = true;
                            break;
                        }
                    }
                    TunnResult::Done if msg_type == 2 => {
                        handshake_ok = true;
                        break;
                    }
                    _ => {}
                }
            }
            _ => break,
        }
    }

    if !handshake_ok {
        return None;
    }

    let dns_query: [u8; 32] = [
        0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, b'w', b'w',
        b'w', 0x06, b'g', b'o', b'o', b'g', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01,
        0x00, 0x01,
    ];
    let ip_probe = crate::tun_router::build_ipv4_udp_packet(
        account.ipv4,
        54321,
        Ipv4Addr::new(1, 1, 1, 1),
        53,
        &dns_query,
    );
    let mut padded_probe = Vec::with_capacity(256);
    pad_ipv4_for_wg(&ip_probe, &mut padded_probe);
    let mut wg_out = vec![0u8; 512];
    if let TunnResult::WriteToNetwork(wg_pkt) = tunn.encapsulate(&padded_probe, &mut wg_out) {
        stamp_reserved(wg_pkt, account.reserved);
        if sock.send(wg_pkt).await.is_err() {
            return None;
        }
    } else {
        return None;
    }

    let data_deadline = tokio::time::Instant::now() + Duration::from_millis(1000);
    while tokio::time::Instant::now() < data_deadline {
        let rem = data_deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, sock.recv(&mut recv_buf)).await {
            Ok(Ok(n)) if n >= 4 => {
                let pkt = &mut recv_buf[..n];
                if matches!(pkt[0], 1..=4) {
                    pkt[1] = 0;
                    pkt[2] = 0;
                    pkt[3] = 0;
                }
                if let TunnResult::WriteToTunnelV4(_, _) = tunn.decapsulate(None, pkt, &mut dec_buf)
                {
                    return Some((sock, Box::new(tunn)));
                }
            }
            _ => break,
        }
    }
    None
}

/* ==================== Virtual smoltcp Device for WARP ==================== */

struct VirtualWarpDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualWarpDevice {
    fn new() -> Self {
        Self {
            rx_queue: VecDeque::with_capacity(256),
            tx_queue: VecDeque::with_capacity(256),
        }
    }
}

struct WarpRxToken(Vec<u8>);
impl RxToken for WarpRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct WarpTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for WarpTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for VirtualWarpDevice {
    type RxToken<'a> = WarpRxToken where Self: 'a;
    type TxToken<'a> = WarpTxToken<'a> where Self: 'a;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((WarpRxToken(pkt), WarpTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(WarpTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = WARP_MTU;
        caps
    }
}

/// Strictly matches ONLY YouTube domains (never Discord, Telegram, Russian sites, or general traffic).
#[cfg_attr(not(unix), allow(dead_code))]
pub fn is_youtube_domain(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() {
        return false;
    }
    matches!(
        d.as_str(),
        "youtube.com"
            | "m.youtube.com"
            | "www.youtube.com"
            | "youtu.be"
            | "googlevideo.com"
            | "youtubei.googleapis.com"
            | "jnn-pa.googleapis.com"
            | "ytimg.com"
            | "ggpht.com"
            | "youtube-nocookie.com"
    ) || d.ends_with(".youtube.com")
        || d.ends_with(".googlevideo.com")
        || d.ends_with(".ytimg.com")
        || d.ends_with(".ggpht.com")
        || d.ends_with(".youtube-nocookie.com")
}

/// Matches Discord client, API, gateway, and media domains (TCP only; voice UDP is not tunneled).
pub fn is_discord_domain(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() {
        return false;
    }
    matches!(
        d.as_str(),
        "discord.com"
            | "discord.gg"
            | "discordapp.com"
            | "discordapp.net"
            | "discord.media"
            | "discord.co"
            | "discord.new"
            | "discordstatus.com"
            | "gateway.discord.gg"
    ) || d.ends_with(".discord.com")
        || d.ends_with(".discord.gg")
        || d.ends_with(".discordapp.com")
        || d.ends_with(".discordapp.net")
        || d.ends_with(".discord.media")
        || d.ends_with(".discordstatus.com")
}

/// Validates a wire-format DNS response against its originating query:
/// - matching Transaction ID
/// - QR=1 (response), Opcode=0 (standard query), TC=0 (not truncated)
/// - RCODE is NOERROR (0) or NXDOMAIN (3)
/// - QDCOUNT >= 1 and first Question section (QNAME case-insensitively, QTYPE, QCLASS) matches
#[cfg_attr(not(unix), allow(dead_code))]
fn validate_dns_wire_response(query: &[u8], resp: &[u8]) -> bool {
    if query.len() < 12 || resp.len() < 12 {
        return false;
    }
    if query[0..2] != resp[0..2] {
        return false;
    }
    let flags_hi = resp[2];
    let flags_lo = resp[3];
    let qr = (flags_hi & 0x80) != 0;
    let opcode = (flags_hi >> 3) & 0x0F;
    let tc = (flags_hi & 0x02) != 0;
    let rcode = flags_lo & 0x0F;
    if !qr || opcode != 0 || tc || (rcode != 0 && rcode != 3) {
        return false;
    }
    let q_qdcount = u16::from_be_bytes([query[4], query[5]]);
    let r_qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    if q_qdcount == 0 || r_qdcount == 0 {
        return false;
    }
    let Some(q_end) = dns_question_end(query, 12) else {
        return false;
    };
    let Some(r_end) = dns_question_end(resp, 12) else {
        return false;
    };
    if q_end != r_end {
        return false;
    }
    let q_qname = &query[12..q_end - 4];
    let r_qname = &resp[12..r_end - 4];
    if !q_qname.eq_ignore_ascii_case(r_qname) {
        return false;
    }
    query[q_end - 4..q_end] == resp[r_end - 4..r_end]
}

#[cfg_attr(not(unix), allow(dead_code))]
fn dns_question_end(pkt: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    loop {
        let &len = pkt.get(pos)?;
        if len == 0 {
            pos += 1;
            break;
        }
        // Reject compression pointers or reserved bits in Question section
        if (len & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + len as usize)?;
        if pos > pkt.len() {
            return None;
        }
    }
    let end = pos.checked_add(4)?;
    if end > pkt.len() {
        return None;
    }
    Some(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wg_inner_padding_boringtun_roundtrip() {
        let sk_a = StaticSecret::random_from_rng(OsRng);
        let pk_a = PublicKey::from(&sk_a);
        let sk_b = StaticSecret::random_from_rng(OsRng);
        let pk_b = PublicKey::from(&sk_b);

        let mut tunn_a = Tunn::new(sk_a, pk_b, None, None, 1, None).unwrap();
        let mut tunn_b = Tunn::new(sk_b, pk_a, None, None, 2, None).unwrap();

        let mut buf1 = vec![0u8; 2048];
        let mut buf2 = vec![0u8; 2048];

        let init = match tunn_a.format_handshake_initiation(&mut buf1, false) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            _ => panic!("expected handshake init"),
        };
        let resp = match tunn_b.decapsulate(None, &init, &mut buf2) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            _ => panic!("expected handshake resp"),
        };
        let ka = match tunn_a.decapsulate(None, &resp, &mut buf1) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            _ => panic!("expected keepalive"),
        };
        let _ = tunn_b.decapsulate(None, &ka, &mut buf2);

        let orig_ip = crate::tun_router::build_ipv4_udp_packet(
            Ipv4Addr::new(172, 16, 0, 2),
            12345,
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            b"hello-warp-padding",
        );
        let mut padded = Vec::new();
        pad_ipv4_for_wg(&orig_ip, &mut padded);
        assert!(padded.len() >= orig_ip.len() + 16);
        assert!(padded.len() <= WARP_MTU);

        let wire = match tunn_a.encapsulate(&padded, &mut buf1) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            _ => panic!("expected transport data"),
        };
        match tunn_b.decapsulate(None, &wire, &mut buf2) {
            TunnResult::WriteToTunnelV4(recovered, _) => {
                assert_eq!(recovered, orig_ip.as_slice());
            }
            _ => panic!("expected WriteToTunnelV4"),
        }
    }

    #[test]
    fn test_masque_worker_count_for_network() {
        assert_eq!(masque_worker_count_for_network("cell_25002"), 2);
        assert_eq!(masque_worker_count_for_network("cell_25001"), 2);
        assert_eq!(masque_worker_count_for_network("wifi_zelenaya"), 3);
        assert_eq!(masque_worker_count_for_network("default"), 3);
    }

    #[test]
    fn test_extract_tcp_tx_seg_key() {
        let build_tcp = |flags: u8, payload: &[u8]| -> Vec<u8> {
            let total = (20 + 20 + payload.len()) as u16;
            let mut pkt = vec![0u8; total as usize];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total.to_be_bytes());
            pkt[9] = 6;
            pkt[12..16].copy_from_slice(&[172, 16, 0, 2]);
            pkt[16..20].copy_from_slice(&[173, 194, 6, 138]);
            pkt[20..22].copy_from_slice(&45001u16.to_be_bytes());
            pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
            pkt[24..28].copy_from_slice(&0x01020304u32.to_be_bytes());
            pkt[32] = 0x50;
            pkt[33] = flags;
            pkt[40..].copy_from_slice(payload);
            pkt
        };

        // Pure ACK -> None
        assert_eq!(extract_tcp_tx_seg_key(&build_tcp(0x10, &[])), None);
        // RST -> None
        assert_eq!(extract_tcp_tx_seg_key(&build_tcp(0x14, b"err")), None);
        // SYN and FIN must NEVER be deduplicated so handshake/teardown retransmits always pass
        assert_eq!(extract_tcp_tx_seg_key(&build_tcp(0x02, &[])), None);
        assert_eq!(extract_tcp_tx_seg_key(&build_tcp(0x11, &[])), None);
        assert_eq!(extract_tcp_tx_seg_key(&build_tcp(0x11, b"fin")), None);
        // DATA (PSH+ACK) -> Some
        let data = extract_tcp_tx_seg_key(&build_tcp(0x18, b"hello")).expect("data key");
        assert_eq!(data.src_port, 45001);
        assert_eq!(data.dst_port, 443);
        assert_eq!(data.seq, 0x01020304);
        assert_eq!(data.payload_len, 5);
    }

    #[test]
    fn test_masque_tx_dedup_window_allows_retransmits() {
        let cell_win = masque_tx_dedup_window(true);
        let wifi_win = masque_tx_dedup_window(false);
        assert_eq!(cell_win, Duration::from_millis(1500));
        assert_eq!(wifi_win, Duration::from_millis(80));
        assert!(cell_win <= Duration::from_secs(2));
        assert!(wifi_win < Duration::from_millis(150));
    }

    #[test]
    fn test_evaluate_masque_worker_throttle_cell_only() {
        // Wi-Fi is never marked throttled by the CELL detector
        assert!(!evaluate_masque_worker_throttle(
            false,
            true,
            true,
            Duration::from_secs(15),
            50_000,
            250_000,
            3,
        ));

        // Healthy CELL worker streaming > 15 KB/s (300 KB in 12s) -> not throttled
        assert!(!evaluate_masque_worker_throttle(
            true,
            true,
            true,
            Duration::from_secs(12),
            300_000,
            25_000,
            0,
        ));

        // Case A: TX-inflated crawling CELL tunnel (60 KB RX vs 200 KB TX in 12s) -> throttled
        assert!(evaluate_masque_worker_throttle(
            true,
            true,
            false,
            Duration::from_secs(12),
            60_000,
            200_000,
            0,
        ));

        // Case B: repeated zero_rx_resets while crawling (< 15 KB/s) -> throttled
        assert!(evaluate_masque_worker_throttle(
            true,
            true,
            false,
            Duration::from_secs(12),
            100_000,
            15_000,
            2,
        ));

        // Case C: active media stream crawling under 10 KB/s -> throttled
        assert!(evaluate_masque_worker_throttle(
            true,
            true,
            true,
            Duration::from_secs(12),
            80_000,
            20_000,
            0,
        ));

        // Throttled outcome always invalidates SNI cache even after long uptime / >200KB RX
        assert!(should_invalidate_masque_sni_cache(&LoopOutcome {
            stalled: true,
            rx_bytes: 300_000,
            useful_rx_bytes: 250_000,
            tx_bytes: 500_000,
            uptime: Duration::from_secs(90),
            reason: "throttled",
            replacement_handle: None,
        }));
    }

    #[test]
    fn test_worker_selection_balances_media_streams_wifi_and_cell() {
        let make_slot = |id: &str, media: usize, total: usize, fails: u32| -> Arc<WorkerSlot> {
            let s = Arc::new(WorkerSlot::new(id.to_string(), WorkerKind::MasqueH2));
            s.active_media_streams.store(media, Ordering::Relaxed);
            s.active_streams.store(total, Ordering::Relaxed);
            s.recent_failures.store(fails, Ordering::Relaxed);
            s
        };

        // Wi-Fi: worker with 0 media streams (even with 3 idle non-media streams) must be preferred
        // over a worker already carrying 1 heavy media stream.
        let mut wifi_workers = vec![
            make_slot("masque-h2-0", 1, 1, 0),
            make_slot("masque-h2-1", 0, 3, 0),
            make_slot("masque-h2-2", 1, 2, 0),
        ];
        sort_warp_workers_for_request(&mut wifi_workers, false, true, 0);
        assert_eq!(wifi_workers[0].id, "masque-h2-1");

        // Cell: 1st media stream prefers masque-h2-0 when both have 0 media streams
        let mut cell_idle = vec![
            make_slot("masque-h2-0", 0, 0, 0),
            make_slot("masque-h2-1", 0, 1, 0),
        ];
        sort_warp_workers_for_request(&mut cell_idle, true, true, 0);
        assert_eq!(cell_idle[0].id, "masque-h2-0");

        // Cell: 2nd concurrent media stream spills to masque-h2-1 when h2-0 already has 1 media stream
        let mut cell_busy_0 = vec![
            make_slot("masque-h2-0", 1, 1, 0),
            make_slot("masque-h2-1", 0, 2, 0),
        ];
        sort_warp_workers_for_request(&mut cell_busy_0, true, true, 0);
        assert_eq!(cell_busy_0[0].id, "masque-h2-1");

        // Cell: API (non-media) stream still prefers masque-h2-1
        let mut cell_api = vec![
            make_slot("masque-h2-0", 1, 1, 0),
            make_slot("masque-h2-1", 0, 1, 0),
        ];
        sort_warp_workers_for_request(&mut cell_api, true, false, 0);
        assert_eq!(cell_api[0].id, "masque-h2-1");
    }

    #[test]
    fn test_ipv4_useful_rx_payload_len() {
        let build_tcp = |flags: u8, payload: &[u8]| -> Vec<u8> {
            let total = (20 + 20 + payload.len()) as u16;
            let mut pkt = vec![0u8; total as usize];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total.to_be_bytes());
            pkt[9] = 6;
            pkt[32] = 0x50;
            pkt[33] = flags;
            pkt[40..].copy_from_slice(payload);
            pkt
        };

        // Pure ACK, SYN-ACK, FIN-ACK, and RST (even with bytes) are NOT useful payload
        assert_eq!(ipv4_useful_rx_payload_len(&build_tcp(0x10, &[])), 0);
        assert_eq!(ipv4_useful_rx_payload_len(&build_tcp(0x12, &[])), 0);
        assert_eq!(ipv4_useful_rx_payload_len(&build_tcp(0x11, &[])), 0);
        assert_eq!(ipv4_useful_rx_payload_len(&build_tcp(0x14, b"rst")), 0);
        // TCP data segment returns exact payload length
        assert_eq!(ipv4_useful_rx_payload_len(&build_tcp(0x18, b"ServerHello")), 11);

        // UDP payload returns exact payload length
        let udp = crate::tun_router::build_ipv4_udp_packet(
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            Ipv4Addr::new(172, 16, 0, 2),
            54322,
            b"dns-reply",
        );
        assert_eq!(ipv4_useful_rx_payload_len(&udp), 9);
    }

    #[test]
    fn test_evaluate_masque_worker_health_and_sni_invalidation() {
        // Healthy when useful RX is recent
        assert_eq!(
            evaluate_masque_worker_health(
                true,
                20,
                Duration::from_secs(2),
                Duration::from_secs(1),
                0,
                0,
                false,
            ),
            MasqueHealthDecision::Healthy
        );

        // Actively delivering worker (useful RX < 4s ago) is NOT killed by 3 dead-GGC 0B resets
        assert_eq!(
            evaluate_masque_worker_health(
                true,
                4,
                Duration::from_secs(2),
                Duration::from_secs(1),
                0,
                3,
                true,
            ),
            MasqueHealthDecision::Healthy
        );

        // Zombie worker receiving only 0B resets without recent useful RX triggers rotation
        assert_eq!(
            evaluate_masque_worker_health(
                true,
                4,
                Duration::from_secs(5),
                Duration::from_secs(1),
                0,
                3,
                false,
            ),
            MasqueHealthDecision::Rotate("zero_rx_resets")
        );

        // Hard cap: 6 consecutive 0B resets always rotate
        assert_eq!(
            evaluate_masque_worker_health(
                true,
                4,
                Duration::from_secs(1),
                Duration::from_secs(1),
                0,
                6,
                true,
            ),
            MasqueHealthDecision::Rotate("zero_rx_resets")
        );

        // Mid-stream stall respects Wi-Fi (10s) vs Cellular (12s) grace
        assert_eq!(
            evaluate_masque_worker_health(
                true,
                12,
                Duration::from_secs(11),
                Duration::from_secs(1),
                0,
                0,
                false,
            ),
            MasqueHealthDecision::Rotate("mid_stream_stall")
        );
        assert_eq!(
            evaluate_masque_worker_health(
                true,
                12,
                Duration::from_secs(11),
                Duration::from_secs(1),
                0,
                0,
                true,
            ),
            MasqueHealthDecision::Healthy
        );
        assert_eq!(
            evaluate_masque_worker_health(
                true,
                12,
                Duration::from_secs(12),
                Duration::from_secs(1),
                0,
                0,
                true,
            ),
            MasqueHealthDecision::Rotate("mid_stream_stall")
        );

        // Connect timeouts threshold (requires >=4s without useful RX, or hard cap 6)
        assert_eq!(
            evaluate_masque_worker_health(
                false,
                0,
                Duration::from_secs(5),
                Duration::from_secs(1),
                4,
                0,
                true,
            ),
            MasqueHealthDecision::Rotate("connect_timeouts")
        );
        assert_eq!(
            evaluate_masque_worker_health(
                true,
                2,
                Duration::from_secs(1),
                Duration::from_secs(1),
                4,
                0,
                true,
            ),
            MasqueHealthDecision::Healthy
        );
        assert_eq!(
            evaluate_masque_worker_health(
                true,
                2,
                Duration::from_secs(1),
                Duration::from_secs(1),
                6,
                0,
                true,
            ),
            MasqueHealthDecision::Rotate("connect_timeouts")
        );

        // SNI cache invalidation: zombie/low-payload stalls invalidate sni_ok
        assert!(should_invalidate_masque_sni_cache(&LoopOutcome {
            stalled: true,
            rx_bytes: 50_000,
            useful_rx_bytes: 40_000,
            tx_bytes: 100_000,
            uptime: Duration::from_secs(60),
            reason: "zero_rx_resets",
            replacement_handle: None,
        }));
        assert!(should_invalidate_masque_sni_cache(&LoopOutcome {
            stalled: true,
            rx_bytes: 90_000,
            useful_rx_bytes: 75_000,
            tx_bytes: 60_000,
            uptime: Duration::from_secs(60),
            reason: "mid_stream_stall",
            replacement_handle: None,
        }));
        // Short-lived worker (<45s) invalidates SNI even when rx > 128KB
        assert!(should_invalidate_masque_sni_cache(&LoopOutcome {
            stalled: true,
            rx_bytes: 300_000,
            useful_rx_bytes: 250_000,
            tx_bytes: 90_000,
            uptime: Duration::from_secs(28),
            reason: "mid_stream_stall",
            replacement_handle: None,
        }));
        // High-throughput long-lived worker that later drops keeps cached SNI (only rotates endpoint)
        assert!(!should_invalidate_masque_sni_cache(&LoopOutcome {
            stalled: true,
            rx_bytes: 2_500_000,
            useful_rx_bytes: 2_300_000,
            tx_bytes: 150_000,
            uptime: Duration::from_secs(120),
            reason: "mid_stream_stall",
            replacement_handle: None,
        }));
    }

    #[test]
    fn test_select_masque_candidate_endpoints_avoids_ip_collisions() {
        let mut in_use = HashSet::new();
        in_use.insert(Ipv4Addr::new(162, 159, 198, 2));
        in_use.insert(Ipv4Addr::new(162, 159, 198, 3));

        let ordered = select_masque_candidate_endpoints(0, 0, &in_use);
        assert_eq!(ordered.len(), MASQUE_H2_ENDPOINTS.len());
        // First 3 candidates must avoid already-used edge IPs (.2 and .3)
        for &(ip, _) in ordered.iter().take(3) {
            assert!(!in_use.contains(&ip), "expected unused IP first, got {ip}");
        }
        // Used IPs are still kept as fallback at the tail
        assert!(ordered.iter().any(|&(ip, _)| ip == Ipv4Addr::new(162, 159, 198, 2)));
        assert!(ordered.iter().any(|&(ip, _)| ip == Ipv4Addr::new(162, 159, 198, 3)));
    }

    #[test]
    fn test_network_unreachable_detection_and_backoff() {
        assert!(is_network_unreachable_error(
            "MASQUE connect 162.159.198.4:443: Network is unreachable (os error 101)"
        ));
        assert!(is_network_unreachable_error("No route to host (os error 113)"));
        assert!(!is_network_unreachable_error("MASQUE CONNECT response timeout"));

        assert_eq!(network_unreachable_backoff_ms(0), 700);
        assert_eq!(network_unreachable_backoff_ms(1), 1400);
        assert_eq!(network_unreachable_backoff_ms(2), 2500);
        assert_eq!(network_unreachable_backoff_ms(3), 3000);
        assert_eq!(network_unreachable_backoff_ms(10), 3000);
    }

    #[test]
    fn test_is_retryable_warp_connect_err() {
        assert!(is_retryable_warp_connect_err(
            "masque-h2-0: WARP tunnel rotated"
        ));
        assert!(is_retryable_warp_connect_err("masque-h2-1: connect canceled"));
        assert!(is_retryable_warp_connect_err("WARP pool has no ready workers"));
        assert!(is_retryable_warp_connect_err(
            "masque-h2-0: WARP TCP connect failed"
        ));
        assert!(!is_retryable_warp_connect_err(
            "masque-h2-0: TCP handshake timeout"
        ));
    }

    #[test]
    fn test_save_and_load_masque_profile_per_network() {
        let tmp_dir = std::env::temp_dir().join("starkbypass_masque_profile_test");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let db = Database::open(&tmp_dir.join("test.db")).expect("db open");

        let now = 1_800_000_000u64;
        save_masque_profile(
            &db,
            "cell_25002",
            "vk.com",
            "tls_record",
            (Ipv4Addr::new(162, 159, 198, 4), 443),
            now,
        );

        // Fresh profile loads as verified with edge_ep
        let loaded = load_masque_profile(&db, "cell_25002", now + 3600).expect("loaded");
        assert_eq!(loaded.sni, "vk.com");
        assert_eq!(loaded.mode, "tls_record");
        assert_eq!(loaded.edge_ep, Some((Ipv4Addr::new(162, 159, 198, 4), 443)));
        assert!(loaded.verified);

        // Expired timestamp (>6h) keeps saved SNI/mode/edge_ep but requires re-verification
        let stale = load_masque_profile(&db, "cell_25002", now + MASQUE_VERIFIED_TTL_SECS + 1)
            .expect("stale");
        assert_eq!(stale.sni, "vk.com");
        assert!(!stale.verified);

        // Another network_key is isolated
        assert!(load_masque_profile(&db, "wifi_friend", now).is_none());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_masque_liveness_probe_only_when_active_tx_without_rx() {
        // Idle worker -> NEVER sends probe (zero battery/traffic)
        assert!(!should_send_masque_liveness_probe(
            false,
            false,
            10,
            Duration::from_secs(10),
            Duration::from_secs(1),
            None,
        ));
        // Draining worker -> no probe
        assert!(!should_send_masque_liveness_probe(
            true,
            true,
            10,
            Duration::from_secs(10),
            Duration::from_secs(1),
            None,
        ));
        // Active TX with no useful RX for 5s -> triggers single probe
        assert!(should_send_masque_liveness_probe(
            true,
            false,
            6,
            Duration::from_secs(5),
            Duration::from_secs(1),
            None,
        ));
        // Rate-limited within 6s of previous probe
        assert!(!should_send_masque_liveness_probe(
            true,
            false,
            8,
            Duration::from_secs(7),
            Duration::from_secs(1),
            Some(Duration::from_secs(3)),
        ));
        // Probe packet is valid IPv4/UDP with non-zero useful payload
        let pkt = build_masque_liveness_probe_pkt(Ipv4Addr::new(172, 16, 0, 2));
        assert_eq!(ipv4_useful_rx_payload_len(&pkt), 32);
    }

    #[test]
    fn test_masque_edge_reservation_atomic_spread_and_drop_release() {
        let active_ips = Arc::new(Mutex::new(HashMap::new()));
        let seq = AtomicU64::new(1);
        let saved_ep = Some((Ipv4Addr::new(162, 159, 198, 5), 443));
        let empty_tried = HashSet::new();

        // 3 workers start simultaneously with the same saved_ep (.5) -> must get 3 distinct IPs
        let ((ep0, _), guard0) =
            reserve_next_masque_endpoint(&active_ips, &seq, 0, 0, saved_ep, &empty_tried, false)
                .expect("worker 0 reservation");
        let ((ep1, _), guard1) =
            reserve_next_masque_endpoint(&active_ips, &seq, 1, 0, saved_ep, &empty_tried, false)
                .expect("worker 1 reservation");
        let ((ep2, _), guard2) =
            reserve_next_masque_endpoint(&active_ips, &seq, 2, 0, saved_ep, &empty_tried, false)
                .expect("worker 2 reservation");

        assert_eq!(ep0, Ipv4Addr::new(162, 159, 198, 5));
        assert_ne!(ep1, ep0);
        assert_ne!(ep2, ep0);
        assert_ne!(ep2, ep1);
        assert_eq!(guard0.ip, ep0);
        assert_eq!(guard1.ip, ep1);
        assert_eq!(guard2.ip, ep2);
        assert_eq!(active_ips.lock().unwrap().len(), 3);

        // Dropping guard0 (connect error / abort / loop exit) immediately releases .5
        drop(guard0);
        assert_eq!(active_ips.lock().unwrap().len(), 2);
        assert!(!active_ips.lock().unwrap().values().any(|&ip| ip == ep0));

        // Next reservation can immediately reclaim saved_ep (.5)
        let ((ep3, _), guard3) =
            reserve_next_masque_endpoint(&active_ips, &seq, 0, 0, saved_ep, &empty_tried, false)
                .expect("reclaim reservation");
        assert_eq!(ep3, Ipv4Addr::new(162, 159, 198, 5));

        drop(guard1);
        drop(guard2);
        drop(guard3);
        assert!(active_ips.lock().unwrap().is_empty());
    }

    #[test]
    fn test_idle_rx_closed_preserves_sni_cache() {
        // Idle worker closed on network switch (tx=0, rx_closed) must NOT invalidate sni_ok
        assert!(!should_invalidate_masque_sni_cache(&LoopOutcome {
            stalled: true,
            rx_bytes: 0,
            useful_rx_bytes: 0,
            tx_bytes: 0,
            uptime: Duration::from_secs(50),
            reason: "rx_closed",
            replacement_handle: None,
        }));
        // Active worker that sent TX and closed with 0 RX still invalidates sni_ok
        assert!(should_invalidate_masque_sni_cache(&LoopOutcome {
            stalled: true,
            rx_bytes: 0,
            useful_rx_bytes: 0,
            tx_bytes: 1500,
            uptime: Duration::from_secs(10),
            reason: "rx_closed",
            replacement_handle: None,
        }));
    }

    #[test]
    fn test_masque_reserve_endpoints_strictly_separate_from_primary() {
        let active_ips = Arc::new(Mutex::new(HashMap::new()));
        let seq = AtomicU64::new(1);
        let empty_tried = HashSet::new();

        // Primary reservation returns 162.159.198.x
        let ((prim_ip, _), _prim_guard) =
            reserve_next_masque_endpoint(&active_ips, &seq, 0, 0, None, &empty_tried, false)
                .expect("primary");
        assert_eq!(prim_ip.octets()[0..3], [162, 159, 198]);

        // Reserve reservation returns adjacent 162.159.197.x or 162.159.199.x
        let ((res_ip, _), _res_guard) =
            reserve_next_masque_endpoint(&active_ips, &seq, 0, 0, None, &empty_tried, true)
                .expect("reserve");
        assert!(
            res_ip.octets()[0..3] == [162, 159, 197] || res_ip.octets()[0..3] == [162, 159, 199],
            "expected reserve subnet, got {res_ip}"
        );
    }

    #[test]
    fn test_discord_domain_routing_by_flag() {
        assert!(is_discord_domain("discord.com"));
        assert!(is_discord_domain("gateway.discord.gg"));
        assert!(is_discord_domain("cdn.discordapp.com"));
        assert!(is_discord_domain("media.discordapp.net"));
        assert!(is_discord_domain("images-ext-1.discord.media"));
        assert!(!is_discord_domain("example.com"));
        assert!(!is_discord_domain("notdiscord.com"));

        let tmp_dir = std::env::temp_dir().join("starkbypass_discord_flag_test");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let db = Arc::new(Database::open(&tmp_dir.join("test.db")).expect("db open"));
        let doh = Arc::new(DohResolver::new("https://1.1.1.1/dns-query".to_string()));
        let mgr = WarpManager::new(db.clone(), doh.clone(), true);

        // Default is false: YouTube routed, Discord NOT routed
        assert!(!mgr.is_discord_enabled());
        assert!(mgr.should_route_domain_via_warp("www.youtube.com"));
        assert!(!mgr.should_route_domain_via_warp("discord.com"));
        assert!(!mgr.should_route_domain_via_warp("gateway.discord.gg"));

        // Enable Discord via MASQUE H2 -> persisted and routed
        mgr.set_discord_enabled(true);
        assert!(mgr.is_discord_enabled());
        assert!(mgr.status_for_network("cell_25002").discord_enabled);
        assert!(mgr.should_route_domain_via_warp("discord.com"));
        assert!(mgr.should_route_domain_via_warp("gateway.discord.gg"));
        assert!(!mgr.should_route_domain_via_warp("web.telegram.org"));

        // Reloading manager from DB preserves the flag
        let mgr2 = WarpManager::new(db, doh, true);
        assert!(mgr2.is_discord_enabled());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_warp_profile_override_resolution() {
        let tmp_dir = std::env::temp_dir().join("starkbypass_profile_test");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let db = Arc::new(Database::open(&tmp_dir.join("test.db")).expect("db open"));
        let doh = Arc::new(DohResolver::new("https://1.1.1.1/dns-query".to_string()));
        let mgr = Arc::new(WarpManager::new(db, doh, true));

        // Auto follows network_key
        assert!(mgr.effective_is_cellular("cell_25002"));
        assert!(!mgr.effective_is_cellular("wifi_home"));

        // Manual CELL forces cellular profile even on Wi-Fi
        mgr.set_profile_override("cell").expect("set cell");
        assert!(mgr.effective_is_cellular("wifi_home"));
        assert!(mgr.effective_is_cellular("cell_25002"));
        assert_eq!(mgr.status_for_network("wifi_home").active_profile, "cell");

        // Manual WI-FI forces wifi profile even on cellular
        mgr.set_profile_override("wifi").expect("set wifi");
        assert!(!mgr.effective_is_cellular("cell_25002"));
        assert!(!mgr.effective_is_cellular("wifi_home"));
        assert_eq!(mgr.status_for_network("cell_25002").active_profile, "wifi");

        // Back to auto
        mgr.set_profile_override("auto").expect("set auto");
        assert!(mgr.effective_is_cellular("cell_25002"));
        assert!(!mgr.effective_is_cellular("wifi_home"));
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_decode_chunked_body_multibyte_utf8_across_chunks() {
        // Split 2-byte Cyrillic 'П' (0xD0 0x9F) across two HTTP chunks -> must not panic
        let word = "Проверка".as_bytes();
        let mut chunked = Vec::new();
        chunked.extend_from_slice(b"1\r\n");
        chunked.push(word[0]);
        chunked.extend_from_slice(b"\r\n");
        chunked.extend_from_slice(format!("{:x}\r\n", word.len() - 1).as_bytes());
        chunked.extend_from_slice(&word[1..]);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");

        let decoded = decode_chunked_body(&chunked);
        assert_eq!(decoded, word);
    }

    #[test]
    fn test_start_async_outside_tokio_runtime_does_not_panic() {
        let tmp_dir = std::env::temp_dir().join("starkbypass_no_rt_test");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let db = Arc::new(Database::open(&tmp_dir.join("test.db")).expect("db open"));
        let doh = Arc::new(DohResolver::new("https://1.1.1.1/dns-query".to_string()));
        let mgr = Arc::new(WarpManager::new(db, doh, true));

        // Without active Tokio runtime handle -> returns cleanly instead of panicking
        mgr.start_async("cell_25002".to_string());
        assert!(!mgr.running.load(Ordering::SeqCst));

        // With registered external Tokio runtime -> spawns workers cleanly from non-Tokio thread
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test rt");
        mgr.set_runtime_handle(Some(rt.handle().clone()));
        mgr.start_async("cell_25002".to_string());
        assert!(mgr.running.load(Ordering::SeqCst));
        assert_eq!(mgr.status_for_network("cell_25002").h2_total, 2);

        mgr.set_profile_override("wifi").expect("switch wifi");
        assert_eq!(mgr.status_for_network("cell_25002").h2_total, 3);

        mgr.stop();
        mgr.set_runtime_handle(None);
        drop(rt);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_bad_sni_cooldown_prioritizes_fresh_snis() {
        let tmp_dir = std::env::temp_dir().join("starkbypass_bad_sni_test");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let db = Arc::new(Database::open(&tmp_dir.join("test.db")).expect("db open"));
        let doh = Arc::new(DohResolver::new("https://1.1.1.1/dns-query".to_string()));
        let mgr = WarpManager::new(db, doh, true);

        mgr.mark_masque_sni_bad("cell_25002", "vk.com");
        mgr.mark_masque_sni_bad("cell_25002", "ozon.ru");

        let input = vec![
            ("vk.com".to_string(), "direct".to_string(), false),
            ("ozon.ru".to_string(), "direct".to_string(), false),
            ("mail.ru".to_string(), "direct".to_string(), false),
        ];
        let ordered = mgr.order_masque_snis_with_cooldown("cell_25002", input.clone(), Instant::now());
        assert_eq!(ordered[0].0, "mail.ru");
        assert_eq!(ordered[1].0, "vk.com");
        assert_eq!(ordered[2].0, "ozon.ru");

        // Isolated per network_key: wifi_home is unaffected
        let wifi_ordered = mgr.order_masque_snis_with_cooldown("wifi_home", input, Instant::now());
        assert_eq!(wifi_ordered[0].0, "vk.com");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_validate_dns_wire_response() {
        // Minimal A query for example.com (TXID = 0x1234)
        let query: Vec<u8> = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01,
        ];
        // Valid NOERROR response with matching TXID and question
        let mut valid_resp = query.clone();
        valid_resp[2] = 0x81; // QR=1, RD=1
        valid_resp[3] = 0x80; // RA=1, RCODE=0
        assert!(validate_dns_wire_response(&query, &valid_resp));

        // Wrong TXID
        let mut bad_txid = valid_resp.clone();
        bad_txid[0] = 0x99;
        assert!(!validate_dns_wire_response(&query, &bad_txid));

        // QR=0 (not a response)
        let mut not_resp = valid_resp.clone();
        not_resp[2] = 0x01;
        assert!(!validate_dns_wire_response(&query, &not_resp));

        // SERVFAIL (RCODE=2)
        let mut servfail = valid_resp.clone();
        servfail[3] = 0x82;
        assert!(!validate_dns_wire_response(&query, &servfail));

        // Mismatched question name
        let mut bad_q = valid_resp.clone();
        bad_q[13] = b'x';
        assert!(!validate_dns_wire_response(&query, &bad_q));
    }

    #[test]
    fn test_ipv4_useful_tcp_rx_ignores_dns_liveness_udp_probe() {
        let udp_probe_reply = crate::tun_router::build_ipv4_udp_packet(
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            Ipv4Addr::new(172, 16, 0, 2),
            54323,
            b"dns-liveness-reply",
        );
        // General L4 helper sees UDP payload, but TCP-only helper must ignore it (0)
        assert_eq!(ipv4_useful_rx_payload_len(&udp_probe_reply), 18);
        assert_eq!(ipv4_useful_tcp_rx_payload_len(&udp_probe_reply), 0);

        // Real TCP payload segment is still counted
        let payload = b"TLS-ServerHello";
        let total = (20 + 20 + payload.len()) as u16;
        let mut tcp = vec![0u8; total as usize];
        tcp[0] = 0x45;
        tcp[2..4].copy_from_slice(&total.to_be_bytes());
        tcp[9] = 6;
        tcp[32] = 0x50;
        tcp[33] = 0x18; // PSH+ACK
        tcp[40..].copy_from_slice(payload);
        assert_eq!(ipv4_useful_tcp_rx_payload_len(&tcp), payload.len());
    }

    #[test]
    fn test_tx_without_rx_detector_clock_injected_and_udp_probe_immune() {
        let t0 = Instant::now();
        let mut det = TxWithoutRxDetector::new(
            t0,
            MASQUE_TX_WITHOUT_RX_WINDOW,
            MASQUE_TX_WITHOUT_RX_MIN_BYTES,
        );

        // Idle worker never triggers even if time passes
        assert!(det.observe(t0 + Duration::from_secs(10), false, 0, 0).is_none());

        // Active sessions start at t=10s; UDP 1.1.1.1:53 liveness replies arrive,
        // so useful_tcp_rx stays 0 while TX grows to 12 KB over 5s.
        let t_start = t0 + Duration::from_secs(10);
        assert!(det.observe(t_start + Duration::from_secs(2), true, 6_000, 0).is_none());
        assert!(det.observe(t_start + Duration::from_secs(4), true, 10_000, 0).is_none());
        let trig = det
            .observe(t_start + Duration::from_secs(5), true, 12_000, 0)
            .expect("must trigger tx_without_rx at 5s when TX >= 8KB and TCP RX == 0");
        assert_eq!(trig.elapsed, Duration::from_secs(5));
        assert_eq!(trig.tx_delta, 12_000);

        // Real TCP RX resets the window; low TX (< 8KB) over 5s does not trigger
        let t_ok = t_start + Duration::from_secs(6);
        assert!(det.observe(t_ok, true, 12_000, 360_000).is_none());
        assert!(det.observe(t_ok + Duration::from_secs(5), true, 16_000, 360_000).is_none());

        // After window slides at t_ok+5s (tx=16_000, rx=360_000), a mid-stream stall
        // (+9KB TX with 0 new TCP RX over 5s) triggers cleanly
        let mid_trig = det
            .observe(t_ok + Duration::from_secs(10), true, 25_000, 360_000)
            .expect("must detect mid-stream stall after previous 360KB RX");
        assert_eq!(mid_trig.tx_delta, 9_000);
    }

    #[test]
    fn test_fast_rotation_backoff_and_sni_invalidation_for_tx_without_rx() {
        assert_eq!(fast_rotation_backoff_ms(0), 0);
        assert_eq!(fast_rotation_backoff_ms(1), 0);
        assert_eq!(fast_rotation_backoff_ms(2), 500);
        assert_eq!(fast_rotation_backoff_ms(3), 1_000);
        assert_eq!(fast_rotation_backoff_ms(4), 2_000);
        assert_eq!(fast_rotation_backoff_ms(5), 4_000);
        assert_eq!(fast_rotation_backoff_ms(6), 8_000);
        assert_eq!(fast_rotation_backoff_ms(20), 8_000);

        assert!(should_invalidate_masque_sni_cache(&LoopOutcome {
            stalled: true,
            rx_bytes: 4_024,
            useful_rx_bytes: 0,
            tx_bytes: 50_571,
            uptime: Duration::from_secs(6),
            reason: "tx_without_rx",
            replacement_handle: None,
        }));
    }

    #[test]
    fn test_masque_combo_memory_rewards_high_rx_and_uptime_and_explores() {
        let t0: u64 = 1_700_000_000;
        let mut mem = MasqueComboMemory::new();
        let ep_a = (Ipv4Addr::new(162, 159, 198, 2), 443);
        let ep_b = (Ipv4Addr::new(162, 159, 198, 3), 443);
        let eps = [ep_a, ep_b];

        // Tiny RX with benign reason must NOT reward
        assert!(mem
            .record_outcome("cell_mf", ep_a, "ozon.ru", 2_048, 5, "rx_closed", t0)
            .is_none());
        // apple.com carried 7.8 MB for 60s -> highest score
        assert!(mem
            .record_outcome("cell_mf", ep_b, "apple.com", 7_800_000, 60, "rx_closed", t0)
            .is_some());
        // google.com carried 1.2 MB for 28s -> good, but lower than apple.com
        assert!(mem
            .record_outcome("cell_mf", ep_a, "google.com", 1_200_000, 28, "rx_closed", t0)
            .is_some());
        // ozon.ru throttled / verify_stalled -> penalized
        assert!(mem
            .record_outcome("cell_mf", ep_a, "ozon.ru", 0, 12, "throttled", t0)
            .is_some());
        assert!(mem
            .record_outcome("cell_mf", ep_b, "ozon.ru", 0, 3, "verify_stalled", t0)
            .is_some());

        let cands = vec![
            ("ozon.ru".to_string(), "direct".to_string(), false),
            ("vk.com".to_string(), "direct".to_string(), false),
            ("google.com".to_string(), "direct".to_string(), false),
            ("apple.com".to_string(), "direct".to_string(), false),
        ];
        // Exploitation roll (>= 20): strict score order apple.com > google.com > vk.com (0) > ozon.ru (<0)
        let exploit =
            mem.best_sni_order_with_exploration("cell_mf", cands.clone(), &eps, t0 + 5, 50);
        assert_eq!(exploit[0].0, "apple.com");
        assert_eq!(exploit[1].0, "google.com");
        assert_eq!(exploit[2].0, "vk.com");
        assert_eq!(exploit[3].0, "ozon.ru");
        assert_eq!(
            mem.best_endpoint_for_sni("cell_mf", "apple.com", &eps, &HashSet::new(), t0),
            Some(ep_b)
        );

        // Exploration roll (< 20): promotes runner-up ("google.com") to slot 0 so we don't stick to one SNI
        let explore = mem.best_sni_order_with_exploration("cell_mf", cands, &eps, t0 + 5, 5);
        assert_eq!(explore[0].0, "google.com");
        assert_eq!(explore[1].0, "apple.com");
    }

    #[test]
    fn test_masque_combo_memory_penalty_decays_over_time() {
        let t0: u64 = 1_700_000_000;
        let mut mem = MasqueComboMemory::new();
        let ep = (Ipv4Addr::new(162, 159, 198, 2), 443);
        mem.record_outcome("wifi_rtk", ep, "ozon.ru", 0, 5, "tx_without_rx", t0);

        let stats = mem
            .by_network
            .get("wifi_rtk")
            .and_then(|b| {
                b.get(&MasqueComboKey {
                    endpoint: ep,
                    sni: "ozon.ru".to_string(),
                })
            })
            .expect("combo entry exists");
        assert_eq!(stats.effective_penalty(t0), MASQUE_COMBO_PENALTY_STEP);
        assert_eq!(stats.effective_penalty(t0 + 40), MASQUE_COMBO_PENALTY_STEP - 40);
        assert!(compute_combo_score(stats, t0) < compute_combo_score(stats, t0 + 40));
        // After full decay window, penalty reaches 0 (not permanently banned)
        assert_eq!(stats.effective_penalty(t0 + 120), 0);
        assert_eq!(compute_combo_score(stats, t0 + 120), 0);
    }

    #[test]
    fn test_masque_combo_memory_never_stalls_when_all_pairs_penalized() {
        let t0: u64 = 1_700_000_000;
        let mut mem = MasqueComboMemory::new();
        let ep_a = (Ipv4Addr::new(162, 159, 198, 2), 443);
        let ep_b = (Ipv4Addr::new(162, 159, 198, 3), 443);
        let eps = [ep_a, ep_b];

        // Penalize ALL pairs: "ozon.ru" twice (200), "vk.com" once (100)
        mem.record_outcome("wifi_rtk", ep_a, "ozon.ru", 0, 5, "zero_rx_resets", t0);
        mem.record_outcome("wifi_rtk", ep_a, "ozon.ru", 0, 5, "tx_without_rx", t0 + 1);
        mem.record_outcome("wifi_rtk", ep_b, "ozon.ru", 0, 5, "throttled", t0 + 2);
        mem.record_outcome("wifi_rtk", ep_b, "ozon.ru", 0, 5, "verify_stalled", t0 + 3);
        mem.record_outcome("wifi_rtk", ep_a, "vk.com", 0, 5, "zero_rx_resets", t0);
        mem.record_outcome("wifi_rtk", ep_b, "vk.com", 0, 5, "zero_rx_resets", t0 + 5);

        let cands = vec![
            ("ozon.ru".to_string(), "direct".to_string(), false),
            ("vk.com".to_string(), "direct".to_string(), false),
        ];
        let ordered = mem.best_sni_order_with_exploration("wifi_rtk", cands, &eps, t0 + 10, 50);
        assert_eq!(ordered.len(), 2);
        assert_eq!(ordered[0].0, "vk.com");
        assert_eq!(
            mem.best_endpoint_for_sni("wifi_rtk", "vk.com", &eps, &HashSet::new(), t0 + 10),
            Some(ep_a)
        );
    }

    #[test]
    fn test_masque_combo_memory_db_persistence_and_write_throttling() {
        let t0: u64 = 1_700_000_000;
        let db = Database::open_in_memory().expect("in-memory db");
        let ep = (Ipv4Addr::new(162, 159, 198, 4), 443);

        let mut mem = MasqueComboMemory::new();
        // 1st update emits record for DB persistence
        let rec1 = mem
            .record_outcome("cell_mf", ep, "apple.com", 5_000_000, 45, "rx_closed", t0)
            .expect("first write persists");
        db.upsert_masque_combo_stat(&rec1, MASQUE_COMBO_MAX_ENTRIES_PER_NET)
            .expect("upsert rec1");

        // 2nd update within 10s throttle window is NOT written to DB
        assert!(mem
            .record_outcome("cell_mf", ep, "apple.com", 6_000_000, 50, "rx_closed", t0 + 3)
            .is_none());

        // 3rd update after >= 10s persists updated best_rx_bytes
        let rec2 = mem
            .record_outcome("cell_mf", ep, "apple.com", 7_800_000, 60, "rx_closed", t0 + 15)
            .expect("write after throttle persists");
        db.upsert_masque_combo_stat(&rec2, MASQUE_COMBO_MAX_ENTRIES_PER_NET)
            .expect("upsert rec2");

        // Reload into a brand-new MasqueComboMemory instance
        let loaded_rows = db
            .load_masque_combo_stats("cell_mf", MASQUE_COMBO_MAX_ENTRIES_PER_NET)
            .expect("load rows");
        let mut mem2 = MasqueComboMemory::new();
        mem2.load_network_records("cell_mf", loaded_rows);
        let reloaded = mem2
            .by_network
            .get("cell_mf")
            .and_then(|b| {
                b.get(&MasqueComboKey {
                    endpoint: ep,
                    sni: "apple.com".to_string(),
                })
            })
            .expect("reloaded entry");
        assert_eq!(reloaded.best_rx_bytes, 7_800_000);
        assert_eq!(reloaded.best_uptime_secs, 60);
        assert_eq!(reloaded.good_rx_count, 3);
    }

    #[test]
    fn test_warp_telemetry_summary_formatting_zero_and_populated() {
        let empty = WarpTelemetrySummary {
            dead_tx_without_rx: 0,
            dead_zero_rx_resets: 0,
            ttfb_sum_ms: 0,
            ttfb_samples: 0,
            local_dpi_fallbacks: 0,
            yt_fallback_gate_active: false,
            active_combos: Vec::new(),
        };
        assert_eq!(empty.avg_ttfb_ms(), None);
        assert_eq!(
            empty.format_line("warp"),
            "WARP Telemetry: dead_workers=0 (tx_without_rx=0, zero_rx_resets=0), avg_ttfb=none, local_dpi_fallbacks=0, yt_route=warp (gate=inactive), active_combos=[none]"
        );

        let populated = WarpTelemetrySummary {
            dead_tx_without_rx: 2,
            dead_zero_rx_resets: 1,
            ttfb_sum_ms: 1_260,
            ttfb_samples: 3,
            local_dpi_fallbacks: 7,
            yt_fallback_gate_active: true,
            active_combos: vec![
                "H2:162.159.198.2:443[apple.com](direct)".to_string(),
                "H2:162.159.198.3:443[vk.com](direct)".to_string(),
            ],
        };
        assert_eq!(populated.avg_ttfb_ms(), Some(420));
        assert_eq!(
            populated.format_line("local_dpi"),
            "WARP Telemetry: dead_workers=3 (tx_without_rx=2, zero_rx_resets=1), avg_ttfb=420ms, local_dpi_fallbacks=7, yt_route=local_dpi (gate=active), active_combos=[H2:162.159.198.2:443[apple.com](direct), H2:162.159.198.3:443[vk.com](direct)]"
        );
    }

    #[test]
    fn test_masque_combo_memory_enforces_entry_and_network_caps() {
        let t0: u64 = 1_700_000_000;
        let mut mem = MasqueComboMemory::new();

        // Insert more than MASQUE_COMBO_MAX_ENTRIES_PER_NET (64) entries in one network
        for i in 0..(MASQUE_COMBO_MAX_ENTRIES_PER_NET + 20) {
            let ep = (Ipv4Addr::new(162, 159, 198, (i % 250) as u8), 443);
            let sni = format!("sni-{i}.example");
            mem.record_outcome("wifi_cap", ep, &sni, 0, 5, "tx_without_rx", t0 + i as u64);
        }
        assert!(
            mem.by_network
                .get("wifi_cap")
                .map(|b| b.len())
                .unwrap_or(0)
                <= MASQUE_COMBO_MAX_ENTRIES_PER_NET
        );

        // Insert more than MASQUE_COMBO_MAX_NETWORKS (16) distinct networks
        for n in 0..(MASQUE_COMBO_MAX_NETWORKS + 8) {
            let net = format!("net_{n}");
            mem.record_outcome(
                &net,
                (Ipv4Addr::new(162, 159, 198, 2), 443),
                "ozon.ru",
                0,
                5,
                "zero_rx_resets",
                t0 + 100 + n as u64,
            );
        }
        assert!(mem.by_network.len() <= MASQUE_COMBO_MAX_NETWORKS);
    }

    #[test]
    fn test_rx_closed_lifetime_tracker_derives_threshold_from_data() {
        let mut tracker = RxClosedLifetimeTracker::new();

        // Fewer than 3 samples -> no proactive rotation
        tracker.record_rx_closed("cell_mf", Duration::from_secs(28));
        tracker.record_rx_closed("cell_mf", Duration::from_secs(27));
        assert_eq!(tracker.proactive_rotate_threshold("cell_mf"), None);

        // 3rd clustered sample around 28s -> derived threshold = 28 - 5 = 23s (not hardcoded)
        tracker.record_rx_closed("cell_mf", Duration::from_secs(29));
        assert_eq!(
            tracker.proactive_rotate_threshold("cell_mf"),
            Some(Duration::from_secs(23))
        );

        // Another network with ~60s ISP limit derives 55s dynamically
        tracker.record_rx_closed("wifi_other", Duration::from_secs(59));
        tracker.record_rx_closed("wifi_other", Duration::from_secs(60));
        tracker.record_rx_closed("wifi_other", Duration::from_secs(61));
        assert_eq!(
            tracker.proactive_rotate_threshold("wifi_other"),
            Some(Duration::from_secs(55))
        );

        // High scatter (random disconnects) must NOT trigger proactive rotation
        tracker.record_rx_closed("wifi_noisy", Duration::from_secs(12));
        tracker.record_rx_closed("wifi_noisy", Duration::from_secs(45));
        tracker.record_rx_closed("wifi_noisy", Duration::from_secs(180));
        assert_eq!(tracker.proactive_rotate_threshold("wifi_noisy"), None);
    }

    #[test]
    fn test_proactive_rotation_concurrency_limit_and_backoff() {
        let th = Some(Duration::from_secs(23));
        let backoff = Duration::from_secs(8);

        // Below threshold -> false
        assert!(!should_trigger_proactive_rotation(
            Duration::from_secs(20),
            th,
            true,
            0,
            None,
            backoff
        ));
        // No other healthy sibling -> false (never drop pool to 0)
        assert!(!should_trigger_proactive_rotation(
            Duration::from_secs(24),
            th,
            false,
            0,
            None,
            backoff
        ));
        // Another proactive replacement already in flight -> false
        assert!(!should_trigger_proactive_rotation(
            Duration::from_secs(24),
            th,
            true,
            1,
            None,
            backoff
        ));
        // Within backoff cooldown -> false
        assert!(!should_trigger_proactive_rotation(
            Duration::from_secs(24),
            th,
            true,
            0,
            Some(Duration::from_secs(4)),
            backoff
        ));
        // All conditions met -> true
        assert!(should_trigger_proactive_rotation(
            Duration::from_secs(24),
            th,
            true,
            0,
            Some(Duration::from_secs(8)),
            backoff
        ));

        // RAII ProactiveSlotGuard enforces max_concurrent=1 and releases on drop
        let counter = Arc::new(AtomicUsize::new(0));
        let g1 = ProactiveSlotGuard::try_acquire(&counter, 1);
        assert!(g1.is_some());
        assert!(ProactiveSlotGuard::try_acquire(&counter, 1).is_none());
        drop(g1);
        assert_eq!(counter.load(Ordering::SeqCst), 0);
        assert!(ProactiveSlotGuard::try_acquire(&counter, 1).is_some());
    }
}
