use aes::cipher::{KeyIvInit, StreamCipher};
use base64::Engine;
use rand::RngCore;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{watch, Mutex as AsyncMutex};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::diagnostics;
use crate::doh_resolver::DohResolver;
use crate::jni_bridge;

type Aes256Ctr = ctr::Ctr64BE<aes::Aes256>;

const DEFAULT_PORT: u16 = 1443;
const PROTO_ABRIDGED: u32 = 0xEFEFEFEF;
const PROTO_INTERMEDIATE: u32 = 0xEEEEEEEE;
const PROTO_PADDED_INTERMEDIATE: u32 = 0xDDDDDDDD;

const OP_CONT: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

const MAX_WS_MESSAGE: usize = 16 * 1024 * 1024;
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const WS_CONTROL_TIMEOUT: Duration = Duration::from_secs(2);
const BRIDGE_READ_TIMEOUT: Duration = Duration::from_secs(120);
const BRIDGE_PING_INTERVAL: Duration = Duration::from_secs(30);
const WS_POOL_MAX_AGE: Duration = Duration::from_secs(110);
const WS_POOL_SIZE: usize = 2;

const CFPROXY_DOMAINS_URL: &str =
    "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt";

/// Encoded CF proxy domain pool (from Flowseal/tg-ws-proxy / amurcanov/tg-ws-proxy-android)
const CFPROXY_ENC: &[&str] = &[
    "virkgj.com",
    "vmmzovy.com",
    "mkuosckvso.com",
    "zaewayzmplad.com",
    "twdmbzcm.com",
    "awzwsldi.com",
    "clngqrflngqin.com",
    "tjacxbqtj.com",
    "bxaxtxmrw.com",
    "dmohrsgmohcrwb.com",
    "vwbmtmoi.com",
    "khgrre.com",
    "ulihssf.com",
    "tmhqsdqmfpmk.com",
    "xwuwoqbm.com",
    "orgcnunpj.com",
    "zhkuldz.com",
    "zypoljnslxa.com",
    "efabnxaowuzs.com",
    "zaftuzsftqdq.com",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TgProxyConfig {
    pub port: u16,
    pub secret: String,
    pub cf_proxy_enabled: bool,
    pub custom_cf_domain: String,
}

impl Default for TgProxyConfig {
    fn default() -> Self {
        Self {
            port: DEFAULT_PORT,
            secret: generate_random_secret(),
            cf_proxy_enabled: true,
            custom_cf_domain: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TgProxyStatus {
    pub running: bool,
    pub port: u16,
    pub secret: String,
    pub tg_link: String,
    pub cf_proxy_enabled: bool,
    pub custom_cf_domain: String,
    pub active_connections: u64,
    pub total_connections: u64,
    pub ws_connections: u64,
    pub cf_connections: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TgProxyTestResult {
    pub ok: bool,
    pub latency_ms: u64,
    pub mode: String,
    pub message: String,
}

pub fn generate_random_secret() -> String {
    let mut buf = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn build_tg_proxy_link(port: u16, secret: &str) -> String {
    format!("tg://proxy?server=127.0.0.1&port={port}&secret=dd{secret}")
}

// ---------------------------------------------------------------------------
// TLS Config (SoftChainCertVerifier + 100-session resumption cache for DC IPs / fronting)
// ---------------------------------------------------------------------------

/// Optional SPKI SHA-256 pins (lowercase 64-char hex) for Telegram WS / CF proxy endpoints.
/// Left empty by default (chain verification + TOFU in soft mode); obtain manually if needed.
const TG_WS_PINNED_SPKI_SHA256: &[&str] = &[];

fn ws_tls_config() -> Arc<ClientConfig> {
    static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let verifier = crate::tls_verify::SoftChainCertVerifier::new(
            "tg_proxy",
            TG_WS_PINNED_SPKI_SHA256,
        );
        let mut cfg = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        cfg.resumption = rustls::client::Resumption::in_memory_sessions(100);
        Arc::new(cfg)
    })
    .clone()
}

// ---------------------------------------------------------------------------
// Stats & Manager
// ---------------------------------------------------------------------------

struct TgProxyStats {
    active: AtomicU64,
    total: AtomicU64,
    ws_ok: AtomicU64,
    cf_ok: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
}

impl TgProxyStats {
    fn new() -> Self {
        Self {
            active: AtomicU64::new(0),
            total: AtomicU64::new(0),
            ws_ok: AtomicU64::new(0),
            cf_ok: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
        }
    }

    fn reset(&self) {
        self.active.store(0, Ordering::Relaxed);
        self.total.store(0, Ordering::Relaxed);
        self.ws_ok.store(0, Ordering::Relaxed);
        self.cf_ok.store(0, Ordering::Relaxed);
        self.bytes_up.store(0, Ordering::Relaxed);
        self.bytes_down.store(0, Ordering::Relaxed);
    }
}

struct CooldownState {
    direct_ip_fail_until: HashMap<String, Instant>,
    cf_429_until: HashMap<String, Instant>,
    cf_domains: Vec<String>,
    cf_best_by_dc: HashMap<i32, String>,
}

impl CooldownState {
    fn new() -> Self {
        Self {
            direct_ip_fail_until: HashMap::new(),
            cf_429_until: HashMap::new(),
            cf_domains: default_cfproxy_domains(),
            cf_best_by_dc: HashMap::new(),
        }
    }
}

struct PoolEntry {
    ws: RawWebSocket,
    created: Instant,
}

struct WsPool {
    slots: AsyncMutex<HashMap<(i32, bool), VecDeque<PoolEntry>>>,
}

impl WsPool {
    fn new() -> Self {
        Self {
            slots: AsyncMutex::new(HashMap::new()),
        }
    }

    async fn take(&self, dc: i32, is_media: bool) -> Option<RawWebSocket> {
        let mut map = self.slots.lock().await;
        let q = map.get_mut(&(dc, is_media))?;
        while let Some(entry) = q.pop_front() {
            if entry.created.elapsed() < WS_POOL_MAX_AGE && !entry.ws.is_closed() {
                return Some(entry.ws);
            }
            tokio::spawn(async move {
                entry.ws.close().await;
            });
        }
        None
    }

    async fn put(&self, dc: i32, is_media: bool, ws: RawWebSocket) {
        let mut map = self.slots.lock().await;
        let q = map.entry((dc, is_media)).or_default();
        if q.len() < WS_POOL_SIZE {
            q.push_back(PoolEntry {
                ws,
                created: Instant::now(),
            });
        } else {
            tokio::spawn(async move {
                ws.close().await;
            });
        }
    }

    async fn close_all(&self) {
        let mut map = self.slots.lock().await;
        for q in map.values_mut() {
            for e in q.drain(..) {
                tokio::spawn(async move {
                    e.ws.close().await;
                });
            }
        }
        map.clear();
    }
}

pub struct TgProxyManager {
    config: RwLock<TgProxyConfig>,
    running: AtomicBool,
    last_error: RwLock<Option<String>>,
    stats: Arc<TgProxyStats>,
    cooldown: Arc<RwLock<CooldownState>>,
    current_network_key: RwLock<String>,
    pool: Arc<WsPool>,
    shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
    gen_counter: AtomicU64,
    doh: Arc<DohResolver>,
}

impl TgProxyManager {
    pub fn new(config: TgProxyConfig, doh: Arc<DohResolver>) -> Self {
        Self {
            config: RwLock::new(config),
            running: AtomicBool::new(false),
            last_error: RwLock::new(None),
            stats: Arc::new(TgProxyStats::new()),
            cooldown: Arc::new(RwLock::new(CooldownState::new())),
            current_network_key: RwLock::new("default".to_string()),
            pool: Arc::new(WsPool::new()),
            shutdown_tx: Mutex::new(None),
            gen_counter: AtomicU64::new(0),
            doh,
        }
    }

    pub fn config(&self) -> TgProxyConfig {
        self.config.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn on_network_changed(&self, new_network_key: &str) {
        let norm = if new_network_key.is_empty() || new_network_key == "offline" {
            "default"
        } else {
            new_network_key
        };
        {
            let mut key_guard = self.current_network_key.write().unwrap_or_else(|e| e.into_inner());
            if key_guard.as_str() == norm {
                return;
            }
            *key_guard = norm.to_string();
        }
        let mut cd = self.cooldown.write().unwrap_or_else(|e| e.into_inner());
        let cleared_direct = cd.direct_ip_fail_until.len();
        cd.direct_ip_fail_until.clear();
        cd.cf_429_until.clear();
        if cleared_direct > 0 {
            diagnostics::record(
                "INFO",
                "tg_ws",
                format!("TG proxy network changed -> {norm}, cleared {cleared_direct} direct DC cooldown(s)"),
            );
        }
    }

    pub fn update_config(&self, cfg: TgProxyConfig) {
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = cfg;
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    pub fn status(&self) -> TgProxyStatus {
        let cfg = self.config.read().unwrap_or_else(|e| e.into_inner()).clone();
        TgProxyStatus {
            running: self.running.load(Ordering::SeqCst),
            port: cfg.port,
            tg_link: build_tg_proxy_link(cfg.port, &cfg.secret),
            secret: cfg.secret,
            cf_proxy_enabled: cfg.cf_proxy_enabled,
            custom_cf_domain: cfg.custom_cf_domain,
            active_connections: self.stats.active.load(Ordering::Relaxed),
            total_connections: self.stats.total.load(Ordering::Relaxed),
            ws_connections: self.stats.ws_ok.load(Ordering::Relaxed),
            cf_connections: self.stats.cf_ok.load(Ordering::Relaxed),
            bytes_up: self.stats.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.stats.bytes_down.load(Ordering::Relaxed),
            last_error: self.last_error.read().unwrap_or_else(|e| e.into_inner()).clone(),
        }
    }

    pub fn start(self: &Arc<Self>) -> Result<(), String> {
        self.stop();

        let cfg = self.config();
        if cfg.port == 0 {
            return Err("Некорректный порт Telegram WS-прокси".to_string());
        }
        let secret_bytes = hex::decode(&cfg.secret)
            .ok()
            .filter(|b| b.len() == 16)
            .ok_or_else(|| "Некорректный 32-символьный hex-секрет MTProto".to_string())?;

        let my_gen = self.gen_counter.fetch_add(1, Ordering::SeqCst) + 1;
        *self.last_error.write().unwrap_or_else(|e| e.into_inner()) = None;
        self.stats.reset();
        {
            let mut cd = self.cooldown.write().unwrap_or_else(|e| e.into_inner());
            cd.direct_ip_fail_until.clear();
            cd.cf_429_until.clear();
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        *self.shutdown_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(shutdown_tx);

        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
        let mgr = self.clone();

        std::thread::Builder::new()
            .name("stark-tg-ws-proxy".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                {
                    Ok(r) => r,
                    Err(e) => {
                        let msg = format!("TG WS runtime err: {e}");
                        *mgr.last_error.write().unwrap_or_else(|e| e.into_inner()) = Some(msg.clone());
                        let _ = ready_tx.send(Err(msg));
                        return;
                    }
                };

                rt.block_on(async move {
                    let bind_addr = format!("127.0.0.1:{}", cfg.port);
                    let mut bind_res = TcpListener::bind(&bind_addr).await;
                    if let Err(ref e) = bind_res {
                        if e.kind() == std::io::ErrorKind::AddrInUse {
                            for _ in 0..10 {
                                tokio::time::sleep(Duration::from_millis(25)).await;
                                bind_res = TcpListener::bind(&bind_addr).await;
                                if bind_res.is_ok() {
                                    break;
                                }
                            }
                        }
                    }
                    let listener = match bind_res {
                        Ok(l) => l,
                        Err(e) => {
                            let msg = format!("Не удалось занять {bind_addr}: {e}");
                            diagnostics::record("ERROR", "tg_ws", &msg);
                            if mgr.gen_counter.load(Ordering::SeqCst) == my_gen {
                                *mgr.last_error.write().unwrap_or_else(|e| e.into_inner()) = Some(msg.clone());
                                mgr.running.store(false, Ordering::SeqCst);
                                jni_bridge::emit_status_event();
                            }
                            let _ = ready_tx.send(Err(msg));
                            return;
                        }
                    };

                    if *shutdown_rx.borrow() || mgr.gen_counter.load(Ordering::SeqCst) != my_gen {
                        drop(listener);
                        let _ = ready_tx.send(Err("TG WS Proxy остановлен во время запуска".to_string()));
                        return;
                    }

                    mgr.running.store(true, Ordering::SeqCst);
                    diagnostics::record(
                        "INFO",
                        "tg_ws",
                        format!(
                            "TG WS Proxy запущен на {bind_addr} (CF fallback={})",
                            cfg.cf_proxy_enabled
                        ),
                    );
                    jni_bridge::emit_status_event();
                    let _ = ready_tx.send(Ok(()));

                    // Refresh CF domains in background if enabled
                    if cfg.cf_proxy_enabled {
                        let cd = mgr.cooldown.clone();
                        tokio::spawn(async move {
                            refresh_cf_domains_bg(cd).await;
                        });
                    }

                    // Warm up pool for DC2 & DC4
                    let warm_mgr = mgr.clone();
                    tokio::spawn(async move {
                        warm_mgr.warmup_pool().await;
                    });

                    // Periodic status push when active
                    let mut stats_shutdown = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let mut tick = tokio::time::interval(Duration::from_secs(2));
                        loop {
                            tokio::select! {
                                _ = tick.tick() => {
                                    jni_bridge::emit_status_event();
                                }
                                _ = stats_shutdown.changed() => {
                                    if *stats_shutdown.borrow() {
                                        break;
                                    }
                                }
                            }
                        }
                    });

                    let mut rx = shutdown_rx;
                    loop {
                        tokio::select! {
                            _ = rx.changed() => {
                                if *rx.borrow() {
                                    break;
                                }
                            }
                            accept = listener.accept() => {
                                match accept {
                                    Ok((stream, _)) => {
                                        let m = mgr.clone();
                                        let sec = secret_bytes.clone();
                                        let conn_rx = rx.clone();
                                        tokio::spawn(async move {
                                            handle_mtproto_client(m, stream, sec, conn_rx).await;
                                        });
                                    }
                                    Err(_) => continue,
                                }
                            }
                        }
                    }

                    drop(listener);
                    mgr.pool.close_all().await;

                    if mgr.gen_counter.load(Ordering::SeqCst) == my_gen {
                        mgr.running.store(false, Ordering::SeqCst);
                        jni_bridge::emit_status_event();
                    }
                    diagnostics::record("INFO", "tg_ws", "TG WS Proxy остановлен");
                });
            })
            .map_err(|e| format!("Не удалось создать поток TG WS Proxy: {e}"))?;

        match ready_rx.recv_timeout(Duration::from_secs(4)) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e),
            Err(_) => Err("Таймаут запуска TG WS Proxy".to_string()),
        }
    }

    pub fn stop(&self) {
        self.gen_counter.fetch_add(1, Ordering::SeqCst);
        if let Some(tx) = self.shutdown_tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = tx.send(true);
        }
        self.running.store(false, Ordering::SeqCst);
    }

    async fn warmup_pool(self: &Arc<Self>) {
        let cfg = self.config();
        for dc in [2, 4] {
            if !self.is_running() {
                break;
            }
            if let Some((ws, _via_cf)) = self.acquire_upstream_ws(dc, false, false, &cfg).await {
                self.pool.put(dc, false, ws).await;
            }
        }
    }

    /// Acquires a ready WebSocket connection to Telegram DC:
    /// 1. Direct WSS to `149.154.167.220:443` (with Host `kws{dc}.web.telegram.org`) unless IP is on cooldown
    /// 2. Cloudflare Proxy fallback (`kws{dc}.{cf_domain}/apiws`) when ISP blocks `149.154.0.0/16`
    async fn acquire_upstream_ws(
        &self,
        dc: i32,
        is_media: bool,
        is_test: bool,
        cfg: &TgProxyConfig,
    ) -> Option<(RawWebSocket, bool)> {
        let ws_path = if is_test { "/apiws_test" } else { "/apiws" };
        let eff_dc = if dc == 203 { 2 } else { dc };
        let direct_ip = default_dc_ws_ip(eff_dc);

        let direct_on_cooldown = self
            .cooldown
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .direct_ip_fail_until
            .get(direct_ip)
            .map(|&t| t > Instant::now())
            .unwrap_or(false);

        if !direct_on_cooldown {
            let domains = ws_domains(eff_dc, is_media);
            for dom in &domains {
                match ws_connect_tcp(direct_ip, dom, ws_path, Duration::from_secs(3), true).await {
                    Ok(ws) => {
                        diagnostics::record(
                            "INFO",
                            "tg_ws",
                            format!("DC{eff_dc} direct WSS OK via {direct_ip} ({dom})"),
                        );
                        return Some((ws, false));
                    }
                    Err(WsErr::Timeout) => {
                        // ISP blocks 149.154.0.0/16 by TCP timeout -> put on 10m cooldown immediately
                        self.cooldown
                            .write()
                            .unwrap_or_else(|e| e.into_inner())
                            .direct_ip_fail_until
                            .insert(direct_ip.to_string(), Instant::now() + Duration::from_secs(600));
                        diagnostics::record(
                            "WARN",
                            "tg_ws",
                            format!("DC{eff_dc} direct {direct_ip} timeout -> cooldown 10m, switching to CF"),
                        );
                        break;
                    }
                    Err(e) => {
                        diagnostics::record(
                            "WARN",
                            "tg_ws",
                            format!("DC{eff_dc} direct {direct_ip} ({dom}) err: {e}"),
                        );
                    }
                }
            }
        }

        if !cfg.cf_proxy_enabled || is_test {
            return None;
        }

        // Cloudflare Proxy fallback (works even when 149.154.0.0/16 & 91.108.0.0/16 are completely blocked)
        let candidates = self.ordered_cf_domains(eff_dc, &cfg.custom_cf_domain);
        for base in candidates.into_iter().take(6) {
            let host = format!("kws{eff_dc}.{base}");
            let dial_ip = self.resolve_cf_ip(&host).await;
            let target = dial_ip.as_deref().unwrap_or(&host);

            // Try plain WS (port 80) first as in tg-ws-proxy-android (faster, avoids TLS DPI), then WSS (443)
            for secure in [false, true] {
                match ws_connect_tcp(target, &host, ws_path, Duration::from_secs(4), secure).await {
                    Ok(ws) => {
                        self.cooldown
                            .write()
                            .unwrap_or_else(|e| e.into_inner())
                            .cf_best_by_dc
                            .insert(eff_dc, base.clone());
                        diagnostics::record(
                            "INFO",
                            "tg_ws",
                            format!(
                                "DC{eff_dc} CF {} OK via {host} ({target})",
                                if secure { "WSS" } else { "WS" }
                            ),
                        );
                        return Some((ws, true));
                    }
                    Err(WsErr::HttpStatus(429)) => {
                        self.cooldown
                            .write()
                            .unwrap_or_else(|e| e.into_inner())
                            .cf_429_until
                            .insert(base.clone(), Instant::now() + Duration::from_secs(90));
                        diagnostics::record("WARN", "tg_ws", format!("CF {base} -> 429 cooldown 90s"));
                        break;
                    }
                    Err(_) => continue,
                }
            }
        }

        None
    }

    fn ordered_cf_domains(&self, dc: i32, custom: &str) -> Vec<String> {
        let now = Instant::now();
        let cd = self.cooldown.read().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        let mut seen = HashSet::new();

        let custom_trimmed = custom.trim().to_ascii_lowercase();
        if !custom_trimmed.is_empty() && seen.insert(custom_trimmed.clone()) {
            out.push(custom_trimmed);
        }
        if let Some(best) = cd.cf_best_by_dc.get(&dc) {
            let cooled = cd
                .cf_429_until
                .get(best)
                .map(|&t| t > now)
                .unwrap_or(false);
            if !cooled && seen.insert(best.clone()) {
                out.push(best.clone());
            }
        }
        for d in &cd.cf_domains {
            let cooled = cd.cf_429_until.get(d).map(|&t| t > now).unwrap_or(false);
            if !cooled && seen.insert(d.clone()) {
                out.push(d.clone());
            }
        }
        out
    }

    async fn resolve_cf_ip(&self, host: &str) -> Option<String> {
        // Try DoH first (bypasses ISP DNS spoofing)
        let q = build_dns_a_query(host);
        if let Some(resp) = self.doh.resolve_wire(&q).await {
            if let Some(ip) = extract_first_a(&resp) {
                return Some(ip.to_string());
            }
        }
        // Fallback to system DNS
        if let Ok(Ok(mut addrs)) =
            tokio::time::timeout(Duration::from_secs(2), tokio::net::lookup_host((host, 443))).await
        {
            if let Some(SocketAddr::V4(v4)) = addrs.find(|a| a.is_ipv4()) {
                return Some(v4.ip().to_string());
            }
        }
        None
    }

    /// Runs a real end-to-end MTProto/WSS connectivity check against DC2.
    pub async fn run_self_test(&self) -> TgProxyTestResult {
        let started = Instant::now();
        let cfg = self.config();

        // If local proxy is running, verify local listener accepts TCP
        if self.is_running() {
            let local_addr = format!("127.0.0.1:{}", cfg.port);
            if let Err(e) =
                tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(&local_addr)).await
            {
                return TgProxyTestResult {
                    ok: false,
                    latency_ms: started.elapsed().as_millis() as u64,
                    mode: "local".to_string(),
                    message: format!("Локальный порт {} недоступен: {e}", cfg.port),
                };
            }
        }

        match self.acquire_upstream_ws(2, false, false, &cfg).await {
            Some((ws, via_cf)) => {
                let latency_ms = started.elapsed().as_millis() as u64;
                ws.close().await;
                let mode = if via_cf {
                    "Cloudflare WS".to_string()
                } else {
                    "Direct WSS".to_string()
                };
                TgProxyTestResult {
                    ok: true,
                    latency_ms,
                    mode: mode.clone(),
                    message: format!("Telegram DC2 доступен ({mode}, {latency_ms} мс)"),
                }
            }
            None => TgProxyTestResult {
                ok: false,
                latency_ms: started.elapsed().as_millis() as u64,
                mode: "none".to_string(),
                message: "Не удалось установить WSS-соединение с Telegram DC2".to_string(),
            },
        }
    }
}

fn default_dc_ws_ip(dc: i32) -> &'static str {
    match dc {
        1 | 3 => "149.154.175.50",
        2 | 4 => "149.154.167.220",
        5 => "149.154.171.5",
        _ => "149.154.167.220",
    }
}

fn ws_domains(dc: i32, is_media: bool) -> Vec<String> {
    if is_media {
        vec![
            format!("kws{dc}-1.web.telegram.org"),
            format!("kws{dc}.web.telegram.org"),
        ]
    } else {
        vec![
            format!("kws{dc}.web.telegram.org"),
            format!("kws{dc}-1.web.telegram.org"),
        ]
    }
}

// ---------------------------------------------------------------------------
// CF Proxy Domain Decoding & Background Refresh
// ---------------------------------------------------------------------------

fn decode_cf_domain(s: &str) -> String {
    if !s.ends_with(".com") {
        return s.to_string();
    }
    let p = &s[..s.len() - 4];
    let n = p.chars().filter(|c| c.is_ascii_alphabetic()).count() as i32;
    let mut result = Vec::with_capacity(p.len());
    for &c in p.as_bytes() {
        if c.is_ascii_lowercase() {
            let v = (((c - b'a') as i32 - n % 26 + 26) % 26) as u8 + b'a';
            result.push(v);
        } else if c.is_ascii_uppercase() {
            let v = (((c - b'A') as i32 - n % 26 + 26) % 26) as u8 + b'A';
            result.push(v);
        } else {
            result.push(c);
        }
    }
    let mut out = String::from_utf8_lossy(&result).to_string();
    out.push_str(".co.uk");
    out
}

fn default_cfproxy_domains() -> Vec<String> {
    CFPROXY_ENC
        .iter()
        .map(|s| decode_cf_domain(s).to_ascii_lowercase())
        .filter(|d| d.ends_with(".co.uk"))
        .collect()
}

async fn refresh_cf_domains_bg(cooldown: Arc<RwLock<CooldownState>>) {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .build()
    {
        Ok(c) => c,
        Err(_) => return,
    };
    let Ok(resp) = client.get(CFPROXY_DOMAINS_URL).send().await else {
        return;
    };
    if !resp.status().is_success() {
        return;
    }
    let Ok(text) = resp.text().await else {
        return;
    };
    let mut fetched = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let d = decode_cf_domain(trimmed).to_ascii_lowercase();
        if d.ends_with(".co.uk") && seen.insert(d.clone()) {
            fetched.push(d);
        }
    }
    if fetched.len() >= 3 {
        let mut cd = cooldown.write().unwrap_or_else(|e| e.into_inner());
        for existing in default_cfproxy_domains() {
            if seen.insert(existing.clone()) {
                fetched.push(existing);
            }
        }
        cd.cf_domains = fetched;
        diagnostics::record(
            "INFO",
            "tg_ws",
            format!("Обновлён пул CF-доменов: {} шт.", cd.cf_domains.len()),
        );
    }
}

// ---------------------------------------------------------------------------
// MTProto Client Handler + MsgSplitter
// ---------------------------------------------------------------------------

async fn handle_mtproto_client(
    mgr: Arc<TgProxyManager>,
    mut conn: TcpStream,
    secret_bytes: Vec<u8>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    mgr.stats.total.fetch_add(1, Ordering::Relaxed);
    mgr.stats.active.fetch_add(1, Ordering::Relaxed);
    struct ActiveGuard(Arc<TgProxyStats>);
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            self.0.active.fetch_sub(1, Ordering::Relaxed);
        }
    }
    let _active_guard = ActiveGuard(mgr.stats.clone());

    let _ = conn.set_nodelay(true);

    let mut handshake = [0u8; 64];
    match tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut handshake)).await {
        Ok(Ok(_)) => {}
        _ => return,
    }

    if handshake.starts_with(b"GET ")
        || handshake.starts_with(b"POST")
        || handshake.starts_with(b"HEAD")
    {
        let _ = conn
            .write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")
            .await;
        return;
    }

    // Decrypt client obfuscated2 handshake: key = SHA256(prekey + secret)
    let mut hash_dec = Sha256::new();
    hash_dec.update(&handshake[8..40]);
    hash_dec.update(&secret_bytes);
    let dec_key = hash_dec.finalize();
    let mut clt_dec = Aes256Ctr::new(dec_key.as_slice().into(), (&handshake[40..56]).into());

    let mut decrypted = handshake;
    clt_dec.apply_keystream(&mut decrypted);

    let proto = u32::from_le_bytes([decrypted[56], decrypted[57], decrypted[58], decrypted[59]]);
    if !matches!(
        proto,
        PROTO_ABRIDGED | PROTO_INTERMEDIATE | PROTO_PADDED_INTERMEDIATE
    ) {
        diagnostics::record("WARN", "tg_ws", "Отклонён handshake: неверный секрет или протокол");
        return;
    }

    let dc_raw = i16::from_le_bytes([decrypted[60], decrypted[61]]);
    let is_media = dc_raw < 0;
    let mut dc = (dc_raw as i32).abs();
    let is_test = dc >= 10000;
    if is_test {
        dc -= 10000;
    }
    if dc == 0 || dc > 1000 {
        return;
    }

    // Client encryptor (for downstream traffic back to Telegram app)
    let mut clt_enc_rev = [0u8; 48];
    for i in 0..48 {
        clt_enc_rev[i] = handshake[8 + 47 - i];
    }
    let mut hash_enc = Sha256::new();
    hash_enc.update(&clt_enc_rev[..32]);
    hash_enc.update(&secret_bytes);
    let enc_key = hash_enc.finalize();
    let mut clt_enc = Aes256Ctr::new(enc_key.as_slice().into(), (&clt_enc_rev[32..48]).into());

    // Generate fresh 64-byte relay_init for upstream Telegram server
    let mut relay_init = [0u8; 64];
    loop {
        rand::thread_rng().fill_bytes(&mut relay_init);
        if relay_init[0] == 0xEF {
            continue;
        }
        let first4 = &relay_init[..4];
        if first4 == b"HEAD"
            || first4 == b"POST"
            || first4 == b"GET "
            || first4 == b"OPTI"
            || first4 == [0xEE, 0xEE, 0xEE, 0xEE]
            || first4 == [0xDD, 0xDD, 0xDD, 0xDD]
            || first4 == [0x16, 0x03, 0x01, 0x02]
        {
            continue;
        }
        if relay_init[4..8] == [0, 0, 0, 0] {
            continue;
        }
        break;
    }

    let mut tg_dec_rev = [0u8; 48];
    for i in 0..48 {
        tg_dec_rev[i] = relay_init[8 + 47 - i];
    }
    let mut tg_enc = Aes256Ctr::new((&relay_init[8..40]).into(), (&relay_init[40..56]).into());
    let mut tg_dec = Aes256Ctr::new((&tg_dec_rev[..32]).into(), (&tg_dec_rev[32..48]).into());

    let dc_idx = if is_media { -dc } else { dc } as i16;
    let mut tail_plain = [0u8; 8];
    tail_plain[0..4].copy_from_slice(&proto.to_le_bytes());
    tail_plain[4..6].copy_from_slice(&dc_idx.to_le_bytes());
    rand::thread_rng().fill_bytes(&mut tail_plain[6..8]);

    let mut enc_full = relay_init;
    tg_enc.apply_keystream(&mut enc_full);
    for i in 0..8 {
        let ks = enc_full[56 + i] ^ relay_init[56 + i];
        relay_init[56 + i] = tail_plain[i] ^ ks;
    }

    let cfg = mgr.config();
    let eff_dc = if dc == 203 { 2 } else { dc };

    // Try pool first, then live connect
    let mut ws_opt = if !is_test {
        mgr.pool.take(eff_dc, is_media).await
    } else {
        None
    };
    let mut via_cf = false;

    if ws_opt.is_none() {
        if let Some((ws, cf)) = mgr.acquire_upstream_ws(dc, is_media, is_test, &cfg).await {
            ws_opt = Some(ws);
            via_cf = cf;
        }
    }

    let Some(mut ws) = ws_opt else {
        diagnostics::record("WARN", "tg_ws", format!("DC{dc} недоступен (WS и CF не ответили)"));
        return;
    };

    if ws.send_binary(&relay_init).await.is_err() {
        ws.close().await;
        // One retry on a fresh connection (in case pooled socket went stale)
        match mgr.acquire_upstream_ws(dc, is_media, is_test, &cfg).await {
            Some((fresh, cf)) => {
                via_cf = cf;
                if fresh.send_binary(&relay_init).await.is_err() {
                    fresh.close().await;
                    return;
                }
                ws = fresh;
            }
            None => return,
        }
    }

    if via_cf {
        mgr.stats.cf_ok.fetch_add(1, Ordering::Relaxed);
    } else {
        mgr.stats.ws_ok.fetch_add(1, Ordering::Relaxed);
    }

    let mut splitter = MsgSplitter::new(&relay_init, proto);
    let ws = Arc::new(ws);
    let (mut c_read, mut c_write) = conn.into_split();
    let last_activity = Arc::new(AsyncMutex::new(Instant::now()));
    let done_notify = Arc::new(tokio::sync::Notify::new());

    // Keepalive ping task (30s)
    let ws_ping = ws.clone();
    let la_ping = last_activity.clone();
    let dn_ping = done_notify.clone();
    let mut sh_ping = shutdown_rx.clone();
    let ping_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(BRIDGE_PING_INTERVAL);
        tick.tick().await;
        loop {
            tokio::select! {
                _ = sh_ping.changed() => if *sh_ping.borrow() { break; },
                _ = dn_ping.notified() => break,
                _ = tick.tick() => {
                    if la_ping.lock().await.elapsed() >= BRIDGE_PING_INTERVAL
                        && ws_ping.send_ping().await.is_err()
                    {
                        dn_ping.notify_waiters();
                        break;
                    }
                }
            }
        }
    });

    // Upstream: Telegram client -> WS
    let ws_up = ws.clone();
    let la_up = last_activity.clone();
    let dn_up = done_notify.clone();
    let stats_up = mgr.stats.clone();
    let mut sh_up = shutdown_rx.clone();
    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let n = tokio::select! {
                _ = sh_up.changed() => if *sh_up.borrow() { break; } else { continue; },
                _ = dn_up.notified() => break,
                r = tokio::time::timeout(BRIDGE_READ_TIMEOUT, c_read.read(&mut buf)) => {
                    match r {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(n)) => n,
                    }
                }
            };
            *la_up.lock().await = Instant::now();
            stats_up.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
            let chunk = &mut buf[..n];
            clt_dec.apply_keystream(chunk);
            tg_enc.apply_keystream(chunk);

            let parts = splitter.split(chunk);
            if !parts.is_empty() && ws_up.send_batch(&parts).await.is_err() {
                break;
            }
        }
        let tail = splitter.flush();
        if !tail.is_empty() {
            let _ = ws_up.send_batch(&tail).await;
        }
        dn_up.notify_waiters();
    });

    // Downstream: WS -> Telegram client
    let ws_down = ws.clone();
    let la_down = last_activity.clone();
    let dn_down = done_notify.clone();
    let stats_down = mgr.stats.clone();
    let down_task = tokio::spawn(async move {
        loop {
            let msg = tokio::select! {
                _ = shutdown_rx.changed() => if *shutdown_rx.borrow() { break; } else { continue; },
                _ = dn_down.notified() => break,
                r = ws_down.recv_with_timeout(BRIDGE_READ_TIMEOUT) => {
                    match r {
                        Ok(data) => data,
                        Err(_) => break,
                    }
                }
            };
            *la_down.lock().await = Instant::now();
            let mut data = msg;
            stats_down.bytes_down.fetch_add(data.len() as u64, Ordering::Relaxed);
            tg_dec.apply_keystream(&mut data);
            clt_enc.apply_keystream(&mut data);
            if c_write.write_all(&data).await.is_err() {
                break;
            }
        }
        dn_down.notify_waiters();
    });

    let _ = tokio::join!(up_task, down_task);
    ping_task.abort();
    ws.close().await;
}

struct MsgSplitter {
    stream: Aes256Ctr,
    is_abridged: bool,
    cipher_buf: Vec<u8>,
    plain_buf: Vec<u8>,
    disabled: bool,
}

impl MsgSplitter {
    fn new(relay_init: &[u8; 64], proto: u32) -> Self {
        let mut stream = Aes256Ctr::new((&relay_init[8..40]).into(), (&relay_init[40..56]).into());
        let mut skip = [0u8; 64];
        stream.apply_keystream(&mut skip);
        Self {
            stream,
            is_abridged: proto == PROTO_ABRIDGED,
            cipher_buf: Vec::new(),
            plain_buf: Vec::new(),
            disabled: false,
        }
    }

    fn split(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        if chunk.is_empty() {
            return Vec::new();
        }
        if self.disabled {
            return vec![chunk.to_vec()];
        }
        self.cipher_buf.extend_from_slice(chunk);
        let mut dec = chunk.to_vec();
        self.stream.apply_keystream(&mut dec);
        self.plain_buf.extend_from_slice(&dec);

        let mut parts = Vec::new();
        let mut off = 0usize;
        let len = self.cipher_buf.len();
        while off < len {
            let avail = len - off;
            let next = if self.is_abridged {
                self.next_abridged(off, avail)
            } else {
                self.next_intermediate(off, avail)
            };
            match next {
                None => break,
                Some(0) => {
                    parts.push(self.cipher_buf[off..].to_vec());
                    off = len;
                    self.disabled = true;
                    break;
                }
                Some(n) => {
                    parts.push(self.cipher_buf[off..off + n].to_vec());
                    off += n;
                }
            }
        }
        if off > 0 {
            self.cipher_buf.drain(..off);
            self.plain_buf.drain(..off);
        }
        parts
    }

    fn flush(&mut self) -> Vec<Vec<u8>> {
        if self.cipher_buf.is_empty() {
            return Vec::new();
        }
        let tail = std::mem::take(&mut self.cipher_buf);
        self.plain_buf.clear();
        vec![tail]
    }

    fn next_abridged(&self, off: usize, avail: usize) -> Option<usize> {
        let first = self.plain_buf[off];
        let (hdr, payload) = if first == 0x7F || first == 0xFF {
            if avail < 4 {
                return None;
            }
            let p = ((self.plain_buf[off + 1] as usize)
                | ((self.plain_buf[off + 2] as usize) << 8)
                | ((self.plain_buf[off + 3] as usize) << 16))
                * 4;
            (4, p)
        } else {
            (1, ((first & 0x7F) as usize) * 4)
        };
        if payload == 0 {
            return Some(0);
        }
        let total = hdr + payload;
        if avail < total {
            None
        } else {
            Some(total)
        }
    }

    fn next_intermediate(&self, off: usize, avail: usize) -> Option<usize> {
        if avail < 4 {
            return None;
        }
        let payload = (u32::from_le_bytes([
            self.plain_buf[off],
            self.plain_buf[off + 1],
            self.plain_buf[off + 2],
            self.plain_buf[off + 3],
        ]) & 0x7FFF_FFFF) as usize;
        if payload == 0 {
            return Some(0);
        }
        let total = 4 + payload;
        if avail < total {
            None
        } else {
            Some(total)
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal RawWebSocket (TLS & Plain, RFC 6455, protect_socket)
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum WsErr {
    Io(std::io::Error),
    HttpStatus(u16),
    Timeout,
    Other(String),
}

impl std::fmt::Display for WsErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WsErr::Io(e) => write!(f, "{e}"),
            WsErr::HttpStatus(c) => write!(f, "HTTP {c}"),
            WsErr::Timeout => write!(f, "timeout"),
            WsErr::Other(s) => write!(f, "{s}"),
        }
    }
}

impl From<std::io::Error> for WsErr {
    fn from(e: std::io::Error) -> Self {
        WsErr::Io(e)
    }
}

enum WsReader {
    Tls(BufReader<tokio::io::ReadHalf<TlsStream<TcpStream>>>),
    Plain(BufReader<tokio::io::ReadHalf<TcpStream>>),
}

enum WsWriter {
    Tls(tokio::io::WriteHalf<TlsStream<TcpStream>>),
    Plain(tokio::io::WriteHalf<TcpStream>),
}

struct RawWebSocket {
    reader: AsyncMutex<WsReader>,
    writer: AsyncMutex<WsWriter>,
    frag: AsyncMutex<Vec<u8>>,
    closed: AtomicBool,
}

impl RawWebSocket {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    async fn send_binary(&self, data: &[u8]) -> Result<(), WsErr> {
        if self.is_closed() {
            return Err(WsErr::Other("closed".into()));
        }
        let frame = build_ws_frame(OP_BINARY, data, true);
        self.write_raw(&frame, WS_WRITE_TIMEOUT).await
    }

    async fn send_batch(&self, parts: &[Vec<u8>]) -> Result<(), WsErr> {
        if self.is_closed() {
            return Err(WsErr::Other("closed".into()));
        }
        let mut w = self.writer.lock().await;
        for part in parts {
            let frame = build_ws_frame(OP_BINARY, part, true);
            match tokio::time::timeout(WS_WRITE_TIMEOUT, write_ws(&mut w, &frame)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    self.closed.store(true, Ordering::Relaxed);
                    return Err(WsErr::Io(e));
                }
                Err(_) => {
                    self.closed.store(true, Ordering::Relaxed);
                    return Err(WsErr::Timeout);
                }
            }
        }
        Ok(())
    }

    async fn send_ping(&self) -> Result<(), WsErr> {
        if self.is_closed() {
            return Err(WsErr::Other("closed".into()));
        }
        let frame = build_ws_frame(OP_PING, &[], true);
        self.write_raw(&frame, WS_CONTROL_TIMEOUT).await
    }

    async fn write_raw(&self, frame: &[u8], timeout: Duration) -> Result<(), WsErr> {
        let mut w = self.writer.lock().await;
        match tokio::time::timeout(timeout, write_ws(&mut w, frame)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                self.closed.store(true, Ordering::Relaxed);
                Err(WsErr::Io(e))
            }
            Err(_) => {
                self.closed.store(true, Ordering::Relaxed);
                Err(WsErr::Timeout)
            }
        }
    }

    async fn recv_with_timeout(&self, dur: Duration) -> Result<Vec<u8>, WsErr> {
        loop {
            if self.is_closed() {
                return Err(WsErr::Other("closed".into()));
            }
            let (opcode, payload, fin) = {
                let mut r = self.reader.lock().await;
                match tokio::time::timeout(dur, read_ws_frame(&mut r)).await {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) => {
                        self.closed.store(true, Ordering::Relaxed);
                        return Err(e);
                    }
                    Err(_) => return Err(WsErr::Timeout),
                }
            };
            match opcode {
                OP_CLOSE => {
                    self.closed.store(true, Ordering::Relaxed);
                    let mut close_body = payload;
                    close_body.truncate(2);
                    let reply = build_ws_frame(OP_CLOSE, &close_body, true);
                    let _ = self.write_raw(&reply, WS_CONTROL_TIMEOUT).await;
                    return Err(WsErr::Other("close".into()));
                }
                OP_PING => {
                    let pong = build_ws_frame(OP_PONG, &payload, true);
                    let _ = self.write_raw(&pong, WS_CONTROL_TIMEOUT).await;
                }
                OP_PONG => {}
                OP_CONT | OP_TEXT | OP_BINARY => {
                    let mut frag = self.frag.lock().await;
                    if fin && frag.is_empty() {
                        return Ok(payload);
                    }
                    if frag.len() + payload.len() > MAX_WS_MESSAGE {
                        frag.clear();
                        return Err(WsErr::Other("ws message too large".into()));
                    }
                    frag.extend_from_slice(&payload);
                    if fin {
                        return Ok(std::mem::take(&mut *frag));
                    }
                }
                _ => {}
            }
        }
    }

    async fn close(&self) {
        if self.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        let frame = build_ws_frame(OP_CLOSE, &[], true);
        let _ = self.write_raw(&frame, WS_CONTROL_TIMEOUT).await;
        let mut w = self.writer.lock().await;
        match &mut *w {
            WsWriter::Tls(s) => {
                let _ = s.shutdown().await;
            }
            WsWriter::Plain(s) => {
                let _ = s.shutdown().await;
            }
        }
    }
}

async fn write_ws(w: &mut WsWriter, data: &[u8]) -> std::io::Result<()> {
    match w {
        WsWriter::Tls(s) => s.write_all(data).await,
        WsWriter::Plain(s) => s.write_all(data).await,
    }
}

async fn read_ws_frame(r: &mut WsReader) -> Result<(u8, Vec<u8>, bool), WsErr> {
    match r {
        WsReader::Tls(s) => read_frame_inner(s).await,
        WsReader::Plain(s) => read_frame_inner(s).await,
    }
}

async fn read_frame_inner<R: AsyncReadExt + Unpin>(
    reader: &mut BufReader<R>,
) -> Result<(u8, Vec<u8>, bool), WsErr> {
    let mut hdr = [0u8; 2];
    reader.read_exact(&mut hdr).await?;
    let fin = (hdr[0] & 0x80) != 0;
    let opcode = hdr[0] & 0x0F;
    let mut len = (hdr[1] & 0x7F) as u64;
    if len == 126 {
        let mut b = [0u8; 2];
        reader.read_exact(&mut b).await?;
        len = u16::from_be_bytes(b) as u64;
    } else if len == 127 {
        let mut b = [0u8; 8];
        reader.read_exact(&mut b).await?;
        len = u64::from_be_bytes(b);
    }
    let has_mask = (hdr[1] & 0x80) != 0;
    let mut mask = [0u8; 4];
    if has_mask {
        reader.read_exact(&mut mask).await?;
    }
    if len > MAX_WS_MESSAGE as u64 {
        return Err(WsErr::Other("frame too large".into()));
    }
    let mut payload = vec![0u8; len as usize];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    if has_mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }
    Ok((opcode, payload, fin))
}

fn build_ws_frame(opcode: u8, data: &[u8], mask: bool) -> Vec<u8> {
    let len = data.len();
    let mut out = Vec::with_capacity(len + 14);
    out.push(0x80 | opcode);
    let m = if mask { 0x80 } else { 0 };
    if len < 126 {
        out.push(m | (len as u8));
    } else if len < 65536 {
        out.push(m | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(m | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if mask {
        let mut key = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut key);
        out.extend_from_slice(&key);
        let start = out.len();
        out.extend_from_slice(data);
        for (i, b) in out[start..].iter_mut().enumerate() {
            *b ^= key[i & 3];
        }
    } else {
        out.extend_from_slice(data);
    }
    out
}

async fn ws_connect_tcp(
    dial_target: &str,
    host_header: &str,
    path: &str,
    timeout: Duration,
    secure: bool,
) -> Result<RawWebSocket, WsErr> {
    let port: u16 = if secure { 443 } else { 80 };
    let addr: SocketAddr = if let Ok(ip) = dial_target.parse::<Ipv4Addr>() {
        SocketAddr::V4(SocketAddrV4::new(ip, port))
    } else {
        let mut addrs = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::net::lookup_host((dial_target, port)),
        )
        .await
        .map_err(|_| WsErr::Timeout)??;
        addrs
            .find(|a| a.is_ipv4())
            .ok_or_else(|| WsErr::Other("no ipv4".into()))?
    };

    let sock = TcpSocket::new_v4()?;
    #[cfg(unix)]
    {
        let fd = sock.as_raw_fd();
        if !jni_bridge::protect_socket(fd) {
            diagnostics::record(
                "WARN",
                "tg_proxy",
                format!("protect_socket({fd}) failed for {addr}; aborting to avoid VPN loop"),
            );
            return Err(WsErr::Other("protect_socket failed".into()));
        }
        unsafe {
            let one: libc::c_int = 1;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_KEEPALIVE,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    let raw = tokio::time::timeout(timeout, sock.connect(addr))
        .await
        .map_err(|_| WsErr::Timeout)??;
    let _ = raw.set_nodelay(true);

    if host_header.is_empty()
        || path.is_empty()
        || !path.starts_with('/')
        || host_header
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b.is_ascii_whitespace() || b.is_ascii_control())
        || path
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(WsErr::Other("invalid websocket host/path".into()));
    }

    let mut key_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key_bytes);
    let ws_key = base64::engine::general_purpose::STANDARD.encode(key_bytes);
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n"
    );

    if !secure {
        let (rh, mut wh) = tokio::io::split(raw);
        tokio::time::timeout(timeout, wh.write_all(req.as_bytes()))
            .await
            .map_err(|_| WsErr::Timeout)??;
        let mut br = BufReader::with_capacity(4096, rh);
        let status = read_http_status(&mut br, timeout).await?;
        if status == 101 {
            return Ok(RawWebSocket {
                reader: AsyncMutex::new(WsReader::Plain(br)),
                writer: AsyncMutex::new(WsWriter::Plain(wh)),
                frag: AsyncMutex::new(Vec::new()),
                closed: AtomicBool::new(false),
            });
        }
        return Err(WsErr::HttpStatus(status));
    }

    let sni = ServerName::try_from(host_header.to_string())
        .unwrap_or_else(|_| ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()));
    let connector = TlsConnector::from(ws_tls_config());
    let tls = tokio::time::timeout(timeout, connector.connect(sni, raw))
        .await
        .map_err(|_| WsErr::Timeout)??;
    let (rh, mut wh) = tokio::io::split(tls);
    tokio::time::timeout(timeout, wh.write_all(req.as_bytes()))
        .await
        .map_err(|_| WsErr::Timeout)??;
    let mut br = BufReader::with_capacity(4096, rh);
    let status = read_http_status(&mut br, timeout).await?;
    if status == 101 {
        return Ok(RawWebSocket {
            reader: AsyncMutex::new(WsReader::Tls(br)),
            writer: AsyncMutex::new(WsWriter::Tls(wh)),
            frag: AsyncMutex::new(Vec::new()),
            closed: AtomicBool::new(false),
        });
    }
    Err(WsErr::HttpStatus(status))
}

async fn read_http_status<R: AsyncReadExt + Unpin>(
    br: &mut BufReader<R>,
    timeout: Duration,
) -> Result<u16, WsErr> {
    let mut status = 0u16;
    let mut first = true;
    tokio::time::timeout(timeout, async {
        let mut line = Vec::with_capacity(128);
        let mut b = [0u8; 1];
        for _ in 0..80 {
            line.clear();
            loop {
                let n = br.read(&mut b).await?;
                if n == 0 {
                    return Err(WsErr::Other("eof in http response".into()));
                }
                if b[0] == b'\n' {
                    break;
                }
                if b[0] != b'\r' {
                    line.push(b[0]);
                }
                if line.len() > 8192 {
                    return Err(WsErr::Other("http line too long".into()));
                }
            }
            if line.is_empty() {
                break;
            }
            if first {
                first = false;
                let s = String::from_utf8_lossy(&line);
                if let Some(code_str) = s.split_whitespace().nth(1) {
                    status = code_str.parse::<u16>().unwrap_or(0);
                }
            }
        }
        Ok::<(), WsErr>(())
    })
    .await
    .map_err(|_| WsErr::Timeout)??;
    Ok(status)
}

fn build_dns_a_query(host: &str) -> Vec<u8> {
    let mut pkt = vec![
        0x53, 0x42, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in host.trim().trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        let bytes = label.as_bytes();
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt
}

fn extract_first_a(packet: &[u8]) -> Option<Ipv4Addr> {
    if packet.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let an = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qd {
        pos = skip_name(packet, pos)? + 4;
        if pos > packet.len() {
            return None;
        }
    }
    for _ in 0..an {
        pos = skip_name(packet, pos)?;
        if pos + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > packet.len() {
            return None;
        }
        if rtype == 1 && rdlen == 4 {
            return Some(Ipv4Addr::new(
                packet[pos],
                packet[pos + 1],
                packet[pos + 2],
                packet[pos + 3],
            ));
        }
        pos += rdlen;
    }
    None
}

fn skip_name(packet: &[u8], mut pos: usize) -> Option<usize> {
    for _ in 0..64 {
        if pos >= packet.len() {
            return None;
        }
        let b = packet[pos];
        if b == 0 {
            return Some(pos + 1);
        }
        if (b & 0xC0) == 0xC0 {
            return if pos + 2 <= packet.len() {
                Some(pos + 2)
            } else {
                None
            };
        }
        pos += 1 + (b as usize);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tg_proxy_network_change_clears_direct_cooldowns() {
        let doh = Arc::new(DohResolver::new("https://1.1.1.1/dns-query".to_string()));
        let mgr = TgProxyManager::new(TgProxyConfig::default(), doh);

        mgr.on_network_changed("cell_25002");
        {
            let mut cd = mgr.cooldown.write().unwrap();
            cd.direct_ip_fail_until.insert(
                "149.154.167.220".to_string(),
                Instant::now() + Duration::from_secs(600),
            );
            cd.cf_429_until.insert(
                "kws2.pclead.co.uk".to_string(),
                Instant::now() + Duration::from_secs(600),
            );
        }

        // Same network key must NOT clear cooldowns
        mgr.on_network_changed("cell_25002");
        assert_eq!(mgr.cooldown.read().unwrap().direct_ip_fail_until.len(), 1);
        assert_eq!(mgr.cooldown.read().unwrap().cf_429_until.len(), 1);

        // Switching network clears direct DC & CF 429 cooldowns
        mgr.on_network_changed("wifi_home");
        assert!(mgr.cooldown.read().unwrap().direct_ip_fail_until.is_empty());
        assert!(mgr.cooldown.read().unwrap().cf_429_until.is_empty());
    }
}
