use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::Serialize;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpSocket;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;

use crate::db::ServiceProbeRecord;
use crate::diagnostics;
use crate::doh_resolver::DohResolver;
use crate::dpi_engine;
use crate::jni_bridge;
use crate::socks5::{self, Socks5Target};
use crate::state::{AppState, DpiStrategy, VpnLifecycle};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceCheckResult {
    pub service_name: String,
    pub host: String,
    pub latency_ms: Option<u64>,
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoTuneReport {
    pub best_strategy_id: String,
    pub best_strategy_name: String,
    pub avg_latency_ms: u64,
    pub passed_targets: usize,
    pub total_targets: usize,
    pub youtube_route: String,
    pub byedpi_passed: bool,
    pub services: Vec<ServiceCheckResult>,
}

struct TargetSpec {
    label: &'static str,
    host: &'static str,
    fallback_host: Option<&'static str>,
}

const TUNE_TARGETS: &[TargetSpec] = &[
    TargetSpec {
        label: "YouTube",
        host: "www.youtube.com",
        fallback_host: Some("youtube.com"),
    },
    TargetSpec {
        label: "YouTube API",
        host: "youtubei.googleapis.com",
        fallback_host: None,
    },
    TargetSpec {
        label: "YouTube Video CDN",
        host: "rr4---sn-4g5e6nzl.c.youtube.com",
        fallback_host: Some("redirector.googlevideo.com"),
    },
    TargetSpec {
        label: "Discord",
        host: "discord.com",
        fallback_host: None,
    },
    TargetSpec {
        label: "Discord Gateway",
        host: "gateway.discord.gg",
        fallback_host: None,
    },
    TargetSpec {
        label: "Telegram",
        host: "web.telegram.org",
        fallback_host: None,
    },
];

const YOUTUBE_DIRECT_TARGETS: &[TargetSpec] = &[
    TargetSpec {
        label: "YouTube Direct Video",
        host: "redirector.googlevideo.com",
        fallback_host: None,
    },
    TargetSpec {
        label: "YouTube Direct Preview",
        host: "i.ytimg.com",
        fallback_host: None,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YoutubeRouteDecision {
    ByeDpi,
    LocalDpi,
    Warp,
}

impl YoutubeRouteDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ByeDpi => "byedpi",
            Self::LocalDpi => "local_dpi",
            Self::Warp => "warp",
        }
    }
}

/// Pure decision function for YouTube routing priority:
/// `ByeDPI -> built-in LocalDPI -> WARP` (and never `WARP` when `local_only` is enabled).
pub fn decide_youtube_route_for_network(
    yt_video_byedpi_ok: bool,
    yt_preview_byedpi_ok: bool,
    yt_video_direct_ok: bool,
    yt_preview_direct_ok: bool,
    warp_healthy: bool,
    local_only: bool,
) -> YoutubeRouteDecision {
    if yt_video_byedpi_ok && yt_preview_byedpi_ok {
        return YoutubeRouteDecision::ByeDpi;
    }
    if yt_video_direct_ok && yt_preview_direct_ok {
        return YoutubeRouteDecision::LocalDpi;
    }
    if local_only {
        return YoutubeRouteDecision::LocalDpi;
    }
    let _ = warp_healthy;
    YoutubeRouteDecision::Warp
}

/// Decides whether WARP/MASQUE workers should start eagerly on VPN connect or network switch.
/// When `youtube_route == "byedpi"` (and Discord WARP is off), WARP stays idle to save battery
/// and traffic, while remaining launchable on fallback unless `local_only` is enabled.
pub fn should_eagerly_start_warp(
    local_only: bool,
    warp_enabled: bool,
    warp_discord_enabled: bool,
    yt_route_pref: &str,
) -> bool {
    if local_only || !warp_enabled {
        return false;
    }
    if yt_route_pref == "byedpi" && !warp_discord_enabled {
        return false;
    }
    true
}

const QUICK_SERVICES: &[TargetSpec] = &[
    TargetSpec {
        label: "YouTube",
        host: "www.youtube.com",
        fallback_host: Some("youtube.com"),
    },
    TargetSpec {
        label: "Discord",
        host: "discord.com",
        fallback_host: None,
    },
    TargetSpec {
        label: "Telegram",
        host: "web.telegram.org",
        fallback_host: None,
    },
];

static TLS_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();

fn get_tls_config() -> Arc<ClientConfig> {
    TLS_CONFIG
        .get_or_init(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let mut root_store = RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut cfg = ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Arc::new(cfg)
        })
        .clone()
}

pub async fn check_quick_services(state: Arc<AppState>) -> Vec<ServiceCheckResult> {
    let strategy = state.active_strategy.read().unwrap_or_else(|e| e.into_inner()).clone();
    let doh = state.doh_resolver.clone();

    let quick_refs: Vec<&'static TargetSpec> = QUICK_SERVICES.iter().collect();
    let resolved = resolve_targets(&doh, &quick_refs).await;
    let mut set = JoinSet::new();
    for (spec, actual_host, ip_opt) in resolved {
        let strat = strategy.clone();
        set.spawn(async move {
            let Some(ip) = ip_opt else {
                return ServiceCheckResult {
                    service_name: spec.label.to_string(),
                    host: actual_host.to_string(),
                    latency_ms: None,
                    ok: false,
                };
            };
            let res = probe_tls_and_http(ip, actual_host, &strat).await;
            ServiceCheckResult {
                service_name: spec.label.to_string(),
                host: actual_host.to_string(),
                latency_ms: res,
                ok: res.is_some(),
            }
        });
    }

    let mut results = Vec::new();
    while let Some(Ok(r)) = set.join_next().await {
        results.push(r);
    }
    results.sort_by_key(|r| match r.service_name.as_str() {
        "YouTube" => 0,
        "Discord" => 1,
        "Telegram" => 2,
        _ => 9,
    });
    results
}

pub async fn run_auto_tune(state: Arc<AppState>) -> Result<AutoTuneReport, String> {
    let strategies = state
        .db
        .list_strategies()
        .map_err(|e| format!("DB error: {e}"))?;
    if strategies.is_empty() {
        return Err("Список стратегий пуст".to_string());
    }

    let doh = state.doh_resolver.clone();
    let local_only = state.is_local_only();
    let warp_active = !local_only && state.warp.is_enabled();
    let discord_via_warp = !local_only && state.warp.is_discord_enabled();
    let base_targets = filter_tune_targets(warp_active, discord_via_warp);
    let skipped = TUNE_TARGETS.len().saturating_sub(base_targets.len());
    let active_targets = collect_tune_targets_with_yt_direct(warp_active, discord_via_warp);
    let resolved = resolve_targets(&doh, &active_targets).await;

    // Step 1 for YouTube: probe redirector.googlevideo.com and i.ytimg.com in parallel via ByeDPI first
    let vpn_active = matches!(
        *state.vpn_state.read().unwrap_or_else(|e| e.into_inner()),
        VpnLifecycle::Connected | VpnLifecycle::Connecting
    );
    let mut temp_started_byedpi = false;
    let byedpi_port = if let Some(p) = state.byedpi.listen_port() {
        Some(p)
    } else if jni_bridge::ciadpi_binary_path().is_some_and(|p| p.is_file()) {
        if !vpn_active {
            temp_started_byedpi = true;
        }
        state.byedpi.start_async();
        if state.byedpi.wait_until_ready(Duration::from_millis(2500)).await {
            state.byedpi.listen_port()
        } else {
            None
        }
    } else {
        None
    };

    let (yt_video_byedpi_ms, yt_preview_byedpi_ms) = if let Some(port) = byedpi_port {
        let video_ip = resolved
            .iter()
            .find(|(_, host, _)| *host == "redirector.googlevideo.com")
            .and_then(|(_, _, ip)| *ip);
        let preview_ip = resolved
            .iter()
            .find(|(_, host, _)| *host == "i.ytimg.com")
            .and_then(|(_, _, ip)| *ip);
        let (v_ms, p_ms) = tokio::join!(
            async {
                match video_ip {
                    Some(ip) => probe_tls_and_http_via_byedpi(ip, "redirector.googlevideo.com", port).await,
                    None => None,
                }
            },
            async {
                match preview_ip {
                    Some(ip) => probe_tls_and_http_via_byedpi(ip, "i.ytimg.com", port).await,
                    None => None,
                }
            }
        );
        (v_ms, p_ms)
    } else {
        (None, None)
    };
    if temp_started_byedpi {
        state.byedpi.stop_async().await;
    }
    let yt_video_byedpi_ok = yt_video_byedpi_ms.is_some();
    let yt_preview_byedpi_ok = yt_preview_byedpi_ms.is_some();
    let byedpi_passed = yt_video_byedpi_ok && yt_preview_byedpi_ok;

    diagnostics::record(
        "INFO",
        "autotune",
        format!(
            "Starting parallel TLS+HTTP auto-tune across {} strategies and {} targets (skipped {} WARP-routed, local_only={}, byedpi_yt=video:{}/preview:{})",
            strategies.len(),
            active_targets.len(),
            skipped,
            local_only,
            yt_video_byedpi_ok,
            yt_preview_byedpi_ok
        ),
    );

    let mut candidate_set = JoinSet::new();
    for strat in strategies {
        let targets_ip: Vec<(&'static str, &'static str, Option<Ipv4Addr>)> = resolved
            .iter()
            .map(|(spec, actual_host, ip)| (spec.label, *actual_host, *ip))
            .collect();
        candidate_set.spawn(async move {
            let mut probe_set = JoinSet::new();
            for (label, host, ip_opt) in targets_ip {
                let s = strat.clone();
                probe_set.spawn(async move {
                    let latency = match ip_opt {
                        Some(ip) => probe_tls_and_http(ip, host, &s).await,
                        None => None,
                    };
                    ServiceCheckResult {
                        service_name: label.to_string(),
                        host: host.to_string(),
                        latency_ms: latency,
                        ok: latency.is_some(),
                    }
                });
            }
            let mut results = Vec::new();
            while let Some(Ok(r)) = probe_set.join_next().await {
                results.push(r);
            }
            let passed = results.iter().filter(|r| r.ok).count();
            let avg_ms = if passed > 0 {
                let sum: u64 = results.iter().filter_map(|r| r.latency_ms).sum();
                sum / (passed as u64)
            } else {
                u64::MAX
            };
            (strat, passed, avg_ms, results)
        });
    }

    let mut best: Option<(DpiStrategy, usize, u64, Vec<ServiceCheckResult>)> = None;
    while let Some(Ok(item)) = candidate_set.join_next().await {
        let replace = match &best {
            None => true,
            Some((_, b_pass, b_avg, _)) => {
                item.1 > *b_pass || (item.1 == *b_pass && item.2 < *b_avg)
            }
        };
        if replace {
            best = Some(item);
        }
    }

    let (best_strat, passed, avg_ms, mut services) =
        best.ok_or_else(|| "Не удалось выполнить пробы".to_string())?;

    *state.active_strategy.write().unwrap_or_else(|e| e.into_inner()) = best_strat.clone();
    let _ = state.db.set_setting("last_strategy_id", &best_strat.id);

    let net = state.network.read().unwrap_or_else(|e| e.into_inner()).clone();
    let yt_video_direct_ok = services
        .iter()
        .any(|s| s.host == "redirector.googlevideo.com" && s.ok);
    let yt_preview_direct_ok = services.iter().any(|s| s.host == "i.ytimg.com" && s.ok);
    let warp_healthy = !local_only && state.warp.is_ready();
    let yt_route = decide_youtube_route_for_network(
        yt_video_byedpi_ok,
        yt_preview_byedpi_ok,
        yt_video_direct_ok,
        yt_preview_direct_ok,
        warp_healthy,
        local_only,
    );
    let _ = state
        .db
        .set_network_youtube_route(&net, &best_strat.id, yt_route.as_str());
    *state
        .youtube_route_pref
        .write()
        .unwrap_or_else(|e| e.into_inner()) = yt_route.as_str().to_string();
    state
        .byedpi
        .set_active_yt_route(yt_route.as_str(), "auto_tune");

    // Save battery & traffic: when ByeDPI passed for YouTube and Discord doesn't need WARP, stop idle WARP workers
    if vpn_active
        && !should_eagerly_start_warp(
            local_only,
            state.warp.is_enabled(),
            state.warp.is_discord_enabled(),
            yt_route.as_str(),
        )
        && state.warp.is_running()
    {
        state.warp.stop();
        diagnostics::record(
            "INFO",
            "autotune",
            "Stopped idle WARP workers because ByeDPI passed YouTube probe",
        );
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    for svc in &services {
        let _ = state.db.record_service_probe(
            &net.network_key,
            &ServiceProbeRecord {
                service_name: svc.service_name.clone(),
                latency_ms: svc.latency_ms.unwrap_or(0),
                ok: svc.ok,
                strategy_id: best_strat.id.clone(),
                checked_at: now,
            },
        );
    }

    services.sort_by_key(|s| s.service_name.clone());
    jni_bridge::emit_status_event();

    diagnostics::record(
        "INFO",
        "autotune",
        format!(
            "Selected '{}' ({}/{} ok, avg {} ms, yt_route={}, byedpi=video:{}/preview:{}, direct=video:{}/preview:{}) for network {}",
            best_strat.name,
            passed,
            active_targets.len(),
            if avg_ms == u64::MAX { 0 } else { avg_ms },
            yt_route.as_str(),
            yt_video_byedpi_ok,
            yt_preview_byedpi_ok,
            yt_video_direct_ok,
            yt_preview_direct_ok,
            net.display_name
        ),
    );

    Ok(AutoTuneReport {
        best_strategy_id: best_strat.id,
        best_strategy_name: best_strat.name,
        avg_latency_ms: if avg_ms == u64::MAX { 0 } else { avg_ms },
        passed_targets: passed,
        total_targets: active_targets.len(),
        youtube_route: yt_route.as_str().to_string(),
        byedpi_passed,
        services,
    })
}

fn filter_tune_targets(warp_active: bool, discord_via_warp: bool) -> Vec<&'static TargetSpec> {
    if !warp_active {
        return TUNE_TARGETS.iter().collect();
    }
    let filtered: Vec<&'static TargetSpec> = TUNE_TARGETS
        .iter()
        .filter(|t| {
            let covered_by_warp = crate::warp::is_youtube_domain(t.host)
                || (discord_via_warp && crate::warp::is_discord_domain(t.host));
            !covered_by_warp
        })
        .collect();
    if filtered.is_empty() {
        TUNE_TARGETS.iter().collect()
    } else {
        filtered
    }
}

fn collect_tune_targets_with_yt_direct(
    warp_active: bool,
    discord_via_warp: bool,
) -> Vec<&'static TargetSpec> {
    let mut targets = filter_tune_targets(warp_active, discord_via_warp);
    for yt_spec in YOUTUBE_DIRECT_TARGETS {
        if !targets.iter().any(|t| t.host == yt_spec.host) {
            targets.push(yt_spec);
        }
    }
    targets
}

async fn resolve_targets(
    doh: &Arc<DohResolver>,
    specs: &[&'static TargetSpec],
) -> Vec<(&'static TargetSpec, &'static str, Option<Ipv4Addr>)> {
    let mut set = JoinSet::new();
    for &spec in specs {
        let d = doh.clone();
        set.spawn(async move {
            if let Some(ip) = resolve_a_via_doh(&d, spec.host).await {
                return (spec, spec.host, Some(ip));
            }
            if let Some(fb) = spec.fallback_host {
                if let Some(ip) = resolve_a_via_doh(&d, fb).await {
                    return (spec, fb, Some(ip));
                }
            }
            (spec, spec.host, None)
        });
    }
    let mut out = Vec::new();
    while let Some(Ok(item)) = set.join_next().await {
        out.push(item);
    }
    out
}

async fn resolve_a_via_doh(doh: &DohResolver, host: &str) -> Option<Ipv4Addr> {
    let query = build_dns_a_query(host);
    let resp = doh.resolve_wire(&query).await?;
    extract_first_a_record(&resp)
}

async fn probe_tls_and_http_via_byedpi(
    ip: Ipv4Addr,
    sni_host: &str,
    byedpi_port: u16,
) -> Option<u64> {
    let start = Instant::now();
    let tcp = match socks5::connect_via_socks5(
        "127.0.0.1",
        byedpi_port,
        "",
        "",
        Socks5Target::Ipv4(ip, 443),
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            diagnostics::record(
                "WARN",
                "autotune",
                format!("{sni_host} [byedpi] socks5 connect err: {e}"),
            );
            return None;
        }
    };

    let server_name = ServerName::try_from(sni_host.to_string()).ok()?;
    let connector = TlsConnector::from(get_tls_config());
    let mut tls_stream = match tokio::time::timeout(
        Duration::from_millis(4500),
        connector.connect(server_name, tcp),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            diagnostics::record(
                "WARN",
                "autotune",
                format!("{sni_host} [byedpi] TLS handshake err: {e}"),
            );
            return None;
        }
        Err(_) => {
            diagnostics::record(
                "WARN",
                "autotune",
                format!("{sni_host} [byedpi] TLS handshake timeout"),
            );
            return None;
        }
    };

    let req = format!(
        "HEAD / HTTP/1.1\r\nHost: {sni_host}\r\nUser-Agent: StarkBypass/1.0\r\nConnection: close\r\n\r\n"
    );
    if tls_stream.write_all(req.as_bytes()).await.is_err() {
        return None;
    }
    let _ = tls_stream.flush().await;

    let mut resp_buf = [0u8; 64];
    let n = match tokio::time::timeout(Duration::from_millis(3000), tls_stream.read(&mut resp_buf))
        .await
    {
        Ok(Ok(n)) => n,
        _ => return None,
    };

    if n >= 5 && resp_buf[..n].starts_with(b"HTTP/") {
        let elapsed = start.elapsed().as_millis() as u64;
        diagnostics::record("INFO", "autotune", format!("{sni_host} [byedpi] OK in {elapsed}ms"));
        Some(elapsed)
    } else {
        None
    }
}

async fn probe_tls_and_http(
    ip: Ipv4Addr,
    sni_host: &str,
    strategy: &DpiStrategy,
) -> Option<u64> {
    let remote = SocketAddr::V4(SocketAddrV4::new(ip, 443));
    let start = Instant::now();

    let sock = TcpSocket::new_v4().ok()?;
    #[cfg(unix)]
    if !jni_bridge::protect_socket(sock.as_raw_fd()) {
        return None;
    }
    #[cfg(unix)]
    if matches!(
        sni_host,
        "www.youtube.com" | "youtube.com" | "youtubei.googleapis.com"
    ) {
        dpi_engine::set_tcp_maxseg(sock.as_raw_fd(), 120);
    }

    let mut tcp = match tokio::time::timeout(Duration::from_millis(2500), sock.connect(remote)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            diagnostics::record("WARN", "autotune", format!("{sni_host} ({ip}) tcp err: {e}"));
            return None;
        }
        Err(_) => {
            diagnostics::record("WARN", "autotune", format!("{sni_host} ({ip}) tcp timeout"));
            return None;
        }
    };

    let (tls_io, mut bridge_io) = tokio::io::duplex(32768);
    let strat = strategy.clone();
    let host_dbg = sni_host.to_string();
    let bridge_task = tokio::spawn(async move {
        let mut first_buf = vec![0u8; 8192];
        let Ok(n) = bridge_io.read(&mut first_buf).await else {
            return;
        };
        if n == 0 {
            return;
        }
        if dpi_engine::send_initial_payload(&mut tcp, remote, &first_buf[..n], &strat)
            .await
            .is_err()
        {
            return;
        }
        let mut srv_buf = [0u8; 4096];
        let mut app_buf = [0u8; 4096];
        let mut logged_srv = false;
        loop {
            tokio::select! {
                res = tcp.read(&mut srv_buf) => {
                    match res {
                        Ok(0) => {
                            if !logged_srv {
                                diagnostics::record("WARN", "autotune", format!("{host_dbg} [{}] server EOF (0B)", strat.id));
                            }
                            let _ = bridge_io.shutdown().await;
                            break;
                        }
                        Ok(k) => {
                            if !logged_srv {
                                logged_srv = true;
                                diagnostics::record("INFO", "autotune", format!("{host_dbg} [{}] server replied {k}B", strat.id));
                            }
                            if bridge_io.write_all(&srv_buf[..k]).await.is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            if !logged_srv {
                                diagnostics::record("WARN", "autotune", format!("{host_dbg} [{}] server read err: {e}", strat.id));
                            }
                            break;
                        }
                    }
                }
                res = bridge_io.read(&mut app_buf) => {
                    match res {
                        Ok(0) | Err(_) => {
                            let _ = tcp.shutdown().await;
                            break;
                        }
                        Ok(k) => {
                            if tcp.write_all(&app_buf[..k]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    let server_name = match ServerName::try_from(sni_host.to_string()) {
        Ok(s) => s,
        Err(e) => {
            diagnostics::record("WARN", "autotune", format!("{sni_host}: invalid SNI {e:?}"));
            return None;
        }
    };
    let connector = TlsConnector::from(get_tls_config());
    let mut tls_stream =
        match tokio::time::timeout(Duration::from_millis(4500), connector.connect(server_name, tls_io))
            .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                diagnostics::record(
                    "WARN",
                    "autotune",
                    format!("{sni_host} ({ip}) [{}] TLS handshake err: {e}", strategy.id),
                );
                bridge_task.abort();
                return None;
            }
            Err(_) => {
                diagnostics::record(
                    "WARN",
                    "autotune",
                    format!("{sni_host} ({ip}) [{}] TLS handshake timeout", strategy.id),
                );
                bridge_task.abort();
                return None;
            }
        };

    let req = format!(
        "HEAD / HTTP/1.1\r\nHost: {sni_host}\r\nUser-Agent: StarkBypass/1.0\r\nConnection: close\r\n\r\n"
    );
    if let Err(e) = tls_stream.write_all(req.as_bytes()).await {
        diagnostics::record("WARN", "autotune", format!("{sni_host} write err: {e}"));
        bridge_task.abort();
        return None;
    }
    let _ = tls_stream.flush().await;

    let mut resp_buf = [0u8; 64];
    let n = match tokio::time::timeout(Duration::from_millis(3000), tls_stream.read(&mut resp_buf))
        .await
    {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => {
            diagnostics::record("WARN", "autotune", format!("{sni_host} HTTP read err: {e}"));
            bridge_task.abort();
            return None;
        }
        Err(_) => {
            diagnostics::record("WARN", "autotune", format!("{sni_host} HTTP read timeout"));
            bridge_task.abort();
            return None;
        }
    };

    bridge_task.abort();
    if n >= 5 && resp_buf[..n].starts_with(b"HTTP/") {
        let elapsed = start.elapsed().as_millis() as u64;
        diagnostics::record(
            "INFO",
            "autotune",
            format!("{sni_host} [{}] OK in {elapsed}ms", strategy.id),
        );
        Some(elapsed)
    } else {
        diagnostics::record(
            "WARN",
            "autotune",
            format!("{sni_host} invalid HTTP resp ({n}B)"),
        );
        None
    }
}

fn build_dns_a_query(host: &str) -> Vec<u8> {
    let mut pkt = vec![
        0x42, 0x24, // TxID
        0x01, 0x00, // Standard query, recursion desired
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, // ANCOUNT = 0
        0x00, 0x00, // NSCOUNT = 0
        0x00, 0x00, // ARCOUNT = 0
    ];
    for label in host.trim().trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        let bytes = label.as_bytes();
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    pkt
}

fn extract_first_a_record(packet: &[u8]) -> Option<Ipv4Addr> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut pos = 12usize;

    for _ in 0..qdcount {
        pos = skip_dns_name(packet, pos)? + 4;
        if pos > packet.len() {
            return None;
        }
    }
    for _ in 0..ancount {
        pos = skip_dns_name(packet, pos)?;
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

fn skip_dns_name(packet: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0;
    while pos < packet.len() && steps < 64 {
        steps += 1;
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
    fn test_filter_tune_targets_skips_warp_routed_domains() {
        // WARP disabled -> all 6 targets probed locally
        let all = filter_tune_targets(false, false);
        assert_eq!(all.len(), TUNE_TARGETS.len());

        // WARP enabled (YouTube only) -> skips YouTube targets, keeps Discord + Telegram
        let yt_warp = filter_tune_targets(true, false);
        assert_eq!(yt_warp.len(), 3);
        assert!(yt_warp.iter().all(|t| !crate::warp::is_youtube_domain(t.host)));
        assert!(yt_warp.iter().any(|t| t.host == "discord.com"));
        assert!(yt_warp.iter().any(|t| t.host == "web.telegram.org"));

        // WARP enabled + Discord via WARP -> skips YouTube + Discord, keeps Telegram
        let yt_and_dc = filter_tune_targets(true, true);
        assert_eq!(yt_and_dc.len(), 1);
        assert_eq!(yt_and_dc[0].host, "web.telegram.org");
    }

    #[test]
    fn test_collect_tune_targets_always_probes_direct_youtube() {
        let with_warp = collect_tune_targets_with_yt_direct(true, false);
        assert!(with_warp.iter().any(|t| t.host == "redirector.googlevideo.com"));
        assert!(with_warp.iter().any(|t| t.host == "i.ytimg.com"));
        assert!(with_warp.iter().any(|t| t.host == "discord.com"));
        assert!(with_warp.iter().any(|t| t.host == "web.telegram.org"));
    }

    #[test]
    fn test_decide_youtube_route_for_network() {
        // ByeDPI works -> ByeDPI always wins (even if WARP and direct DPI also work)
        assert_eq!(
            decide_youtube_route_for_network(true, true, true, true, true, false),
            YoutubeRouteDecision::ByeDpi
        );
        assert_eq!(
            decide_youtube_route_for_network(true, true, false, false, false, true),
            YoutubeRouteDecision::ByeDpi
        );
        // ByeDPI fails, built-in DPI works -> LocalDpi
        assert_eq!(
            decide_youtube_route_for_network(false, true, true, true, true, false),
            YoutubeRouteDecision::LocalDpi
        );
        // Both ByeDPI and built-in DPI fail -> WARP when local_only=false
        assert_eq!(
            decide_youtube_route_for_network(false, false, true, false, true, false),
            YoutubeRouteDecision::Warp
        );
        assert_eq!(
            decide_youtube_route_for_network(false, false, false, false, false, false),
            YoutubeRouteDecision::Warp
        );
        // local_only=true NEVER picks WARP even if all probes failed
        assert_eq!(
            decide_youtube_route_for_network(false, false, false, false, true, true),
            YoutubeRouteDecision::LocalDpi
        );
    }

    #[test]
    fn test_should_eagerly_start_warp_saves_battery_on_byedpi_and_respects_local_only() {
        // local_only -> never start WARP
        assert!(!should_eagerly_start_warp(true, true, true, "warp"));
        assert!(!should_eagerly_start_warp(true, true, false, "byedpi"));
        // WARP disabled -> never start WARP
        assert!(!should_eagerly_start_warp(false, false, false, "warp"));
        // YouTube on byedpi and Discord WARP off -> keep WARP idle (launchable on fallback)
        assert!(!should_eagerly_start_warp(false, true, false, "byedpi"));
        // YouTube on byedpi but Discord WARP enabled -> start WARP for Discord
        assert!(should_eagerly_start_warp(false, true, true, "byedpi"));
        // YouTube on warp -> start WARP
        assert!(should_eagerly_start_warp(false, true, false, "warp"));
    }

    #[test]
    fn test_db_youtube_route_persistence_and_legacy_migration() {
        let tmp_dir = std::env::temp_dir().join("starkbypass_yt_route_migration_test");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let _ = std::fs::create_dir_all(&tmp_dir);
        let db_path = tmp_dir.join("legacy.db");

        // Simulate legacy DB schema WITHOUT youtube_route column
        {
            let conn = rusqlite::Connection::open(&db_path).expect("open legacy sqlite");
            conn.execute_batch(
                r#"
                CREATE TABLE strategies (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    is_preset INTEGER NOT NULL DEFAULT 0,
                    split_mode TEXT NOT NULL,
                    fragment_size INTEGER NOT NULL,
                    disorder INTEGER NOT NULL,
                    fake_ttl INTEGER NOT NULL,
                    fake_repeats INTEGER NOT NULL,
                    quic_drop INTEGER NOT NULL,
                    http_host_mod INTEGER NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE network_profiles (
                    network_key TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    network_type TEXT NOT NULL,
                    strategy_id TEXT NOT NULL,
                    last_tuned_at INTEGER NOT NULL
                );
                INSERT INTO network_profiles (network_key, display_name, network_type, strategy_id, last_tuned_at)
                VALUES ('wifi_old', 'Old WiFi', 'wifi', 'balanced', 100);
                "#,
            )
            .expect("seed legacy schema");
        }

        // Open with Database::open -> backward-compatible ALTER TABLE migration must succeed
        let db = crate::db::Database::open(&db_path).expect("migrate legacy db");
        assert_eq!(
            db.get_network_youtube_route("wifi_old")
                .expect("read migrated row")
                .as_deref(),
            Some("warp")
        );

        let rt_wifi = crate::state::NetworkContext {
            network_key: "wifi_rtk".to_string(),
            display_name: "RTK WiFi".to_string(),
            network_type: "wifi".to_string(),
        };
        db.set_network_youtube_route(&rt_wifi, "balanced", "local_dpi")
            .expect("save local_dpi");
        assert_eq!(
            db.get_network_youtube_route("wifi_rtk")
                .expect("read local_dpi")
                .as_deref(),
            Some("local_dpi")
        );
        db.set_network_youtube_route(&rt_wifi, "balanced", "byedpi")
            .expect("save byedpi");
        assert_eq!(
            db.get_network_youtube_route("wifi_rtk")
                .expect("read byedpi")
                .as_deref(),
            Some("byedpi")
        );
        // Unrelated network remains unaffected
        assert_eq!(
            db.get_network_youtube_route("cell_mts").expect("read unknown"),
            None
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
