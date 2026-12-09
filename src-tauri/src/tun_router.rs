use std::net::Ipv4Addr;
#[cfg(unix)]
use std::sync::atomic::Ordering;
use std::sync::Arc;
#[cfg(unix)]
use std::sync::Mutex;
use std::time::{Duration, Instant};
#[cfg(unix)]
use tokio::sync::watch;

use crate::state::{AppState, VpnLifecycle};
#[cfg(unix)]
use crate::state::HybridConfig;

#[cfg(unix)]
use std::collections::{HashMap, VecDeque};
#[cfg(unix)]
use std::net::{SocketAddr, SocketAddrV4};
#[cfg(unix)]
use tokio::sync::{mpsc, Notify, Semaphore};
#[cfg(unix)]
use crate::diagnostics;
#[cfg(unix)]
use crate::doh_resolver::DohResolver;
#[cfg(unix)]
use crate::dpi_engine;
#[cfg(unix)]
use crate::jni_bridge;
#[cfg(unix)]
use crate::socks5::{self, Socks5Target};
#[cfg(unix)]
use crate::warp::{self, WarpStreamMsg};

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn start_engine(state: Arc<AppState>, tun_fd: i32) -> Result<(), String> {
    if tun_fd < 0 {
        return Err("Invalid TUN file descriptor".to_string());
    }

    stop_engine(&state);

    #[cfg(unix)]
    {
        let my_gen = state.engine_gen.fetch_add(1, Ordering::SeqCst) + 1;
        *state.vpn_state.write().unwrap_or_else(|e| e.into_inner()) = VpnLifecycle::Connecting;
        *state.last_error.write().unwrap_or_else(|e| e.into_inner()) = None;
        state.tun_fd.store(tun_fd, Ordering::SeqCst);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        *state.shutdown_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(shutdown_tx);

        let st = state.clone();
        let spawn_res = std::thread::Builder::new()
            .name("stark-tun-engine".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                {
                    Ok(r) => r,
                    Err(e) => {
                        unsafe {
                            libc::close(tun_fd);
                        }
                        let msg = format!("Tokio runtime error: {e}");
                        diagnostics::record("ERROR", "tun", &msg);
                        if st.engine_gen.load(Ordering::SeqCst) == my_gen {
                            *st.last_error.write().unwrap_or_else(|e| e.into_inner()) = Some(msg);
                            *st.vpn_state.write().unwrap_or_else(|e| e.into_inner()) = VpnLifecycle::Error;
                            st.tun_fd.store(-1, Ordering::SeqCst);
                            jni_bridge::emit_status_event();
                        }
                        return;
                    }
                };

                rt.block_on(async move {
                    let res = unix_tun::run_tun_loop(st.clone(), tun_fd, my_gen, shutdown_rx).await;
                    if st.engine_gen.load(Ordering::SeqCst) == my_gen {
                        if let Err(e) = res {
                            diagnostics::record("ERROR", "tun", format!("TUN loop exited: {e}"));
                            *st.last_error.write().unwrap_or_else(|e| e.into_inner()) = Some(e);
                            *st.vpn_state.write().unwrap_or_else(|e| e.into_inner()) = VpnLifecycle::Error;
                        } else {
                            *st.vpn_state.write().unwrap_or_else(|e| e.into_inner()) = VpnLifecycle::Disconnected;
                        }
                        st.tun_fd.store(-1, Ordering::SeqCst);
                        st.rx_speed.store(0, Ordering::Relaxed);
                        st.tx_speed.store(0, Ordering::Relaxed);
                        st.connected_at_ms.store(0, Ordering::Relaxed);
                        jni_bridge::emit_status_event();
                    }
                });
            });
        if let Err(e) = spawn_res {
            unsafe {
                libc::close(tun_fd);
            }
            if state.engine_gen.load(Ordering::SeqCst) == my_gen {
                state.tun_fd.store(-1, Ordering::SeqCst);
                *state.vpn_state.write().unwrap_or_else(|e| e.into_inner()) = VpnLifecycle::Error;
            }
            return Err(format!("Failed to spawn TUN thread: {e}"));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        *state.vpn_state.write().unwrap_or_else(|e| e.into_inner()) = VpnLifecycle::Disconnected;
        Err("TUN engine is only supported on Android/Unix".to_string())
    }
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn stop_engine(state: &AppState) {
    state.engine_gen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    if let Some(tx) = state.shutdown_tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
        let _ = tx.send(true);
    }
    state.warp.stop();
    state.warp.set_runtime_handle(None);
    state.warp.set_yt_fallback_gate_active(false);
    state.byedpi.stop();
    state.byedpi.set_runtime_handle(None);
    state.tun_fd.store(-1, std::sync::atomic::Ordering::SeqCst);
    state.rx_speed.store(0, std::sync::atomic::Ordering::Relaxed);
    state.tx_speed.store(0, std::sync::atomic::Ordering::Relaxed);
    state
        .connected_at_ms
        .store(0, std::sync::atomic::Ordering::Relaxed);
}

/// Builds an IPv4 + UDP packet with valid header and UDP checksums.
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = 20 + 8 + payload.len();
    let mut pkt = vec![0u8; total_len];

    pkt[0] = 0x45;
    pkt[1] = 0x00;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't fragment
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    let ip_cksum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    let udp_len = (8 + payload.len()) as u16;
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    let udp_cksum = udp_checksum(src_ip, dst_ip, &pkt[20..]);
    pkt[26..28].copy_from_slice(&udp_cksum.to_be_bytes());
    pkt
}

/// Builds an ICMP Destination Unreachable (Port Unreachable, Type 3 Code 3) packet to trigger fast QUIC -> TCP fallback.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn build_icmp_port_unreachable(orig_packet: &[u8]) -> Option<Vec<u8>> {
    if orig_packet.len() < 28 {
        return None;
    }
    let orig_ihl = ((orig_packet[0] & 0x0F) as usize) * 4;
    let quote_len = (orig_ihl + 8).min(orig_packet.len());
    let total_len = 20 + 8 + quote_len;
    let mut pkt = vec![0u8; total_len];

    let src_ip = &orig_packet[16..20];
    let dst_ip = &orig_packet[12..16];

    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 1; // ICMP
    pkt[12..16].copy_from_slice(src_ip);
    pkt[16..20].copy_from_slice(dst_ip);
    let ip_cksum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    pkt[20] = 3; // Destination Unreachable
    pkt[21] = 3; // Port Unreachable
    pkt[28..28 + quote_len].copy_from_slice(&orig_packet[..quote_len]);
    let icmp_cksum = internet_checksum(&pkt[20..]);
    pkt[22..24].copy_from_slice(&icmp_cksum.to_be_bytes());
    Some(pkt)
}

/// Builds a TCP RST+ACK reply for fast rejection of Private DNS (10.0.0.1:853).
#[cfg_attr(not(unix), allow(dead_code))]
pub fn build_ipv4_tcp_rst(syn_pkt: &[u8]) -> Option<Vec<u8>> {
    if syn_pkt.len() < 40 {
        return None;
    }
    let ihl = ((syn_pkt[0] & 0x0F) as usize) * 4;
    if syn_pkt.len() < ihl + 20 {
        return None;
    }
    let src_ip = Ipv4Addr::new(syn_pkt[16], syn_pkt[17], syn_pkt[18], syn_pkt[19]);
    let dst_ip = Ipv4Addr::new(syn_pkt[12], syn_pkt[13], syn_pkt[14], syn_pkt[15]);
    let src_port = u16::from_be_bytes([syn_pkt[ihl + 2], syn_pkt[ihl + 3]]);
    let dst_port = u16::from_be_bytes([syn_pkt[ihl], syn_pkt[ihl + 1]]);
    let syn_seq = u32::from_be_bytes([
        syn_pkt[ihl + 4],
        syn_pkt[ihl + 5],
        syn_pkt[ihl + 6],
        syn_pkt[ihl + 7],
    ]);

    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6; // TCP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_cksum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&0u32.to_be_bytes()); // seq = 0
    pkt[28..32].copy_from_slice(&syn_seq.wrapping_add(1).to_be_bytes()); // ack = syn_seq + 1
    pkt[32] = 0x50; // data offset = 5 (20 bytes)
    pkt[33] = 0x14; // RST + ACK
    pkt[34..36].copy_from_slice(&0u16.to_be_bytes());

    let tcp_cksum = proto_checksum(src_ip, dst_ip, 6, &pkt[20..40]);
    pkt[36..38].copy_from_slice(&tcp_cksum.to_be_bytes());
    Some(pkt)
}

fn internet_checksum(data: &[u8]) -> u16 {
    let (chunks, rem) = data.as_chunks::<2>();
    let mut sum: u32 = chunks.iter().map(|&c| u16::from_be_bytes(c) as u32).sum();
    if let Some(&b) = rem.first() {
        sum += (b as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let res = proto_checksum(src, dst, 17, udp_segment);
    if res == 0 {
        0xFFFF
    } else {
        res
    }
}

fn proto_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u16, segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for pair in [
        u16::from_be_bytes([src.octets()[0], src.octets()[1]]),
        u16::from_be_bytes([src.octets()[2], src.octets()[3]]),
        u16::from_be_bytes([dst.octets()[0], dst.octets()[1]]),
        u16::from_be_bytes([dst.octets()[2], dst.octets()[3]]),
        proto,
        segment.len() as u16,
    ] {
        sum += pair as u32;
    }
    let (chunks, rem) = segment.as_chunks::<2>();
    for &c in chunks {
        sum += u16::from_be_bytes(c) as u32;
    }
    if let Some(&b) = rem.first() {
        sum += (b as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(unix)]
mod unix_tun {
    use super::*;
    use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
    use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
    use smoltcp::socket::tcp;
    use smoltcp::time::Instant as SmolInstant;
    use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address};
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use tokio::io::unix::AsyncFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpSocket, UdpSocket};

    struct VirtualTunDevice {
        rx_queue: VecDeque<Vec<u8>>,
        tx_queue: VecDeque<Vec<u8>>,
    }

    impl VirtualTunDevice {
        fn new() -> Self {
            Self {
                rx_queue: VecDeque::with_capacity(256),
                tx_queue: VecDeque::with_capacity(256),
            }
        }
    }

    struct TunRxToken(Vec<u8>);
    impl RxToken for TunRxToken {
        fn consume<R, F>(self, f: F) -> R
        where
            F: FnOnce(&[u8]) -> R,
        {
            f(&self.0)
        }
    }

    struct TunTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
    impl<'a> TxToken for TunTxToken<'a> {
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

    impl Device for VirtualTunDevice {
        type RxToken<'a> = TunRxToken where Self: 'a;
        type TxToken<'a> = TunTxToken<'a> where Self: 'a;

        fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
            let pkt = self.rx_queue.pop_front()?;
            Some((TunRxToken(pkt), TunTxToken(&mut self.tx_queue)))
        }

        fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
            Some(TunTxToken(&mut self.tx_queue))
        }

        fn capabilities(&self) -> DeviceCapabilities {
            let mut caps = DeviceCapabilities::default();
            caps.medium = Medium::Ip;
            caps.max_transmission_unit = 1400;
            caps
        }
    }

    enum UpstreamMsg {
        Data(Vec<u8>),
        Eof,
        AbortRst,
    }

    struct TcpSession {
        handle: SocketHandle,
        to_upstream_tx: Option<mpsc::Sender<Vec<u8>>>,
        pending_to_upstream: VecDeque<Vec<u8>>,
        from_upstream_rx: mpsc::Receiver<UpstreamMsg>,
        pending_from_upstream: VecDeque<u8>,
        upstream_eof: bool,
        upstream_abort: bool,
        sent_fin: bool,
    }

    fn is_telegram_ip(ip: Ipv4Addr) -> bool {
        let oct = ip.octets();
        (oct[0] == 149 && oct[1] == 154) || (oct[0] == 91 && oct[1] == 108)
    }

    fn matches_hybrid_domain(domain: &str, mode: &str) -> bool {
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if d.is_empty() {
            return false;
        }
        if mode == "all_tun" {
            return true;
        }
        let is_tg = d == "web.telegram.org"
            || d == "telegram.org"
            || d.ends_with(".telegram.org")
            || d == "t.me"
            || d.ends_with(".t.me");
        if mode == "tg_only" {
            return is_tg;
        }
        is_tg
            || matches!(
                d.as_str(),
                "youtubei.googleapis.com"
                    | "www.youtube.com"
                    | "m.youtube.com"
                    | "youtube.com"
                    | "youtu.be"
                    | "yt3.ggpht.com"
                    | "i.ytimg.com"
            )
            || d.ends_with(".googlevideo.com")
            || d == "googlevideo.com"
            || d.ends_with(".c.youtube.com")
            || d.ends_with(".ggpht.com")
            || d.ends_with(".ytimg.com")
            || d.ends_with(".youtube.com")
    }

    fn should_route_via_hybrid(
        cfg: &HybridConfig,
        dst_ip: Ipv4Addr,
        domain_opt: Option<&str>,
    ) -> bool {
        if !cfg.enabled {
            return false;
        }
        if cfg.route_mode == "all_tun" || is_telegram_ip(dst_ip) {
            return true;
        }
        domain_opt
            .map(|d| matches_hybrid_domain(d, &cfg.route_mode))
            .unwrap_or(false)
    }

    fn enqueue_tun_write(
        tx: &mpsc::Sender<Vec<u8>>,
        device: &mut VirtualTunDevice,
        pkt: Vec<u8>,
    ) {
        if let Err(mpsc::error::TrySendError::Full(pkt_back)) = tx.try_send(pkt) {
            device.tx_queue.push_back(pkt_back);
        }
    }

    async fn reassemble_client_hello(
        mut first_payload: Vec<u8>,
        to_up_rx: &mut mpsc::Receiver<Vec<u8>>,
    ) -> Vec<u8> {
        if first_payload.len() >= 5 && first_payload[0] == 0x16 {
            let expected_len =
                5 + u16::from_be_bytes([first_payload[3], first_payload[4]]) as usize;
            let target_len = expected_len.min(4096);
            let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
            while first_payload.len() < target_len {
                match tokio::time::timeout_at(deadline, to_up_rx.recv()).await {
                    Ok(Some(more)) => first_payload.extend_from_slice(&more),
                    _ => break,
                }
            }
        }
        first_payload
    }

    pub async fn run_tun_loop(
        state: Arc<AppState>,
        tun_fd: i32,
        my_gen: u64,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), String> {
        // Set TUN fd to non-blocking + FD_CLOEXEC so child processes (ciadpi) never inherit /dev/tun
        unsafe {
            let flags = libc::fcntl(tun_fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(tun_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
            let fd_flags = libc::fcntl(tun_fd, libc::F_GETFD);
            if fd_flags >= 0 {
                libc::fcntl(tun_fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
            }
        }
        let tun_file = unsafe { File::from_raw_fd(tun_fd) };
        #[allow(deprecated)]
        let async_tun = AsyncFd::new(tun_file)
            .map_err(|e| format!("AsyncFd(tun_fd) failed: {e}"))?;

        let doh = state.doh_resolver.clone();

        let (tun_write_tx, mut tun_write_rx) = mpsc::channel::<Vec<u8>>(2048);
        let (tun_read_tx, mut tun_read_rx) = mpsc::channel::<Vec<u8>>(2048);
        let wake_notify = Arc::new(Notify::new());

        // Speed meter task
        let meter_state = state.clone();
        let mut meter_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut prev_rx = meter_state.rx_total.load(Ordering::Relaxed);
            let mut prev_tx = meter_state.tx_total.load(Ordering::Relaxed);
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        let cur_rx = meter_state.rx_total.load(Ordering::Relaxed);
                        let cur_tx = meter_state.tx_total.load(Ordering::Relaxed);
                        meter_state.rx_speed.store(cur_rx.saturating_sub(prev_rx), Ordering::Relaxed);
                        meter_state.tx_speed.store(cur_tx.saturating_sub(prev_tx), Ordering::Relaxed);
                        prev_rx = cur_rx;
                        prev_tx = cur_tx;
                        jni_bridge::emit_status_event();
                    }
                    _ = meter_shutdown.changed() => {
                        if *meter_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        // Dedicated TUN I/O task (drains edge-triggered reads & retries writes on WouldBlock)
        let io_state = state.clone();
        let mut io_shutdown = shutdown_rx.clone();
        let io_handle = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut pending_write: Option<Vec<u8>> = None;
            loop {
                if let Some(pkt) = pending_write.take() {
                    tokio::select! {
                        biased;
                        _ = io_shutdown.changed() => {
                            if *io_shutdown.borrow() {
                                break;
                            }
                        }
                        ready = async_tun.writable() => {
                            let Ok(mut guard) = ready else { break; };
                            match guard.try_io(|inner| inner.get_ref().write_all(&pkt)) {
                                Ok(Ok(())) => {
                                    io_state.rx_total.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                                }
                                Ok(Err(e)) => {
                                    diagnostics::record("WARN", "tun", format!("TUN write error: {e}"));
                                }
                                Err(_) => {
                                    pending_write = Some(pkt);
                                }
                            }
                        }
                    }
                    continue;
                }

                tokio::select! {
                    _ = io_shutdown.changed() => {
                        if *io_shutdown.borrow() {
                            break;
                        }
                    }
                    maybe_pkt = tun_write_rx.recv() => {
                        let Some(pkt) = maybe_pkt else { break; };
                        pending_write = Some(pkt);
                    }
                    ready = async_tun.readable() => {
                        let Ok(mut guard) = ready else { break; };
                        loop {
                            match guard.try_io(|inner| inner.get_ref().read(&mut buf)) {
                                Ok(Ok(n)) if n > 0 => {
                                    io_state.tx_total.fetch_add(n as u64, Ordering::Relaxed);
                                    let pkt = buf[..n].to_vec();
                                    if let Err(mpsc::error::TrySendError::Full(pkt_back)) = tun_read_tx.try_send(pkt) {
                                        drop(guard);
                                        tokio::select! {
                                            _ = io_shutdown.changed() => {
                                                if *io_shutdown.borrow() {
                                                    return;
                                                }
                                            }
                                            res = tun_read_tx.send(pkt_back) => {
                                                if res.is_err() {
                                                    return;
                                                }
                                            }
                                        }
                                        break;
                                    }
                                }
                                Ok(Ok(_)) => return,
                                Ok(Err(e)) => {
                                    diagnostics::record("ERROR", "tun", format!("TUN read error: {e}"));
                                    return;
                                }
                                Err(_) => break, // WouldBlock: epoll rearmed
                            }
                        }
                    }
                }
            }
        });

        // smoltcp Virtual Stack setup (gateway side 10.0.0.1/24; Android TUN is 10.0.0.2)
        let mut device = VirtualTunDevice::new();
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut device,
            SmolInstant::now(),
        );
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 24));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1));

        let mut sockets = SocketSet::new(vec![]);
        let mut tcp_sessions: HashMap<FlowKey, TcpSession> = HashMap::new();
        let mut udp_sessions: HashMap<FlowKey, mpsc::Sender<Vec<u8>>> = HashMap::new();
        let dns_sem = Arc::new(Semaphore::new(64));
        let yt_fallback_gate = Arc::new(Mutex::new(YoutubeFallbackGate::new(
            YT_FALLBACK_MIN_HOLD,
            YT_FALLBACK_RECOVERY_HOLD,
            YT_FALLBACK_DOUBLE_ZERO_RX_THRESHOLD,
        )));
        let yt_chain_gate = Arc::new(Mutex::new(YoutubeChainGate::new(
            YT_FALLBACK_MIN_HOLD,
            YT_FALLBACK_RECOVERY_HOLD,
            YT_FALLBACK_DOUBLE_ZERO_RX_THRESHOLD,
        )));

        if *shutdown_rx.borrow() || state.engine_gen.load(Ordering::SeqCst) != my_gen {
            drop(tun_write_tx);
            let _ = io_handle.await;
            return Ok(());
        }

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        state.connected_at_ms.store(now_ms, Ordering::Relaxed);
        *state.vpn_state.write().unwrap_or_else(|e| e.into_inner()) = VpnLifecycle::Connected;
        jni_bridge::emit_status_event();
        diagnostics::record("INFO", "tun", format!("TUN engine started (fd={tun_fd})"));

        let net_key = state.network.read().unwrap_or_else(|e| e.into_inner()).network_key.clone();
        let yt_pref = state
            .youtube_route_pref
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        doh.on_network_changed(&net_key);
        let rt_handle = tokio::runtime::Handle::current();
        state.warp.set_runtime_handle(Some(rt_handle.clone()));
        if crate::auto_tuner::should_eagerly_start_warp(
            state.is_local_only(),
            state.warp.is_enabled(),
            state.warp.is_discord_enabled(),
            &yt_pref,
        ) {
            state.warp.start_async(net_key);
        }
        state.byedpi.set_runtime_handle(Some(rt_handle));
        state.byedpi.start_async();

        let mut poll_tick = tokio::time::interval(Duration::from_millis(5));
        poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut prune_counter: u32 = 0;

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                Some(pkt) = tun_read_rx.recv() => {
                    handle_incoming_packet(
                        &pkt,
                        &state,
                        &doh,
                        &tun_write_tx,
                        &wake_notify,
                        &mut device,
                        &mut sockets,
                        &mut tcp_sessions,
                        &mut udp_sessions,
                        &dns_sem,
                        &yt_fallback_gate,
                        &yt_chain_gate,
                        my_gen,
                        &shutdown_rx,
                    );
                }
                _ = wake_notify.notified() => {}
                _ = poll_tick.tick() => {
                    prune_counter = prune_counter.wrapping_add(1);
                    if prune_counter.is_multiple_of(400) && !udp_sessions.is_empty() {
                        udp_sessions.retain(|_, tx| !tx.is_closed());
                    }
                }
            }

            // Drain any additional buffered packets before polling smoltcp
            while let Ok(pkt) = tun_read_rx.try_recv() {
                handle_incoming_packet(
                    &pkt,
                    &state,
                    &doh,
                    &tun_write_tx,
                    &wake_notify,
                    &mut device,
                    &mut sockets,
                    &mut tcp_sessions,
                    &mut udp_sessions,
                    &dns_sem,
                    &yt_fallback_gate,
                    &yt_chain_gate,
                    my_gen,
                    &shutdown_rx,
                );
            }

            let now = SmolInstant::now();
            iface.poll(now, &mut device, &mut sockets);

            // Pump TCP sessions <-> smoltcp sockets (lossless backpressure)
            let mut dead_flows = Vec::new();
            for (flow, sess) in tcp_sessions.iter_mut() {
                let sock = sockets.get_mut::<tcp::Socket>(sess.handle);

                // Flush any queued upstream chunks first
                if let Some(ref tx) = sess.to_upstream_tx {
                    while let Some(front) = sess.pending_to_upstream.pop_front() {
                        match tx.try_send(front) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(back)) => {
                                sess.pending_to_upstream.push_front(back);
                                break;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                sess.pending_to_upstream.clear();
                                break;
                            }
                        }
                    }
                }

                // Only read from smoltcp when upstream channel has capacity -> TCP window backpressure
                let upstream_ready = sess.pending_to_upstream.is_empty()
                    && sess
                        .to_upstream_tx
                        .as_ref()
                        .map(|tx| tx.capacity() > 0)
                        .unwrap_or(false);
                if upstream_ready && sock.can_recv() {
                    let mut out_chunk = Vec::new();
                    let _ = sock.recv(|data| {
                        out_chunk.extend_from_slice(data);
                        (data.len(), ())
                    });
                    if !out_chunk.is_empty() {
                        if let Some(ref tx) = sess.to_upstream_tx {
                            if let Err(mpsc::error::TrySendError::Full(back)) =
                                tx.try_send(out_chunk)
                            {
                                sess.pending_to_upstream.push_back(back);
                            }
                        }
                    }
                }

                if matches!(
                    sock.state(),
                    tcp::State::CloseWait | tcp::State::Closing | tcp::State::LastAck
                ) && !sock.can_recv()
                    && sess.pending_to_upstream.is_empty()
                {
                    sess.to_upstream_tx.take();
                }

                // Cap in-memory downstream buffer to 256 KiB so 1080p bursts flow smoothly with clean backpressure
                while sess.pending_from_upstream.len() < 262_144 {
                    match sess.from_upstream_rx.try_recv() {
                        Ok(UpstreamMsg::Data(chunk)) => sess.pending_from_upstream.extend(chunk),
                        Ok(UpstreamMsg::Eof) => {
                            sess.upstream_eof = true;
                            break;
                        }
                        Ok(UpstreamMsg::AbortRst) => {
                            sess.upstream_abort = true;
                            break;
                        }
                        Err(_) => break,
                    }
                }

                while !sess.pending_from_upstream.is_empty() && sock.can_send() {
                    let (a, b) = sess.pending_from_upstream.as_slices();
                    let slice = if !a.is_empty() { a } else { b };
                    if slice.is_empty() {
                        break;
                    }
                    match sock.send_slice(slice) {
                        Ok(sent) if sent > 0 => {
                            sess.pending_from_upstream.drain(..sent);
                        }
                        _ => break,
                    }
                }

                // Check closed sockets before aborting so smoltcp transmits RST during poll()
                if matches!(sock.state(), tcp::State::Closed | tcp::State::TimeWait) {
                    dead_flows.push(*flow);
                } else if sess.upstream_abort {
                    sock.abort();
                    sess.upstream_abort = false;
                } else if sess.upstream_eof
                    && sess.pending_from_upstream.is_empty()
                    && !sess.sent_fin
                {
                    sock.close();
                    sess.sent_fin = true;
                }
            }

            for flow in dead_flows {
                if let Some(sess) = tcp_sessions.remove(&flow) {
                    sockets.remove(sess.handle);
                }
            }

            // Poll again to flush newly queued responses
            iface.poll(SmolInstant::now(), &mut device, &mut sockets);
            while let Some(out_pkt) = device.tx_queue.pop_front() {
                match tun_write_tx.try_send(out_pkt) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(pkt_back)) => {
                        device.tx_queue.push_front(pkt_back);
                        tokio::task::yield_now().await;
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                }
            }
        }

        if state.engine_gen.load(Ordering::SeqCst) == my_gen {
            state.warp.stop();
            state.warp.set_runtime_handle(None);
            state.byedpi.stop_async().await;
            state.byedpi.set_runtime_handle(None);
        } else {
            state.byedpi.wait_stopped_async().await;
        }
        drop(tun_write_tx);
        let _ = io_handle.await;
        diagnostics::record("INFO", "tun", "TUN engine stopped cleanly");
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_byedpi_youtube_attempt(
        dst_ip: Ipv4Addr,
        dst_port: u16,
        domain_label: &str,
        byedpi: &crate::byedpi::ByeDpiManager,
        yt_chain_gate: &Arc<Mutex<YoutubeChainGate>>,
        deferred_first_payload: &mut Option<Vec<u8>>,
        to_up_rx: &mut mpsc::Receiver<Vec<u8>>,
        from_up_tx: &mpsc::Sender<UpstreamMsg>,
        wake: &Arc<Notify>,
        is_stopping: impl Fn() -> bool,
    ) -> StageStreamOutcome {
        if is_stopping() {
            return StageStreamOutcome::Stopping;
        }
        if byedpi.listen_port().is_none() {
            return StageStreamOutcome::Unavailable;
        }

        let initial_payload = match deferred_first_payload.take() {
            Some(buf) => buf,
            None => match to_up_rx.recv().await {
                Some(first_raw) => reassemble_client_hello(first_raw, to_up_rx).await,
                None => return StageStreamOutcome::ClientClosed,
            },
        };

        let mut replay = ZeroRxReplayState::new(
            Instant::now(),
            WARP_ZERO_RX_RETRY_WINDOW,
            WARP_REPLAY_BUF_MAX_BYTES,
        );
        replay.record_tx(&initial_payload);
        let mut payload_to_send = initial_payload;
        let mut counted_routed = false;
        let mut client_half_closed = false;

        for attempt in 0..2 {
            if is_stopping() {
                return StageStreamOutcome::Stopping;
            }
            let Some(port) = byedpi.listen_port() else {
                if let Some(fb) = replay.take_fallback_payload() {
                    if !fb.is_empty() {
                        *deferred_first_payload = Some(fb);
                    }
                }
                return if attempt == 0 {
                    StageStreamOutcome::Unavailable
                } else {
                    StageStreamOutcome::DoubleZeroRx
                };
            };

            // Pass IPv4 target so ciadpi uses our DoH-resolved IP and still applies -H rules on SNI/Host.
            let mut stream = match socks5::connect_via_socks5(
                "127.0.0.1",
                port,
                "",
                "",
                Socks5Target::Ipv4(dst_ip, dst_port),
            )
            .await
            {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    if !counted_routed {
                        counted_routed = true;
                        byedpi.record_flow_routed();
                    }
                    s
                }
                Err(err) => {
                    if is_stopping() {
                        return StageStreamOutcome::Stopping;
                    }
                    diagnostics::record(
                        "WARN",
                        "byedpi",
                        format!("ByeDPI SOCKS5 connect {domain_label}:{dst_port} attempt {} failed: {err}", attempt + 1),
                    );
                    if attempt == 0 && byedpi.listen_port().is_some() {
                        if let Some(retry_bytes) = replay.try_take_retry(Instant::now()) {
                            payload_to_send = retry_bytes;
                            continue;
                        }
                    }
                    if let Some(fb) = replay.take_fallback_payload() {
                        if !fb.is_empty() {
                            *deferred_first_payload = Some(fb);
                        }
                    }
                    return if byedpi.listen_port().is_none() && attempt == 0 {
                        StageStreamOutcome::Unavailable
                    } else {
                        StageStreamOutcome::DoubleZeroRx
                    };
                }
            };

            if !payload_to_send.is_empty() {
                if let Err(e) = stream.write_all(&payload_to_send).await {
                    if is_stopping() {
                        return StageStreamOutcome::Stopping;
                    }
                    diagnostics::record(
                        "WARN",
                        "byedpi",
                        format!("ByeDPI initial write {domain_label}:{dst_port} err: {e}"),
                    );
                    if attempt == 0 {
                        if let Some(retry_bytes) = replay.try_take_retry(Instant::now()) {
                            payload_to_send = retry_bytes;
                            continue;
                        }
                    }
                    if let Some(fb) = replay.take_fallback_payload() {
                        if !fb.is_empty() {
                            *deferred_first_payload = Some(fb);
                        }
                    }
                    return StageStreamOutcome::DoubleZeroRx;
                }
                let _ = stream.flush().await;
            }

            let (mut rd, mut wr) = stream.split();
            let mut read_buf = vec![0u8; 65536];
            let mut stream_rx_bytes: u64 = 0;
            let hello_deadline = tokio::time::Instant::now() + Duration::from_millis(2500);
            let mut failed_with_zero_rx = false;

            loop {
                tokio::select! {
                    _ = from_up_tx.closed() => {
                        return StageStreamOutcome::ClientClosed;
                    }
                    maybe_out = to_up_rx.recv(), if !client_half_closed => {
                        match maybe_out {
                            Some(data) => {
                                replay.record_tx(&data);
                                if wr.write_all(&data).await.is_err() {
                                    if stream_rx_bytes == 0 {
                                        failed_with_zero_rx = true;
                                    }
                                    break;
                                }
                            }
                            None => {
                                client_half_closed = true;
                                let _ = wr.shutdown().await;
                            }
                        }
                    }
                    _ = tokio::time::sleep_until(hello_deadline), if stream_rx_bytes == 0 => {
                        diagnostics::record(
                            "WARN",
                            "byedpi",
                            format!("ByeDPI {domain_label}:{dst_port} rx=0B timeout (attempt {})", attempt + 1),
                        );
                        failed_with_zero_rx = true;
                        break;
                    }
                    res = rd.read(&mut read_buf) => {
                        match res {
                            Ok(0) => {
                                if stream_rx_bytes == 0 {
                                    diagnostics::record(
                                        "WARN",
                                        "byedpi",
                                        format!("ByeDPI {domain_label}:{dst_port} EOF with rx=0B (attempt {})", attempt + 1),
                                    );
                                    failed_with_zero_rx = true;
                                }
                                break;
                            }
                            Err(e) => {
                                if stream_rx_bytes == 0 {
                                    diagnostics::record(
                                        "WARN",
                                        "byedpi",
                                        format!("ByeDPI {domain_label}:{dst_port} read err with rx=0B (attempt {}): {e}", attempt + 1),
                                    );
                                    failed_with_zero_rx = true;
                                }
                                break;
                            }
                            Ok(n) => {
                                if stream_rx_bytes == 0 {
                                    replay.on_rx();
                                    yt_chain_gate
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .record_byedpi_rx_success();
                                    diagnostics::record(
                                        "INFO",
                                        "byedpi",
                                        format!("ByeDPI {domain_label}:{dst_port} replied {n}B"),
                                    );
                                }
                                stream_rx_bytes += n as u64;
                                if from_up_tx.send(UpstreamMsg::Data(read_buf[..n].to_vec())).await.is_err() {
                                    return StageStreamOutcome::ClientClosed;
                                }
                                wake.notify_one();
                            }
                        }
                    }
                }
            }

            if !failed_with_zero_rx {
                let _ = from_up_tx.send(UpstreamMsg::Eof).await;
                wake.notify_one();
                return StageStreamOutcome::Completed;
            }

            if is_stopping() {
                return StageStreamOutcome::Stopping;
            }

            if attempt == 0 {
                if let Some(retry_bytes) = replay.try_take_retry(Instant::now()) {
                    diagnostics::record(
                        "INFO",
                        "byedpi",
                        format!("ByeDPI {domain_label}:{dst_port} retrying once after rx=0B"),
                    );
                    payload_to_send = retry_bytes;
                    continue;
                }
            }

            if let Some(fb) = replay.take_fallback_payload() {
                if !fb.is_empty() {
                    *deferred_first_payload = Some(fb);
                }
            }
            return StageStreamOutcome::DoubleZeroRx;
        }

        if let Some(fb) = replay.take_fallback_payload() {
            if !fb.is_empty() {
                *deferred_first_payload = Some(fb);
            }
        }
        StageStreamOutcome::DoubleZeroRx
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_local_dpi_youtube_attempt(
        dst_ip: Ipv4Addr,
        dst_port: u16,
        domain_label: &str,
        is_dead_subnet: bool,
        is_googlevideo: bool,
        strategy: &crate::state::DpiStrategy,
        doh_task: &Arc<DohResolver>,
        yt_chain_gate: &Arc<Mutex<YoutubeChainGate>>,
        deferred_first_payload: &mut Option<Vec<u8>>,
        to_up_rx: &mut mpsc::Receiver<Vec<u8>>,
        from_up_tx: &mpsc::Sender<UpstreamMsg>,
        wake: &Arc<Notify>,
        is_stopping: impl Fn() -> bool,
    ) -> LocalDpiOutcome {
        if is_stopping() {
            return LocalDpiOutcome::Stopping;
        }
        let remote = SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port));
        let Ok(tcp_sock) = TcpSocket::new_v4() else {
            return LocalDpiOutcome::FailedBeforeRx;
        };
        if !jni_bridge::protect_socket(tcp_sock.as_raw_fd()) {
            diagnostics::record("ERROR", "tcp", "protect_socket returned false");
            return LocalDpiOutcome::FailedBeforeRx;
        }
        if doh_task.should_limit_mss(dst_ip) {
            dpi_engine::set_tcp_maxseg(tcp_sock.as_raw_fd(), 120);
        }
        let connect_dur = if is_dead_subnet {
            Duration::from_millis(500)
        } else if is_googlevideo {
            Duration::from_millis(2500)
        } else {
            Duration::from_secs(6)
        };
        let mut stream = match tokio::time::timeout(connect_dur, tcp_sock.connect(remote)).await {
            Ok(Ok(s)) => {
                diagnostics::record("INFO", "tcp", format!("TCP_OPEN {remote} (yt local_dpi)"));
                s
            }
            Ok(Err(e)) => {
                if is_stopping() {
                    return LocalDpiOutcome::Stopping;
                }
                diagnostics::record("WARN", "tcp", format!("connect {remote} failed: {e}"));
                return LocalDpiOutcome::FailedBeforeRx;
            }
            Err(_) => {
                if is_stopping() {
                    return LocalDpiOutcome::Stopping;
                }
                diagnostics::record("WARN", "tcp", format!("connect {remote} timeout"));
                return LocalDpiOutcome::FailedBeforeRx;
            }
        };

        let initial_payload = match deferred_first_payload.take() {
            Some(buf) => buf,
            None => match to_up_rx.recv().await {
                Some(first_raw) => reassemble_client_hello(first_raw, to_up_rx).await,
                None => return LocalDpiOutcome::ClientClosed,
            },
        };

        let mut replay = ZeroRxReplayState::new(
            Instant::now(),
            WARP_ZERO_RX_RETRY_WINDOW,
            WARP_REPLAY_BUF_MAX_BYTES,
        );
        replay.record_tx(&initial_payload);

        if let Err(e) =
            dpi_engine::send_initial_payload(&mut stream, remote, &initial_payload, strategy).await
        {
            if is_stopping() {
                return LocalDpiOutcome::Stopping;
            }
            diagnostics::record("WARN", "tcp", format!("initial write {remote} err: {e}"));
            if let Some(fb) = replay.take_fallback_payload() {
                if !fb.is_empty() {
                    *deferred_first_payload = Some(fb);
                }
            }
            return LocalDpiOutcome::FailedBeforeRx;
        }

        let (mut rd, mut wr) = stream.split();
        let mut read_buf = vec![0u8; 65536];
        let mut logged_rx = false;
        let mut client_half_closed = false;
        let hello_wait_ms = if is_dead_subnet { 500 } else { 2500 };
        let hello_deadline = tokio::time::Instant::now() + Duration::from_millis(hello_wait_ms);
        loop {
            tokio::select! {
                _ = from_up_tx.closed() => {
                    return LocalDpiOutcome::ClientClosed;
                }
                maybe_out = to_up_rx.recv(), if !client_half_closed => {
                    match maybe_out {
                        Some(data) => {
                            replay.record_tx(&data);
                            if wr.write_all(&data).await.is_err() {
                                break;
                            }
                        }
                        None => {
                            client_half_closed = true;
                            let _ = wr.shutdown().await;
                        }
                    }
                }
                _ = tokio::time::sleep_until(hello_deadline), if !logged_rx => {
                    if is_stopping() {
                        return LocalDpiOutcome::Stopping;
                    }
                    diagnostics::record(
                        "WARN",
                        "tcp",
                        format!("local DPI {domain_label}:{dst_port} no ServerHello in {hello_wait_ms}ms"),
                    );
                    if let Some(fb) = replay.take_fallback_payload() {
                        if !fb.is_empty() {
                            *deferred_first_payload = Some(fb);
                        }
                    }
                    return LocalDpiOutcome::FailedBeforeRx;
                }
                res = rd.read(&mut read_buf) => {
                    match res {
                        Ok(0) => {
                            if !logged_rx {
                                if is_stopping() {
                                    return LocalDpiOutcome::Stopping;
                                }
                                if let Some(fb) = replay.take_fallback_payload() {
                                    if !fb.is_empty() {
                                        *deferred_first_payload = Some(fb);
                                    }
                                }
                                return LocalDpiOutcome::FailedBeforeRx;
                            }
                            break;
                        }
                        Err(e) => {
                            if !logged_rx {
                                if is_stopping() {
                                    return LocalDpiOutcome::Stopping;
                                }
                                diagnostics::record(
                                    "WARN",
                                    "tcp",
                                    format!("local DPI {domain_label}:{dst_port} read err: {e}"),
                                );
                                if let Some(fb) = replay.take_fallback_payload() {
                                    if !fb.is_empty() {
                                        *deferred_first_payload = Some(fb);
                                    }
                                }
                                return LocalDpiOutcome::FailedBeforeRx;
                            }
                            break;
                        }
                        Ok(n) => {
                            if !logged_rx {
                                logged_rx = true;
                                replay.on_rx();
                                yt_chain_gate
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .record_local_dpi_rx_success();
                                diagnostics::record(
                                    "INFO",
                                    "tcp",
                                    format!("local DPI {domain_label}:{dst_port} replied {n}B"),
                                );
                            }
                            if from_up_tx.send(UpstreamMsg::Data(read_buf[..n].to_vec())).await.is_err() {
                                return LocalDpiOutcome::ClientClosed;
                            }
                            wake.notify_one();
                        }
                    }
                }
            }
        }
        let _ = from_up_tx.send(UpstreamMsg::Eof).await;
        wake.notify_one();
        LocalDpiOutcome::Completed
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_incoming_packet(
        pkt: &[u8],
        state: &Arc<AppState>,
        doh: &Arc<DohResolver>,
        tun_write_tx: &mpsc::Sender<Vec<u8>>,
        wake_notify: &Arc<Notify>,
        device: &mut VirtualTunDevice,
        sockets: &mut SocketSet<'static>,
        tcp_sessions: &mut HashMap<FlowKey, TcpSession>,
        udp_sessions: &mut HashMap<FlowKey, mpsc::Sender<Vec<u8>>>,
        dns_sem: &Arc<Semaphore>,
        yt_fallback_gate: &Arc<Mutex<YoutubeFallbackGate>>,
        yt_chain_gate: &Arc<Mutex<YoutubeChainGate>>,
        my_gen: u64,
        shutdown_rx: &watch::Receiver<bool>,
    ) {
        if pkt.len() < 20 {
            return;
        }
        let version = pkt[0] >> 4;
        if version == 6 {
            // IPv6 blackholed intentionally so apps fall back to IPv4 TUN
            return;
        }
        if version != 4 {
            return;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return;
        }
        let proto = pkt[9];
        let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

        let (l4_src_port, l4_dst_port) = if (proto == 6 || proto == 17) && pkt.len() >= ihl + 4 {
            (
                Some(u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]])),
                Some(u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]])),
            )
        } else {
            (None, None)
        };
        if let Some(hit) = detect_tun_loop_packet(
            src_ip,
            dst_ip,
            l4_src_port,
            l4_dst_port,
            state.byedpi.active_or_starting_port(),
        ) {
            let count = state
                .byedpi
                .record_tun_loop_packet(hit == TunLoopGuardHit::CiadpiLoopbackPort);
            if count == 1 || count == 10 || count.is_multiple_of(100) {
                let kind = match hit {
                    TunLoopGuardHit::CiadpiLoopbackPort => "ciadpi_loopback_port",
                    TunLoopGuardHit::LoopbackPacket => "loopback_packet",
                };
                diagnostics::record(
                    "WARN",
                    "byedpi",
                    format!("TUN loop guard dropped {kind} (proto={proto}, total={count})"),
                );
            }
            return;
        }

        if proto == 17 && pkt.len() >= ihl + 8 {
            let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            let payload = &pkt[ihl + 8..];

            if dst_port == 53 {
                let Ok(permit) = dns_sem.clone().try_acquire_owned() else {
                    diagnostics::record(
                        "WARN",
                        "doh",
                        "UDP/53 concurrency limit reached (64); dropping DNS packet",
                    );
                    return;
                };
                let doh_clone = doh.clone();
                let warp_clone = state.warp.clone();
                let tx = tun_write_tx.clone();
                let query = payload.to_vec();
                tokio::spawn(async move {
                    let _permit = permit;
                    let resolved = tokio::time::timeout(Duration::from_secs(6), async {
                        let mut resp_dns = doh_clone.resolve_wire(&query).await?;
                        let is_servfail = resp_dns.len() >= 12 && (resp_dns[3] & 0x0F) == 2;
                        if is_servfail && warp_clone.is_ready() {
                            if let Some(tunnel_resp) =
                                warp_clone.resolve_dns_wire_via_tunnel(&query).await
                            {
                                doh_clone.record_external_response(&query, &tunnel_resp);
                                diagnostics::record(
                                    "INFO",
                                    "doh",
                                    format!(
                                        "DNS ok via MASQUE H2 fallback 1.1.1.1:53 ({}B)",
                                        tunnel_resp.len()
                                    ),
                                );
                                resp_dns = tunnel_resp;
                            }
                        }
                        Some(resp_dns)
                    })
                    .await;

                    match resolved {
                        Ok(Some(resp_dns)) => {
                            let resp_pkt =
                                build_ipv4_udp_packet(dst_ip, 53, src_ip, src_port, &resp_dns);
                            let _ = tx.send(resp_pkt).await;
                        }
                        Err(_) => {
                            diagnostics::record("WARN", "doh", "UDP/53 DNS task timed out (6s)");
                        }
                        Ok(None) => {}
                    }
                });
                return;
            }

            if dst_port == 443 && state.active_strategy.read().unwrap_or_else(|e| e.into_inner()).quic_drop {
                if let Some(icmp) = build_icmp_port_unreachable(pkt) {
                    enqueue_tun_write(tun_write_tx, device, icmp);
                    diagnostics::record(
                        "INFO",
                        "udp",
                        format!("QUIC UDP:443 -> {dst_ip}:443 dropped (ICMP 3/3)"),
                    );
                }
                return;
            }

            let flow = FlowKey {
                src_ip,
                src_port,
                dst_ip,
                dst_port,
            };
            if let Some(tx) = udp_sessions.get(&flow) {
                if tx.try_send(payload.to_vec()).is_ok() {
                    return;
                }
                udp_sessions.remove(&flow);
            }
            let (udp_tx, mut udp_rx) = mpsc::channel::<Vec<u8>>(64);
            let _ = udp_tx.try_send(payload.to_vec());
            udp_sessions.insert(flow, udp_tx);

            let tun_tx = tun_write_tx.clone();
            tokio::spawn(async move {
                let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
                    return;
                };
                if !jni_bridge::protect_socket(sock.as_raw_fd()) {
                    diagnostics::record("WARN", "udp", "protect_socket failed for UDP flow");
                    return;
                }
                let remote = SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port));
                if sock.connect(remote).await.is_err() {
                    return;
                }
                let mut recv_buf = vec![0u8; 2048];
                let idle = Duration::from_secs(30);
                loop {
                    tokio::select! {
                        biased;
                        maybe_data = udp_rx.recv() => {
                            let Some(data) = maybe_data else { break; };
                            if sock.send(&data).await.is_err() {
                                break;
                            }
                        }
                        res = tokio::time::timeout(idle, sock.recv(&mut recv_buf)) => {
                            match res {
                                Ok(Ok(n)) if n > 0 => {
                                    let resp = build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, &recv_buf[..n]);
                                    if tun_tx.send(resp).await.is_err() {
                                        break;
                                    }
                                }
                                _ => break,
                            }
                        }
                    }
                }
            });
            return;
        }

        if proto == 6 && pkt.len() >= ihl + 20 {
            let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            let flags = pkt[ihl + 13];
            let flow = FlowKey {
                src_ip,
                src_port,
                dst_ip,
                dst_port,
            };

            let is_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;
            if dst_ip == Ipv4Addr::new(10, 0, 0, 1) && dst_port != 53 {
                // Fast-reject Private DNS (853) or local TUN probes so Android falls back to UDP:53 DoH
                if is_syn {
                    if let Some(rst) = build_ipv4_tcp_rst(pkt) {
                        enqueue_tun_write(tun_write_tx, device, rst);
                    }
                }
                return;
            }

            if is_syn {
                if let Some(existing) = tcp_sessions.get(&flow) {
                    let st = sockets.get::<tcp::Socket>(existing.handle).state();
                    if matches!(
                        st,
                        tcp::State::Closed | tcp::State::TimeWait | tcp::State::FinWait2
                    ) {
                        if let Some(old) = tcp_sessions.remove(&flow) {
                            sockets.remove(old.handle);
                        }
                    }
                }
            }

            if is_syn && !tcp_sessions.contains_key(&flow) {
                let hybrid_cfg = state.hybrid_config.read().unwrap_or_else(|e| e.into_inner()).clone();
                let local_only = state.is_local_only();
                let warp_enabled = !local_only && state.warp.is_enabled();
                let byedpi_active = state.byedpi.is_running();
                let cached_domain = doh.lookup_domain(dst_ip);
                let syn_hybrid =
                    should_route_via_hybrid(&hybrid_cfg, dst_ip, cached_domain.as_deref());
                let syn_is_yt_domain = cached_domain
                    .as_deref()
                    .map(is_youtube_dpi_fallback_domain)
                    .unwrap_or(false)
                    || doh.is_googlevideo_ip(dst_ip);
                let syn_is_warp_domain = cached_domain
                    .as_deref()
                    .map(|d| state.warp.should_route_domain_via_warp(d))
                    .unwrap_or(false)
                    || doh.is_googlevideo_ip(dst_ip);
                let syn_warp = warp_enabled && !syn_hybrid && syn_is_warp_domain;
                let skip_dead_ip_rst = syn_hybrid
                    || (syn_warp && !DohResolver::is_dead_cache_subnet(dst_ip))
                    || (hybrid_cfg.disables_googlevideo_nxdomain()
                        && DohResolver::is_dead_cache_subnet(dst_ip));

                if !skip_dead_ip_rst && doh.is_dead_ip(dst_ip) {
                    if let Some(rst) = build_ipv4_tcp_rst(pkt) {
                        enqueue_tun_write(tun_write_tx, device, rst);
                    }
                    diagnostics::record(
                        "INFO",
                        "tcp",
                        format!("fast-fail cached TCP RST -> {dst_ip}:{dst_port} (0ms)"),
                    );
                    return;
                }

                let rx_buf = tcp::SocketBuffer::new(vec![0u8; 262_144]);
                let tx_buf = tcp::SocketBuffer::new(vec![0u8; 262_144]);
                let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                let listen_ep = IpListenEndpoint {
                    addr: Some(IpAddress::Ipv4(dst_ip)),
                    port: dst_port,
                };
                if sock.listen(listen_ep).is_ok() {
                    let handle = sockets.add(sock);
                    let (to_up_tx, mut to_up_rx) = mpsc::channel::<Vec<u8>>(256);
                    let (from_up_tx, from_up_rx) = mpsc::channel::<UpstreamMsg>(256);
                    tcp_sessions.insert(
                        flow,
                        TcpSession {
                            handle,
                            to_upstream_tx: Some(to_up_tx),
                            pending_to_upstream: VecDeque::new(),
                            from_upstream_rx: from_up_rx,
                            pending_from_upstream: VecDeque::new(),
                            upstream_eof: false,
                            upstream_abort: false,
                            sent_fin: false,
                        },
                    );

                    let strategy = state.active_strategy.read().unwrap_or_else(|e| e.into_inner()).clone();
                    let wake = wake_notify.clone();
                    let doh_task = doh.clone();
                    let warp_task = state.warp.clone();
                    let byedpi_task = state.byedpi.clone();
                    let state_task = state.clone();
                    let shutdown_task = shutdown_rx.clone();
                    let yt_gate_task = yt_fallback_gate.clone();
                    let yt_chain_task = yt_chain_gate.clone();
                    let current_net_key = state
                        .network
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .network_key
                        .clone();
                    let yt_route_pref = state
                        .youtube_route_pref
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    let prefer_local_yt_in_auto =
                        state.warp.is_auto_profile() && yt_route_pref.as_str() == "local_dpi";
                    let remote = SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port));
                    diagnostics::record("INFO", "tun", format!("TCP SYN -> {remote}"));
                    tokio::spawn(async move {
                        let mut deferred_first_payload: Option<Vec<u8>> = None;
                        let mut sni_domain: Option<String> = None;

                        // Sniff TLS ClientHello SNI when hybrid, WARP, or ByeDPI routing may apply
                        let need_sni_sniff = (hybrid_cfg.enabled && !syn_hybrid)
                            || ((warp_enabled || byedpi_active || local_only)
                                && !syn_is_yt_domain
                                && !syn_warp
                                && !syn_hybrid);
                        if need_sni_sniff && (dst_port == 443 || dst_port == 80) {
                            if let Ok(Some(initial_chunk)) = tokio::time::timeout(
                                Duration::from_millis(150),
                                to_up_rx.recv(),
                            )
                            .await
                            {
                                let assembled =
                                    reassemble_client_hello(initial_chunk, &mut to_up_rx).await;
                                if let Some((s, e)) = dpi_engine::find_tls_sni_range(&assembled) {
                                    sni_domain = Some(
                                        String::from_utf8_lossy(&assembled[s..e]).to_string(),
                                    );
                                }
                                deferred_first_payload = Some(assembled);
                            }
                        }

                        let effective_domain = sni_domain.clone().or(cached_domain);
                        let use_hybrid = should_route_via_hybrid(
                            &hybrid_cfg,
                            dst_ip,
                            effective_domain.as_deref(),
                        );
                        let local_only_now = state_task.is_local_only();
                        let warp_allowed = !local_only_now && warp_task.is_enabled();
                        let is_youtube_target = effective_domain
                            .as_deref()
                            .map(is_youtube_dpi_fallback_domain)
                            .unwrap_or(false)
                            || doh_task.is_googlevideo_ip(dst_ip);
                        let is_warp_target = effective_domain
                            .as_deref()
                            .map(|d| warp_task.should_route_domain_via_warp(d))
                            .unwrap_or(false)
                            || doh_task.is_googlevideo_ip(dst_ip);

                        let is_dead_subnet = DohResolver::is_dead_cache_subnet(dst_ip);
                        let mut is_googlevideo = !use_hybrid
                            && (doh_task.is_googlevideo_ip(dst_ip)
                                || effective_domain
                                    .as_deref()
                                    .map(|d| d.to_ascii_lowercase().contains("googlevideo"))
                                    .unwrap_or(false));

                        let tun_stopping = || {
                            is_tun_stopping(
                                state_task.engine_gen.load(Ordering::SeqCst),
                                my_gen,
                                *shutdown_task.borrow(),
                            )
                        };

                        let mut already_tried_local_dpi = false;
                        let mut escalated_to_warp = false;
                        let mut yt_starts_with_warp = false;

                        if !use_hybrid && is_youtube_target {
                            if tun_stopping() {
                                return;
                            }
                            let domain_label = effective_domain
                                .as_deref()
                                .unwrap_or("youtube")
                                .to_string();
                            let base_route =
                                YoutubeRouteStage::from_pref(&yt_route_pref, local_only_now);
                            let (active_stage, transition) = {
                                let mut gate = yt_chain_task
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                gate.sync_context(&current_net_key, base_route, local_only_now);
                                gate.evaluate_for_flow(
                                    Instant::now(),
                                    byedpi_task.is_running(),
                                    warp_allowed,
                                    tun_stopping(),
                                )
                            };
                            log_youtube_chain_transition(transition, &byedpi_task);

                            let stages = ordered_youtube_stages(active_stage, warp_allowed);
                            if stages.first() == Some(&YoutubeRouteStage::Warp) {
                                yt_starts_with_warp = true;
                            } else {
                                let mut proceed_to_local_dpi =
                                    active_stage == YoutubeRouteStage::LocalDpi;

                                if active_stage == YoutubeRouteStage::ByeDpi {
                                    match run_byedpi_youtube_attempt(
                                        dst_ip,
                                        dst_port,
                                        &domain_label,
                                        &byedpi_task,
                                        &yt_chain_task,
                                        &mut deferred_first_payload,
                                        &mut to_up_rx,
                                        &from_up_tx,
                                        &wake,
                                        tun_stopping,
                                    )
                                    .await
                                    {
                                        StageStreamOutcome::Completed
                                        | StageStreamOutcome::ClientClosed
                                        | StageStreamOutcome::Stopping => return,
                                        StageStreamOutcome::Unavailable => {
                                            byedpi_task.record_flow_fallback();
                                            let tr = yt_chain_task
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .record_byedpi_unavailable(
                                                    Instant::now(),
                                                    tun_stopping(),
                                                );
                                            log_youtube_chain_transition(tr, &byedpi_task);
                                            proceed_to_local_dpi = true;
                                        }
                                        StageStreamOutcome::DoubleZeroRx => {
                                            byedpi_task.record_flow_fallback();
                                            let tr = yt_chain_task
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .record_byedpi_double_zero_rx(
                                                    Instant::now(),
                                                    tun_stopping(),
                                                );
                                            log_youtube_chain_transition(tr, &byedpi_task);
                                            diagnostics::record(
                                                "WARN",
                                                "byedpi",
                                                format!(
                                                    "ByeDPI {domain_label}:{dst_port} double rx=0B -> built-in local DPI"
                                                ),
                                            );
                                            proceed_to_local_dpi = true;
                                        }
                                    }
                                }

                                if proceed_to_local_dpi {
                                    already_tried_local_dpi = true;
                                    match run_local_dpi_youtube_attempt(
                                        dst_ip,
                                        dst_port,
                                        &domain_label,
                                        is_dead_subnet,
                                        is_googlevideo,
                                        &strategy,
                                        &doh_task,
                                        &yt_chain_task,
                                        &mut deferred_first_payload,
                                        &mut to_up_rx,
                                        &from_up_tx,
                                        &wake,
                                        tun_stopping,
                                    )
                                    .await
                                    {
                                        LocalDpiOutcome::Completed
                                        | LocalDpiOutcome::ClientClosed
                                        | LocalDpiOutcome::Stopping => return,
                                        LocalDpiOutcome::FailedBeforeRx => {
                                            if warp_allowed {
                                                let tr = yt_chain_task
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner())
                                                    .record_local_dpi_failure(
                                                        Instant::now(),
                                                        tun_stopping(),
                                                        warp_allowed,
                                                    );
                                                log_youtube_chain_transition(tr, &byedpi_task);
                                                diagnostics::record(
                                                    "WARN",
                                                    "tcp",
                                                    format!(
                                                        "local DPI {domain_label}:{dst_port} failed -> WARP fallback"
                                                    ),
                                                );
                                                escalated_to_warp = true;
                                            } else {
                                                if local_only_now {
                                                    byedpi_task.record_local_only_failed_flow();
                                                }
                                                if is_dead_subnet {
                                                    doh_task.blacklist_ip(dst_ip);
                                                    let _ =
                                                        from_up_tx.send(UpstreamMsg::AbortRst).await;
                                                } else if is_googlevideo {
                                                    doh_task.record_googlevideo_failure(dst_ip);
                                                    let _ =
                                                        from_up_tx.send(UpstreamMsg::AbortRst).await;
                                                } else {
                                                    let _ = from_up_tx.send(UpstreamMsg::Eof).await;
                                                }
                                                wake.notify_one();
                                                return;
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        let use_warp = !use_hybrid
                            && warp_allowed
                            && (escalated_to_warp
                                || (!is_youtube_target && is_warp_target)
                                || (is_youtube_target && yt_starts_with_warp));

                        if use_warp {
                            if !warp_task.is_running() {
                                warp_task.start_async(current_net_key.clone());
                            }
                            let domain_label = effective_domain
                                .as_deref()
                                .unwrap_or("youtube")
                                .to_string();
                            let is_media_stream = doh_task.is_googlevideo_ip(dst_ip)
                                || domain_label.to_ascii_lowercase().contains("googlevideo");
                            let is_yt_fallback = !already_tried_local_dpi
                                && (is_youtube_dpi_fallback_domain(&domain_label)
                                    || is_media_stream);
                            let engine_stopping = || {
                                is_engine_stopping(
                                    state_task.engine_gen.load(Ordering::SeqCst),
                                    my_gen,
                                    *shutdown_task.borrow(),
                                    warp_task.is_running(),
                                )
                            };

                            if engine_stopping() {
                                return;
                            }

                            let mut skip_warp_for_local_dpi = false;
                            if is_yt_fallback {
                                let reset_for_net = yt_gate_task
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .sync_network(&current_net_key);
                                if reset_for_net {
                                    warp_task.set_yt_fallback_gate_active(false);
                                }
                            }
                            if is_yt_fallback && prefer_local_yt_in_auto && !escalated_to_warp {
                                warp_task.record_local_dpi_fallback();
                                skip_warp_for_local_dpi = true;
                            } else if is_yt_fallback {
                                let (use_local, transition) = {
                                    let mut gate = yt_gate_task
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    if gate.is_in_local_dpi() {
                                        gate.evaluate(Instant::now(), warp_task.is_ready())
                                    } else {
                                        (false, YoutubeFallbackTransition::None)
                                    }
                                };
                                log_youtube_fallback_transition(transition, &warp_task);
                                if use_local {
                                    warp_task.record_local_dpi_fallback();
                                    skip_warp_for_local_dpi = true;
                                }
                            }

                            if !skip_warp_for_local_dpi && !warp_task.is_ready() {
                                let _ = warp_task.wait_until_ready(Duration::from_secs(6)).await;
                                if engine_stopping() {
                                    return;
                                }
                                if !warp_task.is_ready() && is_yt_fallback {
                                    let (_, transition) = yt_gate_task
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .evaluate_if_active(Instant::now(), false, engine_stopping());
                                    log_youtube_fallback_transition(transition, &warp_task);
                                    warp_task.record_local_dpi_fallback();
                                    diagnostics::record(
                                        "WARN",
                                        "warp",
                                        format!("WARP {domain_label}:{dst_port} pool unhealthy -> local DPI fallback"),
                                    );
                                    skip_warp_for_local_dpi = true;
                                }
                            }

                            let warp_conn = if skip_warp_for_local_dpi {
                                None
                            } else {
                                let mut conn = warp_task
                                    .connect_tcp(dst_ip, dst_port, is_media_stream)
                                    .await;
                                if engine_stopping() {
                                    return;
                                }
                                if let Err(ref first_err) = conn {
                                    if warp::is_retryable_warp_connect_err(first_err) {
                                        diagnostics::record(
                                            "INFO",
                                            "warp",
                                            format!("WARP {domain_label}:{dst_port} retrying once after rotation ({first_err})"),
                                        );
                                        let _ = warp_task
                                            .wait_until_ready(Duration::from_millis(3500))
                                            .await;
                                        if engine_stopping() {
                                            return;
                                        }
                                        conn = warp_task
                                            .connect_tcp(dst_ip, dst_port, is_media_stream)
                                            .await;
                                        if engine_stopping() {
                                            return;
                                        }
                                    }
                                }
                                Some(conn)
                            };

                            if let Some(warp_conn) = warp_conn {
                                match warp_conn {
                                    Ok(mut wstream) => {
                                        let mut current_worker_id = wstream.worker_id.clone();
                                        let mut replay = ZeroRxReplayState::new(
                                            Instant::now(),
                                            WARP_ZERO_RX_RETRY_WINDOW,
                                            WARP_REPLAY_BUF_MAX_BYTES,
                                        );
                                        diagnostics::record(
                                            "INFO",
                                            "warp",
                                            format!("WARP -> {domain_label}:{dst_port} ({dst_ip})"),
                                        );
                                        if let Some(first_payload) = deferred_first_payload.take() {
                                            replay.record_tx(&first_payload);
                                            if wstream.to_warp_tx.send(first_payload).await.is_err() {
                                                let _ = from_up_tx.send(UpstreamMsg::AbortRst).await;
                                                wake.notify_one();
                                                return;
                                            }
                                            wstream.wake.notify_one();
                                        }

                                        let mut logged_rx = false;
                                        let mut stream_rx_bytes: u64 = 0;
                                        let mut client_half_closed = false;
                                        let mut clean_eof = false;
                                        let mut client_closed = false;
                                        let mut fall_back_to_local_dpi = false;
                                        loop {
                                            tokio::select! {
                                                _ = from_up_tx.closed() => {
                                                    client_closed = true;
                                                    break;
                                                }
                                                maybe_out = to_up_rx.recv(), if !client_half_closed => {
                                                    match maybe_out {
                                                        Some(data) => {
                                                            replay.record_tx(&data);
                                                            if wstream.to_warp_tx.send(data).await.is_err() {
                                                                break;
                                                            }
                                                            wstream.wake.notify_one();
                                                        }
                                                        None => {
                                                            client_half_closed = true;
                                                            let (dummy_tx, _) = mpsc::channel(1);
                                                            let _ = std::mem::replace(&mut wstream.to_warp_tx, dummy_tx);
                                                            wstream.wake.notify_one();
                                                        }
                                                    }
                                                }
                                                maybe_in = wstream.from_warp_rx.recv() => {
                                                    match maybe_in {
                                                        Some(WarpStreamMsg::Data(chunk)) => {
                                                            stream_rx_bytes += chunk.len() as u64;
                                                            replay.on_rx();
                                                            if !logged_rx {
                                                                logged_rx = true;
                                                                if is_yt_fallback {
                                                                    yt_gate_task
                                                                        .lock()
                                                                        .unwrap_or_else(|e| e.into_inner())
                                                                        .record_warp_rx_success();
                                                                }
                                                                diagnostics::record(
                                                                    "INFO",
                                                                    "warp",
                                                                    format!("WARP {domain_label}:{dst_port} replied {}B", chunk.len()),
                                                                );
                                                            }
                                                            if from_up_tx.send(UpstreamMsg::Data(chunk)).await.is_err() {
                                                                return;
                                                            }
                                                            wake.notify_one();
                                                        }
                                                        Some(WarpStreamMsg::Reset) => {
                                                            if engine_stopping() {
                                                                return;
                                                            }
                                                            if stream_rx_bytes == 0 {
                                                                if let Some(replay_bytes) = replay.try_take_retry(Instant::now()) {
                                                                    let exclude = if current_worker_id.is_empty() {
                                                                        None
                                                                    } else {
                                                                        Some(current_worker_id.as_str())
                                                                    };
                                                                    match warp_task
                                                                        .connect_tcp_excluding(
                                                                            dst_ip,
                                                                            dst_port,
                                                                            is_media_stream,
                                                                            exclude,
                                                                        )
                                                                        .await
                                                                    {
                                                                        Ok(mut retry_stream) => {
                                                                            let next_worker = retry_stream.worker_id.clone();
                                                                            diagnostics::record(
                                                                                "INFO",
                                                                                "warp",
                                                                                format!(
                                                                                    "WARP {domain_label}:{dst_port} zero-RX reset on {current_worker_id} -> retrying once on {next_worker} (replay={}B)",
                                                                                    replay_bytes.len()
                                                                                ),
                                                                            );
                                                                            let send_ok = if replay_bytes.is_empty() {
                                                                                true
                                                                            } else {
                                                                                retry_stream.to_warp_tx.send(replay_bytes).await.is_ok()
                                                                            };
                                                                            if send_ok {
                                                                                if client_half_closed {
                                                                                    let (dummy_tx, _) = mpsc::channel(1);
                                                                                    let _ = std::mem::replace(&mut retry_stream.to_warp_tx, dummy_tx);
                                                                                }
                                                                                retry_stream.wake.notify_one();
                                                                                wstream = retry_stream;
                                                                                current_worker_id = next_worker;
                                                                                continue;
                                                                            }
                                                                            diagnostics::record(
                                                                                "WARN",
                                                                                "warp",
                                                                                format!("WARP {domain_label}:{dst_port} replay write failed on {next_worker}"),
                                                                            );
                                                                        }
                                                                        Err(retry_err) => {
                                                                            diagnostics::record(
                                                                                "WARN",
                                                                                "warp",
                                                                                format!("WARP {domain_label}:{dst_port} reset after rx=0B on {current_worker_id}; retry failed ({retry_err})"),
                                                                            );
                                                                        }
                                                                    }
                                                                }

                                                                if engine_stopping() {
                                                                    return;
                                                                }
                                                                if is_yt_fallback {
                                                                    if let Some(fallback_payload) = replay.take_fallback_payload() {
                                                                        let transition = yt_gate_task
                                                                            .lock()
                                                                            .unwrap_or_else(|e| e.into_inner())
                                                                            .record_double_zero_rx_if_active(Instant::now(), engine_stopping());
                                                                        log_youtube_fallback_transition(transition, &warp_task);
                                                                        warp_task.record_local_dpi_fallback();
                                                                        diagnostics::record(
                                                                            "WARN",
                                                                            "warp",
                                                                            format!(
                                                                                "WARP {domain_label}:{dst_port} double/unrecoverable rx=0B -> local DPI fallback (replay={}B)",
                                                                                fallback_payload.len()
                                                                            ),
                                                                        );
                                                                        if !fallback_payload.is_empty() {
                                                                            deferred_first_payload = Some(fallback_payload);
                                                                        }
                                                                        fall_back_to_local_dpi = true;
                                                                        break;
                                                                    }
                                                                }
                                                            }
                                                            diagnostics::record(
                                                                "WARN",
                                                                "warp",
                                                                format!("WARP {domain_label}:{dst_port} reset after rx={stream_rx_bytes}B -> TCP RST"),
                                                            );
                                                            let _ = from_up_tx.send(UpstreamMsg::AbortRst).await;
                                                            wake.notify_one();
                                                            return;
                                                        }
                                                        Some(WarpStreamMsg::Eof) => {
                                                            clean_eof = true;
                                                            break;
                                                        }
                                                        None => {
                                                            break;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        if fall_back_to_local_dpi {
                                            // Fall through into local DPI-split path with restored deferred_first_payload
                                        } else {
                                            if client_closed {
                                                return;
                                            }
                                            if clean_eof {
                                                let _ = from_up_tx.send(UpstreamMsg::Eof).await;
                                            } else {
                                                let _ = from_up_tx.send(UpstreamMsg::AbortRst).await;
                                            }
                                            wake.notify_one();
                                            return;
                                        }
                                    }
                                    Err(err) => {
                                        if engine_stopping() {
                                            return;
                                        }
                                        if is_yt_fallback {
                                            let (_, transition) = yt_gate_task
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .evaluate_if_active(
                                                    Instant::now(),
                                                    warp_task.is_ready(),
                                                    engine_stopping(),
                                                );
                                            log_youtube_fallback_transition(transition, &warp_task);
                                            warp_task.record_local_dpi_fallback();
                                            diagnostics::record(
                                                "WARN",
                                                "warp",
                                                format!("WARP {domain_label}:{dst_port} failed ({err}) -> local DPI fallback"),
                                            );
                                        } else {
                                            diagnostics::record(
                                                "WARN",
                                                "warp",
                                                format!("WARP {domain_label}:{dst_port} failed ({err}) -> TCP RST (no local DPI fallback)"),
                                            );
                                            let _ = from_up_tx.send(UpstreamMsg::AbortRst).await;
                                            wake.notify_one();
                                            return;
                                        }
                                    }
                                }
                            }
                        }

                        let mut stream = if use_hybrid {
                            let target = match effective_domain.clone() {
                                Some(domain) => Socks5Target::Domain(domain, dst_port),
                                None => Socks5Target::Ipv4(dst_ip, dst_port),
                            };
                            let target_desc = match &target {
                                Socks5Target::Domain(d, p) => format!("{d}:{p}"),
                                Socks5Target::Ipv4(ip, p) => format!("{ip}:{p}"),
                            };
                            match socks5::connect_via_socks5(
                                &hybrid_cfg.host,
                                hybrid_cfg.port,
                                &hybrid_cfg.username,
                                &hybrid_cfg.password,
                                target,
                            )
                            .await
                            {
                                Ok(s) => {
                                    let _ = s.set_nodelay(true);
                                    diagnostics::record(
                                        "INFO",
                                        "hybrid",
                                        format!(
                                            "SOCKS5 -> {target_desc} via {}:{}",
                                            hybrid_cfg.host, hybrid_cfg.port
                                        ),
                                    );
                                    s
                                }
                                Err(err) => {
                                    diagnostics::record(
                                        "WARN",
                                        "hybrid",
                                        format!(
                                            "SOCKS5 {target_desc} via {}:{} failed: {err}",
                                            hybrid_cfg.host, hybrid_cfg.port
                                        ),
                                    );
                                    let _ = from_up_tx.send(UpstreamMsg::AbortRst).await;
                                    wake.notify_one();
                                    return;
                                }
                            }
                        } else {
                            let Ok(tcp_sock) = TcpSocket::new_v4() else {
                                let _ = from_up_tx.send(UpstreamMsg::Eof).await;
                                wake.notify_one();
                                return;
                            };
                            if !jni_bridge::protect_socket(tcp_sock.as_raw_fd()) {
                                diagnostics::record(
                                    "ERROR",
                                    "tcp",
                                    "protect_socket returned false",
                                );
                                let _ = from_up_tx.send(UpstreamMsg::Eof).await;
                                wake.notify_one();
                                return;
                            }
                            if doh_task.should_limit_mss(dst_ip) {
                                // Limit SYN MSS to 120 bytes ONLY for www.youtube.com / youtubei.googleapis.com APIs
                                dpi_engine::set_tcp_maxseg(tcp_sock.as_raw_fd(), 120);
                            }
                            let connect_dur = if is_dead_subnet {
                                Duration::from_millis(500)
                            } else if is_googlevideo {
                                Duration::from_millis(2500)
                            } else {
                                Duration::from_secs(8)
                            };
                            match tokio::time::timeout(connect_dur, tcp_sock.connect(remote)).await {
                                Ok(Ok(s)) => {
                                    diagnostics::record("INFO", "tcp", format!("TCP_OPEN {remote}"));
                                    s
                                }
                                Ok(Err(e)) => {
                                    diagnostics::record(
                                        "WARN",
                                        "tcp",
                                        format!("connect {remote} failed: {e}"),
                                    );
                                    if is_dead_subnet {
                                        doh_task.blacklist_ip(dst_ip);
                                        let _ = from_up_tx.send(UpstreamMsg::AbortRst).await;
                                    } else if is_googlevideo {
                                        doh_task.record_googlevideo_failure(dst_ip);
                                        let _ = from_up_tx.send(UpstreamMsg::AbortRst).await;
                                    } else {
                                        let _ = from_up_tx.send(UpstreamMsg::Eof).await;
                                    }
                                    wake.notify_one();
                                    return;
                                }
                                Err(_) => {
                                    diagnostics::record(
                                        "WARN",
                                        "tcp",
                                        format!("connect {remote} timeout"),
                                    );
                                    if is_dead_subnet {
                                        doh_task.blacklist_ip(dst_ip);
                                        let _ = from_up_tx.send(UpstreamMsg::AbortRst).await;
                                    } else if is_googlevideo {
                                        doh_task.record_googlevideo_failure(dst_ip);
                                        let _ = from_up_tx.send(UpstreamMsg::AbortRst).await;
                                    } else {
                                        let _ = from_up_tx.send(UpstreamMsg::Eof).await;
                                    }
                                    wake.notify_one();
                                    return;
                                }
                            }
                        };

                        let mut read_buf = vec![0u8; 65536];
                        if let Some(first_payload) = deferred_first_payload.take() {
                            if use_hybrid {
                                diagnostics::record(
                                    "INFO",
                                    "hybrid",
                                    format!("SOCKS5 {remote}, initial {}B", first_payload.len()),
                                );
                                if let Err(e) = stream.write_all(&first_payload).await {
                                    diagnostics::record(
                                        "WARN",
                                        "hybrid",
                                        format!("SOCKS5 initial write {remote} err: {e}"),
                                    );
                                    let _ = from_up_tx.send(UpstreamMsg::AbortRst).await;
                                    wake.notify_one();
                                    return;
                                }
                                let _ = stream.flush().await;
                            } else if let Err(e) = dpi_engine::send_initial_payload(
                                &mut stream,
                                remote,
                                &first_payload,
                                &strategy,
                            )
                            .await
                            {
                                diagnostics::record(
                                    "WARN",
                                    "tcp",
                                    format!("initial write {remote} err: {e}"),
                                );
                                if is_dead_subnet {
                                    doh_task.blacklist_ip(dst_ip);
                                    let _ = from_up_tx.send(UpstreamMsg::AbortRst).await;
                                } else if is_googlevideo {
                                    doh_task.record_googlevideo_failure(dst_ip);
                                    let _ = from_up_tx.send(UpstreamMsg::AbortRst).await;
                                } else {
                                    let _ = from_up_tx.send(UpstreamMsg::Eof).await;
                                }
                                wake.notify_one();
                                return;
                            }
                        } else {
                            // Handle initial outbound payload before splitting stream
                            loop {
                                tokio::select! {
                                    maybe_out = to_up_rx.recv() => {
                                        let Some(first_raw) = maybe_out else {
                                            let _ = from_up_tx.send(UpstreamMsg::Eof).await;
                                            wake.notify_one();
                                            return;
                                        };
                                        let first_payload = reassemble_client_hello(first_raw, &mut to_up_rx).await;
                                        if !use_hybrid {
                                            if let Some((s, e)) = dpi_engine::find_tls_sni_range(&first_payload) {
                                                let sni = String::from_utf8_lossy(&first_payload[s..e]).to_ascii_lowercase();
                                                if sni.contains("googlevideo") {
                                                    is_googlevideo = true;
                                                }
                                            }
                                            diagnostics::record(
                                                "INFO",
                                                "tcp",
                                                format!("connected {remote}, initial {}B", first_payload.len()),
                                            );
                                            if let Err(e) = dpi_engine::send_initial_payload(&mut stream, remote, &first_payload, &strategy).await {
                                                diagnostics::record("WARN", "tcp", format!("initial write {remote} err: {e}"));
                                                if is_dead_subnet {
                                                    doh_task.blacklist_ip(dst_ip);
                                                    let _ = from_up_tx.send(UpstreamMsg::AbortRst).await;
                                                } else if is_googlevideo {
                                                    doh_task.record_googlevideo_failure(dst_ip);
                                                    let _ = from_up_tx.send(UpstreamMsg::AbortRst).await;
                                                } else {
                                                    let _ = from_up_tx.send(UpstreamMsg::Eof).await;
                                                }
                                                wake.notify_one();
                                                return;
                                            }
                                        } else {
                                            if let Err(e) = stream.write_all(&first_payload).await {
                                                diagnostics::record("WARN", "hybrid", format!("SOCKS5 initial write {remote} err: {e}"));
                                                let _ = from_up_tx.send(UpstreamMsg::AbortRst).await;
                                                wake.notify_one();
                                                return;
                                            }
                                            let _ = stream.flush().await;
                                        }
                                        break;
                                    }
                                    ready = stream.readable() => {
                                        if ready.is_err() {
                                            let _ = from_up_tx.send(UpstreamMsg::Eof).await;
                                            wake.notify_one();
                                            return;
                                        }
                                        match stream.try_read(&mut read_buf) {
                                            Ok(0) => {
                                                let _ = from_up_tx.send(UpstreamMsg::Eof).await;
                                                wake.notify_one();
                                                return;
                                            }
                                            Ok(n) => {
                                                if from_up_tx.send(UpstreamMsg::Data(read_buf[..n].to_vec())).await.is_err() {
                                                    return;
                                                }
                                                wake.notify_one();
                                            }
                                            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                                            Err(_) => {
                                                let _ = from_up_tx.send(UpstreamMsg::Eof).await;
                                                wake.notify_one();
                                                return;
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        let (mut rd, mut wr) = stream.split();
                        let mut logged_rx = false;
                        let mut client_half_closed = false;
                        let hello_wait_ms = if is_dead_subnet { 500 } else { 2500 };
                        let hello_deadline =
                            tokio::time::Instant::now() + Duration::from_millis(hello_wait_ms);
                        loop {
                            let wait_hello_timeout =
                                !logged_rx && !use_hybrid && (is_dead_subnet || is_googlevideo);
                            tokio::select! {
                                maybe_out = to_up_rx.recv(), if !client_half_closed => {
                                    match maybe_out {
                                        Some(data) => {
                                            if wr.write_all(&data).await.is_err() {
                                                break;
                                            }
                                        }
                                        None => {
                                            client_half_closed = true;
                                            let _ = wr.shutdown().await;
                                        }
                                    }
                                }
                                _ = tokio::time::sleep_until(hello_deadline), if wait_hello_timeout => {
                                    if is_dead_subnet {
                                        doh_task.blacklist_ip(dst_ip);
                                        diagnostics::record(
                                            "WARN",
                                            "tcp",
                                            format!("fast-fail {remote} (dead subnet, no ServerHello in 500ms) -> TCP RST + 10m blacklist"),
                                        );
                                    } else {
                                        doh_task.record_googlevideo_failure(dst_ip);
                                        diagnostics::record(
                                            "WARN",
                                            "tcp",
                                            format!("fast-fail {remote} (no ServerHello in 2500ms) -> TCP RST"),
                                        );
                                    }
                                    let _ = from_up_tx.send(UpstreamMsg::AbortRst).await;
                                    wake.notify_one();
                                    return;
                                }
                                res = rd.read(&mut read_buf) => {
                                    match res {
                                        Ok(0) => {
                                            if !logged_rx && !use_hybrid && (is_dead_subnet || is_googlevideo) {
                                                if is_dead_subnet {
                                                    doh_task.blacklist_ip(dst_ip);
                                                } else if is_googlevideo {
                                                    doh_task.record_googlevideo_failure(dst_ip);
                                                }
                                                diagnostics::record(
                                                    "WARN",
                                                    "tcp",
                                                    format!("fast-fail {remote} (EOF before ServerHello) -> TCP RST"),
                                                );
                                                let _ = from_up_tx.send(UpstreamMsg::AbortRst).await;
                                                wake.notify_one();
                                                return;
                                            }
                                            break;
                                        }
                                        Err(e) => {
                                            if !logged_rx {
                                                diagnostics::record("WARN", "tcp", format!("upstream {remote} read err: {e}"));
                                                if !use_hybrid && (is_dead_subnet || is_googlevideo) {
                                                    if is_dead_subnet {
                                                        doh_task.blacklist_ip(dst_ip);
                                                    } else if is_googlevideo {
                                                        doh_task.record_googlevideo_failure(dst_ip);
                                                    }
                                                    let _ = from_up_tx.send(UpstreamMsg::AbortRst).await;
                                                    wake.notify_one();
                                                    return;
                                                }
                                            }
                                            break;
                                        }
                                        Ok(n) => {
                                            if !logged_rx {
                                                logged_rx = true;
                                                diagnostics::record("INFO", "tcp", format!("upstream {remote} replied {n}B"));
                                            }
                                            if from_up_tx.send(UpstreamMsg::Data(read_buf[..n].to_vec())).await.is_err() {
                                                break;
                                            }
                                            wake.notify_one();
                                        }
                                    }
                                }
                            }
                        }
                        let _ = from_up_tx.send(UpstreamMsg::Eof).await;
                        wake.notify_one();
                    });
                }
            }

            if tcp_sessions.contains_key(&flow) {
                device.rx_queue.push_back(pkt.to_vec());
            }
        }
    }
}

#[cfg(unix)]
enum StageStreamOutcome {
    Completed,
    ClientClosed,
    Stopping,
    Unavailable,
    DoubleZeroRx,
}

#[cfg(unix)]
enum LocalDpiOutcome {
    Completed,
    ClientClosed,
    Stopping,
    FailedBeforeRx,
}

#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum YoutubeRouteStage {
    ByeDpi,
    LocalDpi,
    Warp,
}

#[cfg_attr(not(unix), allow(dead_code))]
impl YoutubeRouteStage {
    pub(crate) fn from_pref(pref: &str, local_only: bool) -> Self {
        match pref {
            "local_dpi" => Self::LocalDpi,
            "warp" if !local_only => Self::Warp,
            _ => Self::ByeDpi,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::ByeDpi => "byedpi",
            Self::LocalDpi => "local_dpi",
            Self::Warp => "warp",
        }
    }
}

/// Ordered attempt chain for a YouTube TCP stream starting at `active_stage`.
/// When `warp_allowed` is false (e.g. `local_only == true`), `Warp` is never included.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn ordered_youtube_stages(
    active_stage: YoutubeRouteStage,
    warp_allowed: bool,
) -> Vec<YoutubeRouteStage> {
    match active_stage {
        YoutubeRouteStage::ByeDpi => {
            if warp_allowed {
                vec![
                    YoutubeRouteStage::ByeDpi,
                    YoutubeRouteStage::LocalDpi,
                    YoutubeRouteStage::Warp,
                ]
            } else {
                vec![YoutubeRouteStage::ByeDpi, YoutubeRouteStage::LocalDpi]
            }
        }
        YoutubeRouteStage::LocalDpi => {
            if warp_allowed {
                vec![YoutubeRouteStage::LocalDpi, YoutubeRouteStage::Warp]
            } else {
                vec![YoutubeRouteStage::LocalDpi]
            }
        }
        YoutubeRouteStage::Warp => {
            if warp_allowed {
                vec![YoutubeRouteStage::Warp, YoutubeRouteStage::LocalDpi]
            } else {
                vec![YoutubeRouteStage::ByeDpi, YoutubeRouteStage::LocalDpi]
            }
        }
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum YoutubeChainTransition {
    None,
    Switched {
        from: YoutubeRouteStage,
        to: YoutubeRouteStage,
        reason: &'static str,
    },
}

/// Clock-injected hysteresis gate for the 3-stage YouTube chain:
/// `ByeDPI -> built-in LocalDPI -> WARP` (ending at `LocalDPI` when `local_only` is enabled).
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug)]
pub(crate) struct YoutubeChainGate {
    min_hold: Duration,
    recovery_hold: Duration,
    failure_threshold: u32,
    network_key: String,
    base_route: YoutubeRouteStage,
    local_only: bool,
    stage: YoutubeRouteStage,
    demoted_at: Option<Instant>,
    byedpi_healthy_since: Option<Instant>,
    byedpi_consecutive_failures: u32,
    local_dpi_consecutive_failures: u32,
}

#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn is_tun_stopping(
    current_engine_gen: u64,
    task_engine_gen: u64,
    shutdown_requested: bool,
) -> bool {
    shutdown_requested || current_engine_gen != task_engine_gen
}

#[cfg_attr(not(unix), allow(dead_code))]
impl YoutubeChainGate {
    pub(crate) fn new(min_hold: Duration, recovery_hold: Duration, failure_threshold: u32) -> Self {
        Self {
            min_hold,
            recovery_hold,
            failure_threshold: failure_threshold.max(1),
            network_key: String::new(),
            base_route: YoutubeRouteStage::ByeDpi,
            local_only: false,
            stage: YoutubeRouteStage::ByeDpi,
            demoted_at: None,
            byedpi_healthy_since: None,
            byedpi_consecutive_failures: 0,
            local_dpi_consecutive_failures: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn stage(&self) -> YoutubeRouteStage {
        self.stage
    }

    pub(crate) fn sync_context(
        &mut self,
        network_key: &str,
        base_route: YoutubeRouteStage,
        local_only: bool,
    ) {
        let clamped_base = if local_only && base_route == YoutubeRouteStage::Warp {
            YoutubeRouteStage::ByeDpi
        } else {
            base_route
        };
        if self.network_key.is_empty() {
            self.network_key = network_key.to_string();
            self.base_route = clamped_base;
            self.local_only = local_only;
            self.stage = clamped_base;
            return;
        }
        let changed = self.network_key != network_key
            || self.base_route != clamped_base
            || self.local_only != local_only;
        if changed {
            self.network_key = network_key.to_string();
            self.base_route = clamped_base;
            self.local_only = local_only;
            self.stage = clamped_base;
            self.demoted_at = None;
            self.byedpi_healthy_since = None;
            self.byedpi_consecutive_failures = 0;
            self.local_dpi_consecutive_failures = 0;
        }
    }

    pub(crate) fn evaluate_for_flow(
        &mut self,
        now: Instant,
        byedpi_ready: bool,
        warp_allowed: bool,
        engine_stopping: bool,
    ) -> (YoutubeRouteStage, YoutubeChainTransition) {
        if engine_stopping {
            return (self.stage, YoutubeChainTransition::None);
        }

        if self.stage == YoutubeRouteStage::Warp && !warp_allowed {
            let from = self.stage;
            self.stage = if byedpi_ready {
                YoutubeRouteStage::ByeDpi
            } else {
                YoutubeRouteStage::LocalDpi
            };
            self.demoted_at = None;
            self.byedpi_healthy_since = None;
            return (
                self.stage,
                YoutubeChainTransition::Switched {
                    from,
                    to: self.stage,
                    reason: "local_only",
                },
            );
        }

        if self.stage == YoutubeRouteStage::ByeDpi && !byedpi_ready {
            self.stage = YoutubeRouteStage::LocalDpi;
            self.demoted_at = Some(now);
            self.byedpi_healthy_since = None;
            self.byedpi_consecutive_failures = 0;
            return (
                self.stage,
                YoutubeChainTransition::Switched {
                    from: YoutubeRouteStage::ByeDpi,
                    to: YoutubeRouteStage::LocalDpi,
                    reason: "byedpi_unavailable",
                },
            );
        }

        // Hysteresis recovery back to ByeDPI when base_route is ByeDPI
        if self.base_route == YoutubeRouteStage::ByeDpi && self.stage != YoutubeRouteStage::ByeDpi {
            if !byedpi_ready {
                self.byedpi_healthy_since = None;
                return (self.stage, YoutubeChainTransition::None);
            }
            let healthy_since = *self.byedpi_healthy_since.get_or_insert(now);
            let held_enough = self
                .demoted_at
                .is_some_and(|t| now.saturating_duration_since(t) >= self.min_hold);
            let recovered_enough = now.saturating_duration_since(healthy_since) >= self.recovery_hold;
            if held_enough && recovered_enough {
                let from = self.stage;
                self.stage = YoutubeRouteStage::ByeDpi;
                self.demoted_at = None;
                self.byedpi_healthy_since = None;
                self.byedpi_consecutive_failures = 0;
                self.local_dpi_consecutive_failures = 0;
                return (
                    self.stage,
                    YoutubeChainTransition::Switched {
                        from,
                        to: YoutubeRouteStage::ByeDpi,
                        reason: "byedpi_recovered",
                    },
                );
            }
        }

        (self.stage, YoutubeChainTransition::None)
    }

    pub(crate) fn record_byedpi_unavailable(
        &mut self,
        now: Instant,
        engine_stopping: bool,
    ) -> YoutubeChainTransition {
        if engine_stopping || self.stage != YoutubeRouteStage::ByeDpi {
            return YoutubeChainTransition::None;
        }
        self.stage = YoutubeRouteStage::LocalDpi;
        self.demoted_at = Some(now);
        self.byedpi_healthy_since = None;
        self.byedpi_consecutive_failures = 0;
        YoutubeChainTransition::Switched {
            from: YoutubeRouteStage::ByeDpi,
            to: YoutubeRouteStage::LocalDpi,
            reason: "byedpi_unavailable",
        }
    }

    pub(crate) fn record_byedpi_double_zero_rx(
        &mut self,
        now: Instant,
        engine_stopping: bool,
    ) -> YoutubeChainTransition {
        if engine_stopping {
            return YoutubeChainTransition::None;
        }
        self.byedpi_consecutive_failures = self.byedpi_consecutive_failures.saturating_add(1);
        if self.stage == YoutubeRouteStage::ByeDpi
            && self.byedpi_consecutive_failures >= self.failure_threshold
        {
            self.stage = YoutubeRouteStage::LocalDpi;
            self.demoted_at = Some(now);
            self.byedpi_healthy_since = None;
            self.byedpi_consecutive_failures = 0;
            return YoutubeChainTransition::Switched {
                from: YoutubeRouteStage::ByeDpi,
                to: YoutubeRouteStage::LocalDpi,
                reason: "byedpi_double_zero_rx",
            };
        }
        YoutubeChainTransition::None
    }

    pub(crate) fn record_byedpi_rx_success(&mut self) {
        self.byedpi_consecutive_failures = 0;
    }

    pub(crate) fn record_local_dpi_failure(
        &mut self,
        now: Instant,
        engine_stopping: bool,
        warp_allowed: bool,
    ) -> YoutubeChainTransition {
        if engine_stopping || !warp_allowed || self.local_only {
            return YoutubeChainTransition::None;
        }
        self.local_dpi_consecutive_failures = self.local_dpi_consecutive_failures.saturating_add(1);
        if self.stage == YoutubeRouteStage::LocalDpi
            && self.local_dpi_consecutive_failures >= self.failure_threshold
        {
            self.stage = YoutubeRouteStage::Warp;
            if self.demoted_at.is_none() {
                self.demoted_at = Some(now);
            }
            self.local_dpi_consecutive_failures = 0;
            return YoutubeChainTransition::Switched {
                from: YoutubeRouteStage::LocalDpi,
                to: YoutubeRouteStage::Warp,
                reason: "local_dpi_failed",
            };
        }
        YoutubeChainTransition::None
    }

    pub(crate) fn record_local_dpi_rx_success(&mut self) {
        self.local_dpi_consecutive_failures = 0;
    }
}

#[cfg(unix)]
fn log_youtube_chain_transition(
    transition: YoutubeChainTransition,
    byedpi: &crate::byedpi::ByeDpiManager,
) {
    if let YoutubeChainTransition::Switched { from, to, reason } = transition {
        byedpi.set_active_yt_route(to.as_str(), reason);
        diagnostics::record(
            "WARN",
            "byedpi",
            format!(
                "YouTube chain switched: {} -> {} (reason={reason})",
                from.as_str(),
                to.as_str()
            ),
        );
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TunLoopGuardHit {
    CiadpiLoopbackPort,
    LoopbackPacket,
}

/// Detects packets appearing in TUN that target `127.0.0.1:<ciadpi_port>` or any loopback address,
/// which would indicate a routing loop or loopback leakage into TUN.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn detect_tun_loop_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    ciadpi_port: Option<u16>,
) -> Option<TunLoopGuardHit> {
    if let Some(cp) = ciadpi_port.filter(|&p| p > 0) {
        if (dst_ip.is_loopback() && dst_port == Some(cp))
            || (src_ip.is_loopback() && src_port == Some(cp))
        {
            return Some(TunLoopGuardHit::CiadpiLoopbackPort);
        }
    }
    if dst_ip.is_loopback() || src_ip.is_loopback() {
        return Some(TunLoopGuardHit::LoopbackPacket);
    }
    None
}

#[cfg_attr(not(unix), allow(dead_code))]
const WARP_ZERO_RX_RETRY_WINDOW: Duration = Duration::from_secs(7);
#[cfg_attr(not(unix), allow(dead_code))]
const WARP_REPLAY_BUF_MAX_BYTES: usize = 32 * 1024;

/// Bounded start-of-stream replay buffer and single-retry guard for WARP streams
/// that receive a `Reset` with `rx=0B` within `WARP_ZERO_RX_RETRY_WINDOW`.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug)]
struct ZeroRxReplayState {
    started_at: Instant,
    window: Duration,
    max_bytes: usize,
    buf: Vec<u8>,
    overflowed: bool,
    rx_received: bool,
    retried: bool,
}

#[cfg_attr(not(unix), allow(dead_code))]
impl ZeroRxReplayState {
    fn new(now: Instant, window: Duration, max_bytes: usize) -> Self {
        Self {
            started_at: now,
            window,
            max_bytes,
            buf: Vec::new(),
            overflowed: false,
            rx_received: false,
            retried: false,
        }
    }

    fn record_tx(&mut self, chunk: &[u8]) {
        if self.rx_received || self.overflowed {
            return;
        }
        if self.buf.len().saturating_add(chunk.len()) > self.max_bytes {
            self.overflowed = true;
            self.buf.clear();
            self.buf.shrink_to_fit();
            return;
        }
        self.buf.extend_from_slice(chunk);
    }

    fn on_rx(&mut self) {
        if !self.rx_received {
            self.rx_received = true;
            self.buf.clear();
            self.buf.shrink_to_fit();
        }
    }

    fn try_take_retry(&mut self, now: Instant) -> Option<Vec<u8>> {
        if self.retried || self.rx_received || self.overflowed {
            return None;
        }
        if now.saturating_duration_since(self.started_at) > self.window {
            return None;
        }
        self.retried = true;
        Some(self.buf.clone())
    }

    /// Consumes and frees the replay buffer for a seamless local DPI fallback
    /// after an unrecoverable/double `rx=0B` reset.
    fn take_fallback_payload(&mut self) -> Option<Vec<u8>> {
        if self.rx_received || self.overflowed {
            return None;
        }
        Some(std::mem::take(&mut self.buf))
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
const YT_FALLBACK_MIN_HOLD: Duration = Duration::from_secs(30);
#[cfg_attr(not(unix), allow(dead_code))]
const YT_FALLBACK_RECOVERY_HOLD: Duration = Duration::from_secs(25);
#[cfg_attr(not(unix), allow(dead_code))]
const YT_FALLBACK_DOUBLE_ZERO_RX_THRESHOLD: u32 = 2;

#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum YoutubeFallbackTransition {
    None,
    EnteredLocalDpi(&'static str),
    RecoveredToWarp,
}

/// Hysteresis gate for temporarily routing YouTube domains via local DPI fragmentation
/// when the WARP pool is unhealthy or repeatedly hits double `rx=0B` resets.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug)]
struct YoutubeFallbackGate {
    min_hold: Duration,
    recovery_hold: Duration,
    double_zero_rx_threshold: u32,
    network_key: String,
    in_local_dpi: bool,
    entered_at: Option<Instant>,
    healthy_since: Option<Instant>,
    consecutive_double_zero_rx: u32,
}

#[cfg_attr(not(unix), allow(dead_code))]
fn is_engine_stopping(
    current_engine_gen: u64,
    task_engine_gen: u64,
    shutdown_requested: bool,
    warp_running: bool,
) -> bool {
    shutdown_requested || current_engine_gen != task_engine_gen || !warp_running
}

#[cfg_attr(not(unix), allow(dead_code))]
impl YoutubeFallbackGate {
    fn new(min_hold: Duration, recovery_hold: Duration, double_zero_rx_threshold: u32) -> Self {
        Self {
            min_hold,
            recovery_hold,
            double_zero_rx_threshold: double_zero_rx_threshold.max(1),
            network_key: String::new(),
            in_local_dpi: false,
            entered_at: None,
            healthy_since: None,
            consecutive_double_zero_rx: 0,
        }
    }

    /// Resets gate state immediately when switching networks (e.g. Wi-Fi <-> cellular)
    /// so a fallback triggered on one ISP does not bleed into another network.
    fn sync_network(&mut self, network_key: &str) -> bool {
        if self.network_key.is_empty() {
            self.network_key = network_key.to_string();
            return false;
        }
        if self.network_key != network_key {
            self.network_key = network_key.to_string();
            let was_active = self.in_local_dpi;
            self.in_local_dpi = false;
            self.entered_at = None;
            self.healthy_since = None;
            self.consecutive_double_zero_rx = 0;
            return was_active;
        }
        false
    }

    fn is_in_local_dpi(&self) -> bool {
        self.in_local_dpi
    }

    fn evaluate(
        &mut self,
        now: Instant,
        warp_pool_healthy: bool,
    ) -> (bool, YoutubeFallbackTransition) {
        if !self.in_local_dpi {
            if !warp_pool_healthy {
                self.in_local_dpi = true;
                self.entered_at = Some(now);
                self.healthy_since = None;
                self.consecutive_double_zero_rx = 0;
                return (
                    true,
                    YoutubeFallbackTransition::EnteredLocalDpi("warp_pool_unhealthy"),
                );
            }
            return (false, YoutubeFallbackTransition::None);
        }

        if !warp_pool_healthy {
            self.healthy_since = None;
            return (true, YoutubeFallbackTransition::None);
        }

        let healthy_since = *self.healthy_since.get_or_insert(now);
        let held_enough = self
            .entered_at
            .is_some_and(|t| now.saturating_duration_since(t) >= self.min_hold);
        let recovered_enough = now.saturating_duration_since(healthy_since) >= self.recovery_hold;
        if held_enough && recovered_enough {
            self.in_local_dpi = false;
            self.entered_at = None;
            self.healthy_since = None;
            self.consecutive_double_zero_rx = 0;
            return (false, YoutubeFallbackTransition::RecoveredToWarp);
        }
        (true, YoutubeFallbackTransition::None)
    }

    fn record_double_zero_rx(&mut self, now: Instant) -> YoutubeFallbackTransition {
        self.consecutive_double_zero_rx = self.consecutive_double_zero_rx.saturating_add(1);
        if !self.in_local_dpi && self.consecutive_double_zero_rx >= self.double_zero_rx_threshold {
            self.in_local_dpi = true;
            self.entered_at = Some(now);
            self.healthy_since = None;
            self.consecutive_double_zero_rx = 0;
            return YoutubeFallbackTransition::EnteredLocalDpi("double_zero_rx");
        }
        if self.in_local_dpi {
            self.healthy_since = None;
        }
        YoutubeFallbackTransition::None
    }

    fn record_warp_rx_success(&mut self) {
        self.consecutive_double_zero_rx = 0;
    }

    fn evaluate_if_active(
        &mut self,
        now: Instant,
        warp_pool_healthy: bool,
        engine_stopping: bool,
    ) -> (bool, YoutubeFallbackTransition) {
        if engine_stopping {
            return (false, YoutubeFallbackTransition::None);
        }
        self.evaluate(now, warp_pool_healthy)
    }

    fn record_double_zero_rx_if_active(
        &mut self,
        now: Instant,
        engine_stopping: bool,
    ) -> YoutubeFallbackTransition {
        if engine_stopping {
            return YoutubeFallbackTransition::None;
        }
        self.record_double_zero_rx(now)
    }
}

#[cfg(unix)]
fn log_youtube_fallback_transition(
    transition: YoutubeFallbackTransition,
    warp: &crate::warp::WarpManager,
) {
    match transition {
        YoutubeFallbackTransition::None => {}
        YoutubeFallbackTransition::EnteredLocalDpi(reason) => {
            warp.set_yt_fallback_gate_active(true);
            diagnostics::record(
                "WARN",
                "warp",
                format!("YouTube routing switched: WARP -> local DPI fallback (reason={reason})"),
            );
        }
        YoutubeFallbackTransition::RecoveredToWarp => {
            warp.set_yt_fallback_gate_active(false);
            diagnostics::record(
                "INFO",
                "warp",
                "YouTube routing recovered: local DPI fallback -> WARP (pool healthy)",
            );
        }
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
fn matches_domain_or_subdomain(domain_lower: &str, root: &str) -> bool {
    domain_lower == root
        || (domain_lower.len() > root.len()
            && domain_lower.ends_with(root)
            && domain_lower.as_bytes()[domain_lower.len() - root.len() - 1] == b'.')
}

#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn is_youtube_dpi_fallback_domain(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    matches_domain_or_subdomain(&d, "googlevideo.com")
        || matches_domain_or_subdomain(&d, "ytimg.com")
        || matches_domain_or_subdomain(&d, "ggpht.com")
        || matches_domain_or_subdomain(&d, "s.youtube.com")
        || matches_domain_or_subdomain(&d, "youtube.com")
        || matches_domain_or_subdomain(&d, "googleapis.com")
        || matches_domain_or_subdomain(&d, "googleusercontent.com")
}

#[cfg(test)]
pub(crate) fn is_youtube_static_preview_domain(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    d == "ytimg.com"
        || d.ends_with(".ytimg.com")
        || d == "ggpht.com"
        || d.ends_with(".ggpht.com")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_youtube_static_preview_fallback_scope() {
        assert!(is_youtube_static_preview_domain("i.ytimg.com"));
        assert!(is_youtube_static_preview_domain("yt3.ggpht.com"));
        assert!(is_youtube_static_preview_domain("I.YTIMG.COM."));
        assert!(!is_youtube_static_preview_domain("youtubei.googleapis.com"));
        assert!(!is_youtube_static_preview_domain("www.youtube.com"));
        assert!(!is_youtube_static_preview_domain("rr1---sn-abc.googlevideo.com"));
    }

    #[test]
    fn test_zero_rx_replay_allows_single_retry_within_window() {
        let t0 = Instant::now();
        let mut st = ZeroRxReplayState::new(t0, WARP_ZERO_RX_RETRY_WINDOW, WARP_REPLAY_BUF_MAX_BYTES);
        st.record_tx(b"ClientHello-part1-");
        st.record_tx(b"part2");

        // 1st retry within 7s window returns full buffered payload
        let replay = st
            .try_take_retry(t0 + Duration::from_secs(5))
            .expect("first zero-RX reset inside window must retry");
        assert_eq!(replay, b"ClientHello-part1-part2");

        // 2nd retry is strictly forbidden (max 1 retry per stream)
        assert!(st.try_take_retry(t0 + Duration::from_secs(6)).is_none());
    }

    #[test]
    fn test_zero_rx_replay_denied_after_window_overflow_or_first_rx() {
        let t0 = Instant::now();

        // Case 1: outside short window (> 7s)
        let mut late = ZeroRxReplayState::new(t0, WARP_ZERO_RX_RETRY_WINDOW, 1024);
        late.record_tx(b"ClientHello");
        assert!(late.try_take_retry(t0 + Duration::from_secs(8)).is_none());

        // Case 2: outbound payload exceeds buffer cap -> cleared and retry denied
        let mut big = ZeroRxReplayState::new(t0, WARP_ZERO_RX_RETRY_WINDOW, 16);
        big.record_tx(&[0xAA; 10]);
        big.record_tx(&[0xBB; 10]);
        assert!(big.buf.is_empty());
        assert!(big.try_take_retry(t0 + Duration::from_secs(1)).is_none());

        // Case 3: first RX byte arrives -> buffer immediately freed and retry denied
        let mut got_rx = ZeroRxReplayState::new(t0, WARP_ZERO_RX_RETRY_WINDOW, 1024);
        got_rx.record_tx(b"ClientHello");
        got_rx.on_rx();
        assert!(got_rx.buf.is_empty());
        assert_eq!(got_rx.buf.capacity(), 0);
        assert!(got_rx.try_take_retry(t0 + Duration::from_secs(1)).is_none());
        assert!(got_rx.take_fallback_payload().is_none());
    }

    #[test]
    fn test_zero_rx_replay_keeps_buffer_for_local_dpi_fallback_after_double_reset() {
        let t0 = Instant::now();
        let mut st = ZeroRxReplayState::new(t0, WARP_ZERO_RX_RETRY_WINDOW, WARP_REPLAY_BUF_MAX_BYTES);
        st.record_tx(b"TLS-ClientHello-YT");

        // First rx=0B reset -> retries once on another worker
        let retry = st
            .try_take_retry(t0 + Duration::from_secs(2))
            .expect("1st retry allowed");
        assert_eq!(retry, b"TLS-ClientHello-YT");

        // Second rx=0B reset -> no 2nd WARP retry, but replay buffer is still available for local DPI fallback
        assert!(st.try_take_retry(t0 + Duration::from_secs(4)).is_none());
        let fallback = st
            .take_fallback_payload()
            .expect("replay payload preserved for local DPI fallback");
        assert_eq!(fallback, b"TLS-ClientHello-YT");
        assert!(st.buf.is_empty());
    }

    #[test]
    fn test_youtube_dpi_fallback_domain_scope() {
        assert!(is_youtube_dpi_fallback_domain("rr3---sn-aj5goc-5j.googlevideo.com"));
        assert!(is_youtube_dpi_fallback_domain("googlevideo.com"));
        assert!(is_youtube_dpi_fallback_domain("i.ytimg.com"));
        assert!(is_youtube_dpi_fallback_domain("yt3.ggpht.com"));
        assert!(is_youtube_dpi_fallback_domain("s.youtube.com"));
        assert!(is_youtube_dpi_fallback_domain("www.youtube.com."));
        assert!(is_youtube_dpi_fallback_domain("youtubei.googleapis.com"));
        assert!(is_youtube_dpi_fallback_domain("lh3.googleusercontent.com"));
        assert!(is_youtube_dpi_fallback_domain("googleusercontent.com"));

        // Must NOT match lookalike or unrelated domains (Discord / Telegram)
        assert!(!is_youtube_dpi_fallback_domain("notyoutube.com"));
        assert!(!is_youtube_dpi_fallback_domain("evilgoogleapis.com"));
        assert!(!is_youtube_dpi_fallback_domain("evilgoogleusercontent.com"));
        assert!(!is_youtube_dpi_fallback_domain("discord.com"));
        assert!(!is_youtube_dpi_fallback_domain("gateway.discord.gg"));
        assert!(!is_youtube_dpi_fallback_domain("web.telegram.org"));
    }

    #[test]
    fn test_youtube_fallback_gate_hysteresis_and_no_flapping() {
        let t0 = Instant::now();
        let mut gate = YoutubeFallbackGate::new(
            Duration::from_secs(30),
            Duration::from_secs(25),
            2,
        );

        // Healthy initially -> stays on WARP
        assert_eq!(gate.evaluate(t0, true), (false, YoutubeFallbackTransition::None));

        // 1st double zero-RX does not flip globally; 2nd consecutive enters local DPI
        assert_eq!(
            gate.record_double_zero_rx(t0 + Duration::from_secs(1)),
            YoutubeFallbackTransition::None
        );
        assert_eq!(
            gate.record_double_zero_rx(t0 + Duration::from_secs(2)),
            YoutubeFallbackTransition::EnteredLocalDpi("double_zero_rx")
        );
        assert!(gate.is_in_local_dpi());

        // Pool becomes healthy at t=10s, then blinks unhealthy at t=25s -> healthy_since resets (no flapping)
        assert_eq!(
            gate.evaluate(t0 + Duration::from_secs(10), true),
            (true, YoutubeFallbackTransition::None)
        );
        assert_eq!(
            gate.evaluate(t0 + Duration::from_secs(25), false),
            (true, YoutubeFallbackTransition::None)
        );

        // Pool stabilizes at t=30s -> at t=50s (20s healthy < 25s recovery_hold) still held
        assert_eq!(
            gate.evaluate(t0 + Duration::from_secs(30), true),
            (true, YoutubeFallbackTransition::None)
        );
        assert_eq!(
            gate.evaluate(t0 + Duration::from_secs(50), true),
            (true, YoutubeFallbackTransition::None)
        );

        // At t=55s (53s >= 30s min_hold AND 25s >= 25s recovery_hold) -> cleanly returns to WARP
        assert_eq!(
            gate.evaluate(t0 + Duration::from_secs(55), true),
            (false, YoutubeFallbackTransition::RecoveredToWarp)
        );
        assert!(!gate.is_in_local_dpi());

        // Switching networks (Wi-Fi -> cellular) resets active fallback immediately
        assert!(!gate.sync_network("wifi_rtk"));
        assert_eq!(
            gate.evaluate(t0 + Duration::from_secs(60), false),
            (true, YoutubeFallbackTransition::EnteredLocalDpi("warp_pool_unhealthy"))
        );
        assert!(gate.is_in_local_dpi());
        assert!(gate.sync_network("cell_mts"));
        assert!(!gate.is_in_local_dpi());
    }

    #[test]
    fn test_youtube_fallback_gate_ignores_engine_shutdown_and_gen_change() {
        let t0 = Instant::now();
        let mut gate = YoutubeFallbackGate::new(
            Duration::from_secs(30),
            Duration::from_secs(25),
            2,
        );

        // Shutdown requested -> stopping=true -> must NOT switch route or mark gate active
        let stop_by_flag = is_engine_stopping(5, 5, true, true);
        assert!(stop_by_flag);
        assert_eq!(
            gate.evaluate_if_active(t0, false, stop_by_flag),
            (false, YoutubeFallbackTransition::None)
        );
        assert!(!gate.is_in_local_dpi());

        // Engine generation changed (restart/stop_engine) -> stopping=true -> no route switch
        let stop_by_gen = is_engine_stopping(6, 5, false, true);
        assert!(stop_by_gen);
        assert_eq!(
            gate.evaluate_if_active(t0 + Duration::from_secs(1), false, stop_by_gen),
            (false, YoutubeFallbackTransition::None)
        );
        assert!(!gate.is_in_local_dpi());

        // WARP stopped -> stopping=true -> double zero-RX resets from abort_all_sessions ignored
        let stop_by_warp = is_engine_stopping(5, 5, false, false);
        assert!(stop_by_warp);
        assert_eq!(
            gate.record_double_zero_rx_if_active(t0 + Duration::from_secs(2), stop_by_warp),
            YoutubeFallbackTransition::None
        );
        assert_eq!(
            gate.record_double_zero_rx_if_active(t0 + Duration::from_secs(3), stop_by_warp),
            YoutubeFallbackTransition::None
        );
        assert!(!gate.is_in_local_dpi());

        // While engine is active (stopping=false), real pool failure still switches normally
        let active = is_engine_stopping(5, 5, false, true);
        assert!(!active);
        assert_eq!(
            gate.evaluate_if_active(t0 + Duration::from_secs(4), false, active),
            (true, YoutubeFallbackTransition::EnteredLocalDpi("warp_pool_unhealthy"))
        );
        assert!(gate.is_in_local_dpi());
    }

    #[test]
    fn test_detect_tun_loop_packet_catches_ciadpi_port_and_loopback() {
        let tun_client = Ipv4Addr::new(10, 0, 0, 2);
        let loopback = Ipv4Addr::LOCALHOST;
        let loopback_alt = Ipv4Addr::new(127, 0, 1, 1);
        let public_ip = Ipv4Addr::new(142, 250, 74, 206);

        // Normal external flow passes untouched
        assert_eq!(
            detect_tun_loop_packet(tun_client, public_ip, Some(51234), Some(443), Some(19090)),
            None
        );

        // Traffic to 127.0.0.1:<ciadpi_port> is flagged specifically as CiadpiLoopbackPort
        assert_eq!(
            detect_tun_loop_packet(tun_client, loopback, Some(51234), Some(19090), Some(19090)),
            Some(TunLoopGuardHit::CiadpiLoopbackPort)
        );

        // Traffic from 127.0.0.1:<ciadpi_port> is also flagged as CiadpiLoopbackPort
        assert_eq!(
            detect_tun_loop_packet(loopback, tun_client, Some(19090), Some(51234), Some(19090)),
            Some(TunLoopGuardHit::CiadpiLoopbackPort)
        );

        // Any other 127.0.0.0/8 loopback packet in TUN is still dropped as LoopbackPacket
        assert_eq!(
            detect_tun_loop_packet(tun_client, loopback_alt, Some(51234), Some(8080), Some(19090)),
            Some(TunLoopGuardHit::LoopbackPacket)
        );
        assert_eq!(
            detect_tun_loop_packet(loopback, public_ip, None, None, None),
            Some(TunLoopGuardHit::LoopbackPacket)
        );
    }

    #[test]
    fn test_youtube_chain_gate_demotes_byedpi_to_local_dpi_to_warp_and_recovers() {
        let t0 = Instant::now();
        let mut gate = YoutubeChainGate::new(Duration::from_secs(30), Duration::from_secs(25), 2);
        gate.sync_context("wifi_home", YoutubeRouteStage::ByeDpi, false);
        assert_eq!(gate.stage(), YoutubeRouteStage::ByeDpi);

        // 1st double zero-RX does not flip globally; 2nd demotes ByeDPI -> LocalDpi
        assert_eq!(
            gate.record_byedpi_double_zero_rx(t0 + Duration::from_secs(1), false),
            YoutubeChainTransition::None
        );
        assert_eq!(
            gate.record_byedpi_double_zero_rx(t0 + Duration::from_secs(2), false),
            YoutubeChainTransition::Switched {
                from: YoutubeRouteStage::ByeDpi,
                to: YoutubeRouteStage::LocalDpi,
                reason: "byedpi_double_zero_rx",
            }
        );
        assert_eq!(gate.stage(), YoutubeRouteStage::LocalDpi);

        // 2 consecutive LocalDpi failures demote LocalDpi -> Warp
        assert_eq!(
            gate.record_local_dpi_failure(t0 + Duration::from_secs(3), false, true),
            YoutubeChainTransition::None
        );
        assert_eq!(
            gate.record_local_dpi_failure(t0 + Duration::from_secs(4), false, true),
            YoutubeChainTransition::Switched {
                from: YoutubeRouteStage::LocalDpi,
                to: YoutubeRouteStage::Warp,
                reason: "local_dpi_failed",
            }
        );
        assert_eq!(gate.stage(), YoutubeRouteStage::Warp);

        // Blinking ByeDPI readiness resets healthy_since (no flapping)
        assert_eq!(
            gate.evaluate_for_flow(t0 + Duration::from_secs(10), true, true, false),
            (YoutubeRouteStage::Warp, YoutubeChainTransition::None)
        );
        assert_eq!(
            gate.evaluate_for_flow(t0 + Duration::from_secs(20), false, true, false),
            (YoutubeRouteStage::Warp, YoutubeChainTransition::None)
        );

        // Continuous ByeDPI health starting at t=25s -> still held at t=45s (20s < 25s)
        assert_eq!(
            gate.evaluate_for_flow(t0 + Duration::from_secs(25), true, true, false),
            (YoutubeRouteStage::Warp, YoutubeChainTransition::None)
        );
        assert_eq!(
            gate.evaluate_for_flow(t0 + Duration::from_secs(45), true, true, false),
            (YoutubeRouteStage::Warp, YoutubeChainTransition::None)
        );

        // At t=50s (48s >= 30s min_hold AND 25s >= 25s recovery_hold) -> recovers to ByeDPI
        assert_eq!(
            gate.evaluate_for_flow(t0 + Duration::from_secs(50), true, true, false),
            (
                YoutubeRouteStage::ByeDpi,
                YoutubeChainTransition::Switched {
                    from: YoutubeRouteStage::Warp,
                    to: YoutubeRouteStage::ByeDpi,
                    reason: "byedpi_recovered",
                }
            )
        );
    }

    #[test]
    fn test_youtube_chain_gate_local_only_never_uses_warp() {
        let t0 = Instant::now();
        let mut gate = YoutubeChainGate::new(Duration::from_secs(30), Duration::from_secs(25), 2);

        // Even if saved route was "warp", local_only clamps base_route to ByeDpi
        let base = YoutubeRouteStage::from_pref("warp", true);
        assert_eq!(base, YoutubeRouteStage::ByeDpi);
        gate.sync_context("wifi_home", base, true);

        // Chain stages never include Warp when warp_allowed=false
        assert_eq!(
            ordered_youtube_stages(YoutubeRouteStage::ByeDpi, false),
            vec![YoutubeRouteStage::ByeDpi, YoutubeRouteStage::LocalDpi]
        );
        assert_eq!(
            ordered_youtube_stages(YoutubeRouteStage::LocalDpi, false),
            vec![YoutubeRouteStage::LocalDpi]
        );
        assert_eq!(
            ordered_youtube_stages(YoutubeRouteStage::ByeDpi, true),
            vec![
                YoutubeRouteStage::ByeDpi,
                YoutubeRouteStage::LocalDpi,
                YoutubeRouteStage::Warp,
            ]
        );

        // ByeDPI unavailable -> demotes to LocalDpi
        assert_eq!(
            gate.record_byedpi_unavailable(t0, false),
            YoutubeChainTransition::Switched {
                from: YoutubeRouteStage::ByeDpi,
                to: YoutubeRouteStage::LocalDpi,
                reason: "byedpi_unavailable",
            }
        );

        // Repeated LocalDpi failures NEVER enter Warp in local_only mode
        assert_eq!(
            gate.record_local_dpi_failure(t0 + Duration::from_secs(1), false, false),
            YoutubeChainTransition::None
        );
        assert_eq!(
            gate.record_local_dpi_failure(t0 + Duration::from_secs(2), false, false),
            YoutubeChainTransition::None
        );
        assert_eq!(gate.stage(), YoutubeRouteStage::LocalDpi);
    }

    #[test]
    fn test_youtube_chain_gate_ignores_stopping_and_resets_on_network_change() {
        let t0 = Instant::now();
        let mut gate = YoutubeChainGate::new(Duration::from_secs(30), Duration::from_secs(25), 2);
        gate.sync_context("wifi_home", YoutubeRouteStage::ByeDpi, false);

        // Stopping VPN/restarting engine must NOT be counted as ByeDPI failure
        let stopping = is_tun_stopping(2, 1, false);
        assert!(stopping);
        assert_eq!(
            gate.record_byedpi_unavailable(t0, stopping),
            YoutubeChainTransition::None
        );
        assert_eq!(
            gate.record_byedpi_double_zero_rx(t0 + Duration::from_secs(1), true),
            YoutubeChainTransition::None
        );
        assert_eq!(
            gate.record_byedpi_double_zero_rx(t0 + Duration::from_secs(2), true),
            YoutubeChainTransition::None
        );
        assert_eq!(gate.stage(), YoutubeRouteStage::ByeDpi);

        // Real unavailability demotes to LocalDpi; switching network resets back to ByeDpi
        assert_eq!(
            gate.record_byedpi_unavailable(t0 + Duration::from_secs(3), false),
            YoutubeChainTransition::Switched {
                from: YoutubeRouteStage::ByeDpi,
                to: YoutubeRouteStage::LocalDpi,
                reason: "byedpi_unavailable",
            }
        );
        gate.sync_context("cell_mts", YoutubeRouteStage::ByeDpi, false);
        assert_eq!(gate.stage(), YoutubeRouteStage::ByeDpi);
    }
}
