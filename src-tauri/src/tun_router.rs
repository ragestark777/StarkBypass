use std::net::Ipv4Addr;
#[cfg(unix)]
use std::sync::atomic::Ordering;
use std::sync::Arc;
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
use std::time::Duration;
#[cfg(unix)]
use tokio::sync::{mpsc, Notify};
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
        *state.vpn_state.write().unwrap() = VpnLifecycle::Connecting;
        *state.last_error.write().unwrap() = None;
        state.tun_fd.store(tun_fd, Ordering::SeqCst);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        *state.shutdown_tx.lock().unwrap() = Some(shutdown_tx);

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
                            *st.last_error.write().unwrap() = Some(msg);
                            *st.vpn_state.write().unwrap() = VpnLifecycle::Error;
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
                            *st.last_error.write().unwrap() = Some(e);
                            *st.vpn_state.write().unwrap() = VpnLifecycle::Error;
                        } else {
                            *st.vpn_state.write().unwrap() = VpnLifecycle::Disconnected;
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
                *state.vpn_state.write().unwrap() = VpnLifecycle::Error;
            }
            return Err(format!("Failed to spawn TUN thread: {e}"));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        *state.vpn_state.write().unwrap() = VpnLifecycle::Disconnected;
        Err("TUN engine is only supported on Android/Unix".to_string())
    }
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn stop_engine(state: &AppState) {
    if let Some(tx) = state.shutdown_tx.lock().unwrap().take() {
        let _ = tx.send(true);
    }
    state.warp.stop();
    state.warp.set_runtime_handle(None);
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
        // Set TUN fd to non-blocking for AsyncFd
        unsafe {
            let flags = libc::fcntl(tun_fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(tun_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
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

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        state.connected_at_ms.store(now_ms, Ordering::Relaxed);
        *state.vpn_state.write().unwrap() = VpnLifecycle::Connected;
        jni_bridge::emit_status_event();
        diagnostics::record("INFO", "tun", format!("TUN engine started (fd={tun_fd})"));

        let net_key = state.network.read().unwrap().network_key.clone();
        doh.on_network_changed(&net_key);
        state
            .warp
            .set_runtime_handle(Some(tokio::runtime::Handle::current()));
        if state.warp.is_enabled() {
            state.warp.start_async(net_key);
        }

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
        }
        drop(tun_write_tx);
        let _ = io_handle.await;
        diagnostics::record("INFO", "tun", "TUN engine stopped cleanly");
        Ok(())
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
        if pkt.len() < ihl {
            return;
        }
        let proto = pkt[9];
        let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

        if proto == 17 && pkt.len() >= ihl + 8 {
            let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            let payload = &pkt[ihl + 8..];

            if dst_port == 53 {
                let doh_clone = doh.clone();
                let warp_clone = state.warp.clone();
                let tx = tun_write_tx.clone();
                let query = payload.to_vec();
                tokio::spawn(async move {
                    if let Some(mut resp_dns) = doh_clone.resolve_wire(&query).await {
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
                        let resp_pkt =
                            build_ipv4_udp_packet(dst_ip, 53, src_ip, src_port, &resp_dns);
                        let _ = tx.send(resp_pkt).await;
                    }
                });
                return;
            }

            if dst_port == 443 && state.active_strategy.read().unwrap().quic_drop {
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
                let hybrid_cfg = state.hybrid_config.read().unwrap().clone();
                let warp_enabled = state.warp.is_enabled();
                let cached_domain = doh.lookup_domain(dst_ip);
                let syn_hybrid =
                    should_route_via_hybrid(&hybrid_cfg, dst_ip, cached_domain.as_deref());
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

                    let strategy = state.active_strategy.read().unwrap().clone();
                    let wake = wake_notify.clone();
                    let doh_task = doh.clone();
                    let warp_task = state.warp.clone();
                    let remote = SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port));
                    diagnostics::record("INFO", "tun", format!("TCP SYN -> {remote}"));
                    tokio::spawn(async move {
                        let mut deferred_first_payload: Option<Vec<u8>> = None;
                        let mut sni_domain: Option<String> = None;

                        // Sniff TLS ClientHello SNI when hybrid or WARP is active and domain wasn't matched from DNS cache
                        let need_sni_sniff = (hybrid_cfg.enabled && !syn_hybrid)
                            || (warp_enabled && !syn_warp && !syn_hybrid);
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
                        let is_warp_target = effective_domain
                            .as_deref()
                            .map(|d| warp_task.should_route_domain_via_warp(d))
                            .unwrap_or(false)
                            || doh_task.is_googlevideo_ip(dst_ip);
                        let use_warp = !use_hybrid && warp_task.is_enabled() && is_warp_target;

                        if use_warp {
                            let domain_label = effective_domain
                                .as_deref()
                                .unwrap_or("youtube")
                                .to_string();
                            let is_media_stream = doh_task.is_googlevideo_ip(dst_ip)
                                || domain_label.to_ascii_lowercase().contains("googlevideo");

                            if !warp_task.is_ready() {
                                let _ = warp_task.wait_until_ready(Duration::from_secs(6)).await;
                            }

                            let mut warp_conn = warp_task
                                .connect_tcp(dst_ip, dst_port, is_media_stream)
                                .await;
                            if let Err(ref first_err) = warp_conn {
                                if warp::is_retryable_warp_connect_err(first_err) {
                                    diagnostics::record(
                                        "INFO",
                                        "warp",
                                        format!("WARP {domain_label}:{dst_port} retrying once after rotation ({first_err})"),
                                    );
                                    let _ = warp_task
                                        .wait_until_ready(Duration::from_millis(3500))
                                        .await;
                                    warp_conn = warp_task
                                        .connect_tcp(dst_ip, dst_port, is_media_stream)
                                        .await;
                                }
                            }

                            match warp_conn {
                                Ok(mut wstream) => {
                                    diagnostics::record(
                                        "INFO",
                                        "warp",
                                        format!("WARP -> {domain_label}:{dst_port} ({dst_ip})"),
                                    );
                                    if let Some(first_payload) = deferred_first_payload.take() {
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
                                    loop {
                                        tokio::select! {
                                            _ = from_up_tx.closed() => {
                                                client_closed = true;
                                                break;
                                            }
                                            maybe_out = to_up_rx.recv(), if !client_half_closed => {
                                                match maybe_out {
                                                    Some(data) => {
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
                                                        if !logged_rx {
                                                            logged_rx = true;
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
                                Err(err) => {
                                    // Static preview CDNs (i.ytimg.com / yt3.ggpht.com) can fall back to local DPI-split
                                    // during brief WARP rotations so thumbnails still load; video/API stay strictly on WARP.
                                    if is_youtube_static_preview_domain(&domain_label) {
                                        diagnostics::record(
                                            "WARN",
                                            "warp",
                                            format!("WARP {domain_label}:{dst_port} failed ({err}) -> local DPI fallback for preview CDN"),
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

                        let is_dead_subnet = DohResolver::is_dead_cache_subnet(dst_ip);
                        let mut is_googlevideo = !use_hybrid
                            && (doh_task.is_googlevideo_ip(dst_ip)
                                || effective_domain
                                    .as_deref()
                                    .map(|d| d.to_ascii_lowercase().contains("googlevideo"))
                                    .unwrap_or(false));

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

#[cfg_attr(not(unix), allow(dead_code))]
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
}
