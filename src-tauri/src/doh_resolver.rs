use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

use crate::diagnostics;

#[derive(Clone)]
struct CachedResponse {
    wire_bytes: Vec<u8>,
    expires_at: Instant,
}

const FALLBACK_DOH_URLS: &[&str] = &[
    "https://8.8.8.8/dns-query",
    "https://9.9.9.9/dns-query",
    "https://1.0.0.1/dns-query",
    "https://94.140.14.14/dns-query",
];

const DOH_ENDPOINT_COOLDOWN: Duration = Duration::from_secs(90);
const STALE_CACHE_GRACE: Duration = Duration::from_secs(600);
const DEAD_IP_TTL: Duration = Duration::from_secs(600);
const DEAD_SUBNET_TTL: Duration = Duration::from_secs(1800);
const SUBNET_FAIL_WINDOW: Duration = Duration::from_secs(300);
const SUBNET_FAIL_THRESHOLD: usize = 2;

type Subnet24 = [u8; 3];
type SubnetFailureMap = HashMap<(String, Subnet24), Vec<(Ipv4Addr, Instant)>>;

fn build_doh_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .connect_timeout(Duration::from_millis(1500))
        .pool_max_idle_per_host(4)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

fn ipv4_subnet24(ip: Ipv4Addr) -> Subnet24 {
    let oct = ip.octets();
    [oct[0], oct[1], oct[2]]
}

pub struct DohResolver {
    client: Arc<std::sync::RwLock<reqwest::Client>>,
    doh_url: Arc<RwLock<String>>,
    current_network_key: Arc<std::sync::RwLock<String>>,
    endpoint_cooldowns: Arc<std::sync::RwLock<HashMap<String, Instant>>>,
    preferred_doh_by_network: Arc<std::sync::RwLock<HashMap<String, String>>>,
    cache: Arc<std::sync::RwLock<HashMap<(String, u16), CachedResponse>>>,
    googlevideo_ips: Arc<std::sync::RwLock<HashSet<Ipv4Addr>>>,
    api_mss_ips: Arc<std::sync::RwLock<HashSet<Ipv4Addr>>>,
    ip_to_domains: Arc<std::sync::RwLock<HashMap<Ipv4Addr, String>>>,
    suppress_googlevideo_nxdomain: Arc<AtomicBool>,
    dead_ips: Arc<std::sync::RwLock<HashMap<(String, Ipv4Addr), Instant>>>,
    dead_hosts: Arc<std::sync::RwLock<HashMap<(String, String), Instant>>>,
    dead_subnets_24: Arc<std::sync::RwLock<HashMap<(String, Subnet24), Instant>>>,
    subnet_failures: Arc<std::sync::RwLock<SubnetFailureMap>>,
}

impl DohResolver {
    pub fn new(initial_url: String) -> Self {
        Self {
            client: Arc::new(std::sync::RwLock::new(build_doh_client())),
            doh_url: Arc::new(RwLock::new(initial_url)),
            current_network_key: Arc::new(std::sync::RwLock::new("default".to_string())),
            endpoint_cooldowns: Arc::new(std::sync::RwLock::new(HashMap::new())),
            preferred_doh_by_network: Arc::new(std::sync::RwLock::new(HashMap::new())),
            cache: Arc::new(std::sync::RwLock::new(HashMap::new())),
            googlevideo_ips: Arc::new(std::sync::RwLock::new(HashSet::new())),
            api_mss_ips: Arc::new(std::sync::RwLock::new(HashSet::new())),
            ip_to_domains: Arc::new(std::sync::RwLock::new(HashMap::new())),
            suppress_googlevideo_nxdomain: Arc::new(AtomicBool::new(false)),
            dead_ips: Arc::new(std::sync::RwLock::new(HashMap::new())),
            dead_hosts: Arc::new(std::sync::RwLock::new(HashMap::new())),
            dead_subnets_24: Arc::new(std::sync::RwLock::new(HashMap::new())),
            subnet_failures: Arc::new(std::sync::RwLock::new(HashMap::new())),
        }
    }

    fn current_net_key(&self) -> String {
        self.current_network_key.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    #[cfg_attr(not(unix), allow(dead_code))]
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
        self.endpoint_cooldowns.write().unwrap_or_else(|e| e.into_inner()).clear();
        self.cache.write().unwrap_or_else(|e| e.into_inner()).clear();
        *self.client.write().unwrap_or_else(|e| e.into_inner()) = build_doh_client();
    }

    pub fn set_suppress_googlevideo_nxdomain(&self, suppress: bool) {
        self.suppress_googlevideo_nxdomain
            .store(suppress, Ordering::Relaxed);
    }

    pub fn suppress_googlevideo_nxdomain(&self) -> bool {
        self.suppress_googlevideo_nxdomain.load(Ordering::Relaxed)
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn lookup_domain(&self, ip: Ipv4Addr) -> Option<String> {
        self.ip_to_domains.read().unwrap_or_else(|e| e.into_inner()).get(&ip).cloned()
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn is_googlevideo_ip(&self, ip: Ipv4Addr) -> bool {
        self.googlevideo_ips.read().unwrap_or_else(|e| e.into_inner()).contains(&ip)
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn should_limit_mss(&self, ip: Ipv4Addr) -> bool {
        self.api_mss_ips.read().unwrap_or_else(|e| e.into_inner()).contains(&ip)
    }

    pub fn is_dead_cache_subnet(ip: Ipv4Addr) -> bool {
        let oct = ip.octets();
        (oct[0] == 37 && oct[1] == 18 && oct[2] == 153)
            || (oct[0] == 212 && oct[1] == 188 && oct[2] == 37)
    }

    pub fn is_learned_dead_subnet(&self, ip: Ipv4Addr) -> bool {
        let now = Instant::now();
        let net_key = self.current_net_key();
        let subnet = ipv4_subnet24(ip);
        self.dead_subnets_24
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(net_key, subnet))
            .map(|&exp| exp > now)
            .unwrap_or(false)
    }

    pub fn is_blacklisted(&self, ip: Ipv4Addr) -> bool {
        let now = Instant::now();
        let net_key = self.current_net_key();
        self.dead_ips
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(net_key, ip))
            .map(|&exp| exp > now)
            .unwrap_or(false)
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn blacklist_ip(&self, ip: Ipv4Addr) {
        let now = Instant::now();
        let net_key = self.current_net_key();
        let mut guard = self.dead_ips.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() > 1024 {
            guard.retain(|_, &mut exp| exp > now);
        }
        guard.insert((net_key, ip), now + DEAD_IP_TTL);
    }

    /// Records a fast failure for a `googlevideo.com` IP in the active network.
    /// Blacklists the IP and auto-learns its `/24` subnet after `SUBNET_FAIL_THRESHOLD` failures.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn record_googlevideo_failure(&self, ip: Ipv4Addr) -> bool {
        self.blacklist_ip(ip);
        let now = Instant::now();
        let net_key = self.current_net_key();
        let subnet = ipv4_subnet24(ip);

        let learned = {
            let mut fails = self.subnet_failures.write().unwrap_or_else(|e| e.into_inner());
            if fails.len() > 512 {
                fails.retain(|_, entries| {
                    entries.retain(|(_, ts)| now.duration_since(*ts) < SUBNET_FAIL_WINDOW);
                    !entries.is_empty()
                });
            }
            let entry = fails.entry((net_key.clone(), subnet)).or_default();
            entry.retain(|(_, ts)| now.duration_since(*ts) < SUBNET_FAIL_WINDOW);
            entry.push((ip, now));
            entry.len() >= SUBNET_FAIL_THRESHOLD
        };

        if learned {
            let mut dead_subs = self.dead_subnets_24.write().unwrap_or_else(|e| e.into_inner());
            if dead_subs.len() > 256 {
                dead_subs.retain(|_, &mut exp| exp > now);
            }
            let is_new = dead_subs
                .get(&(net_key.clone(), subnet))
                .map(|&exp| exp <= now)
                .unwrap_or(true);
            dead_subs.insert((net_key.clone(), subnet), now + DEAD_SUBNET_TTL);
            if is_new {
                diagnostics::record(
                    "WARN",
                    "doh",
                    format!(
                        "Learned dead GGC /24 subnet {}.{}.{}.0/24 for {} (30m TTL)",
                        subnet[0], subnet[1], subnet[2], net_key
                    ),
                );
            }
        }
        learned
    }

    pub fn is_dead_ip(&self, ip: Ipv4Addr) -> bool {
        Self::is_dead_cache_subnet(ip) || self.is_learned_dead_subnet(ip) || self.is_blacklisted(ip)
    }

    fn is_dead_host(&self, host: &str) -> bool {
        let now = Instant::now();
        let net_key = self.current_net_key();
        self.dead_hosts
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(net_key, host.to_string()))
            .map(|&exp| exp > now)
            .unwrap_or(false)
    }

    fn mark_dead_host(&self, host: &str) {
        let now = Instant::now();
        let net_key = self.current_net_key();
        let mut guard = self.dead_hosts.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() > 1024 {
            guard.retain(|_, &mut exp| exp > now);
        }
        guard.insert((net_key, host.to_string()), now + DEAD_IP_TTL);
    }

    fn mark_endpoint_failed(&self, url: &str) {
        let until = Instant::now() + DOH_ENDPOINT_COOLDOWN;
        self.endpoint_cooldowns
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(url.to_string(), until);
    }

    fn mark_endpoint_ok(&self, url: &str) {
        self.endpoint_cooldowns.write().unwrap_or_else(|e| e.into_inner()).remove(url);
        let net_key = self.current_net_key();
        let mut pref = self.preferred_doh_by_network.write().unwrap_or_else(|e| e.into_inner());
        if pref.len() > 64 {
            pref.clear();
        }
        pref.insert(net_key, url.to_string());
    }

    fn ordered_doh_urls(&self, primary_url: &str, now: Instant) -> Vec<String> {
        let net_key = self.current_net_key();
        let preferred = self
            .preferred_doh_by_network
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&net_key)
            .cloned();

        let mut all: Vec<String> = Vec::with_capacity(2 + FALLBACK_DOH_URLS.len());
        if let Some(pref) = preferred {
            if !pref.is_empty() {
                all.push(pref);
            }
        }
        if !all.iter().any(|u| u == primary_url) {
            all.push(primary_url.to_string());
        }
        for &fb in FALLBACK_DOH_URLS {
            if !all.iter().any(|u| u == fb) {
                all.push(fb.to_string());
            }
        }

        let cooldowns = self.endpoint_cooldowns.read().unwrap_or_else(|e| e.into_inner());
        let mut ready = Vec::with_capacity(all.len());
        let mut cooled: Vec<(Instant, String)> = Vec::new();
        for url in all {
            match cooldowns.get(&url) {
                Some(&until) if until > now => cooled.push((until, url)),
                _ => ready.push(url),
            }
        }
        cooled.sort_by_key(|(until, _)| *until);
        ready.extend(cooled.into_iter().map(|(_, u)| u));
        ready
    }

    fn record_resolved_ips(&self, name: &str, resp_wire: &[u8]) {
        let ips = extract_a_records(resp_wire);
        if ips.is_empty() {
            return;
        }
        let lower_name = name.to_ascii_lowercase();
        {
            let mut domain_guard = self.ip_to_domains.write().unwrap_or_else(|e| e.into_inner());
            if domain_guard.len() > 4096 {
                domain_guard.clear();
            }
            for ip in &ips {
                domain_guard.insert(*ip, lower_name.clone());
            }
        }

        let is_googlevideo = lower_name.ends_with("googlevideo.com");
        // Apply TCP_MAXSEG=120 ONLY for YouTube web/API hosts, never video media CDNs
        let is_api_mss = matches!(
            lower_name.as_str(),
            "www.youtube.com" | "youtube.com" | "m.youtube.com" | "youtubei.googleapis.com"
        );
        if is_googlevideo {
            let mut guard = self.googlevideo_ips.write().unwrap_or_else(|e| e.into_inner());
            if guard.len() > 2048 {
                guard.clear();
            }
            for ip in &ips {
                guard.insert(*ip);
            }
        }
        if is_api_mss {
            let mut m_guard = self.api_mss_ips.write().unwrap_or_else(|e| e.into_inner());
            if m_guard.len() > 1024 {
                m_guard.clear();
            }
            for ip in ips {
                m_guard.insert(ip);
            }
        }
    }

    pub async fn set_url(&self, url: String) {
        *self.doh_url.write().await = url;
        self.endpoint_cooldowns.write().unwrap_or_else(|e| e.into_inner()).clear();
        let net_key = self.current_net_key();
        self.preferred_doh_by_network
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&net_key);
        self.cache.write().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub async fn resolve_a(&self, host: &str) -> Vec<Ipv4Addr> {
        let query = build_a_query(host);
        if let Some(resp) = self.resolve_wire(&query).await {
            return extract_a_records(&resp);
        }
        Vec::new()
    }

    pub async fn resolve_wire(&self, query_wire: &[u8]) -> Option<Vec<u8>> {
        if query_wire.len() < 12 {
            return None;
        }
        let tx_id = [query_wire[0], query_wire[1]];
        let parsed = parse_question_key(query_wire);

        // Suppress IPv6 AAAA (qtype == 28) and HTTPS/SVCB (qtype == 65) with empty NOERROR
        // so Android apps stay on IPv4 TCP without attempting QUIC from SVCB ALPN hints.
        let suppress_nxdomain = self.suppress_googlevideo_nxdomain();
        if let Some((ref name, qtype, q_end)) = parsed {
            if qtype == 28 || qtype == 65 {
                return Some(build_empty_noerror(query_wire, q_end));
            }
            if !suppress_nxdomain && name.ends_with("googlevideo.com") && self.is_dead_host(name) {
                return Some(build_nxdomain(query_wire, q_end));
            }
            let cached_hit = {
                let guard = self.cache.read().unwrap_or_else(|e| e.into_inner());
                guard
                    .get(&(name.clone(), qtype))
                    .filter(|e| e.expires_at > Instant::now() && e.wire_bytes.len() >= 12)
                    .map(|e| e.wire_bytes.clone())
            };
            if let Some(mut resp) = cached_hit {
                if !suppress_nxdomain
                    && name.ends_with("googlevideo.com")
                    && extract_a_records(&resp).iter().any(|ip| self.is_dead_ip(*ip))
                {
                    self.mark_dead_host(name);
                    return Some(build_nxdomain(query_wire, q_end));
                }
                resp[0] = tx_id[0];
                resp[1] = tx_id[1];
                return Some(resp);
            }
        }

        let primary_url = self.doh_url.read().await.clone();
        let urls = self.ordered_doh_urls(&primary_url, Instant::now());
        let client = self.client.read().unwrap_or_else(|e| e.into_inner()).clone();

        let mut resolved: Option<(Vec<u8>, String)> = None;
        for url in urls {
            match client
                .post(&url)
                .header("Content-Type", "application/dns-message")
                .header("Accept", "application/dns-message")
                .body(query_wire.to_vec())
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => {
                    if let Ok(b) = r.bytes().await {
                        if b.len() >= 12 {
                            self.mark_endpoint_ok(&url);
                            resolved = Some((b.to_vec(), url));
                            break;
                        }
                    }
                    self.mark_endpoint_failed(&url);
                }
                Ok(r) => {
                    self.mark_endpoint_failed(&url);
                    diagnostics::record(
                        "WARN",
                        "doh",
                        format!("DoH {url} status {} -> cooldown 90s", r.status()),
                    );
                }
                Err(e) => {
                    self.mark_endpoint_failed(&url);
                    diagnostics::record(
                        "WARN",
                        "doh",
                        format!("DoH {url} failed: {e} -> cooldown 90s"),
                    );
                }
            }
        }

        let Some((resp, used_url)) = resolved else {
            if let Some((ref name, qtype, _)) = parsed {
                if let Some(stale) = self.lookup_stale_cache(name, qtype, tx_id, Instant::now()) {
                    diagnostics::record(
                        "INFO",
                        "doh",
                        format!("DNS stale-cache hit for {name} (qtype={qtype}) during DoH failover"),
                    );
                    return Some(stale);
                }
                diagnostics::record("WARN", "doh", format!("DNS FAILED for {name} (qtype={qtype})"));
            }
            return Some(build_servfail(query_wire));
        };

        if let Some((name, qtype, q_end)) = parsed {
            self.record_resolved_ips(&name, &resp);

            if !self.suppress_googlevideo_nxdomain() && name.ends_with("googlevideo.com") {
                let a_ips = extract_a_records(&resp);
                let https_hints = extract_https_ipv4_hints(&resp);
                let hit_dead = a_ips.iter().any(|ip| self.is_dead_ip(*ip))
                    || https_hints.iter().any(|ip| self.is_dead_ip(*ip));
                if hit_dead {
                    self.mark_dead_host(&name);
                    let nx = build_nxdomain(query_wire, q_end);
                    diagnostics::record(
                        "WARN",
                        "doh",
                        format!("DNS NXDOMAIN {name} (qtype={qtype}) -> dead ISP cache IP"),
                    );
                    let mut guard = self.cache.write().unwrap_or_else(|e| e.into_inner());
                    guard.insert(
                        (name, qtype),
                        CachedResponse {
                            wire_bytes: nx.clone(),
                            expires_at: Instant::now() + Duration::from_secs(30),
                        },
                    );
                    return Some(nx);
                }
            }

            diagnostics::record(
                "INFO",
                "doh",
                format!("DNS ok {name} (qtype={qtype}) via {used_url} ({}B)", resp.len()),
            );
            let ttl_secs = extract_min_ttl(&resp).clamp(15, 300);
            let mut guard = self.cache.write().unwrap_or_else(|e| e.into_inner());
            if guard.len() > 1024 {
                let now = Instant::now();
                guard.retain(|_, v| v.expires_at + STALE_CACHE_GRACE > now);
            }
            guard.insert(
                (name, qtype),
                CachedResponse {
                    wire_bytes: resp.clone(),
                    expires_at: Instant::now() + Duration::from_secs(ttl_secs),
                },
            );
        }

        Some(resp)
    }

    fn lookup_stale_cache(
        &self,
        name: &str,
        qtype: u16,
        tx_id: [u8; 2],
        now: Instant,
    ) -> Option<Vec<u8>> {
        let mut resp = {
            let guard = self.cache.read().unwrap_or_else(|e| e.into_inner());
            guard
                .get(&(name.to_string(), qtype))
                .filter(|e| e.wire_bytes.len() >= 12 && e.expires_at + STALE_CACHE_GRACE > now)
                .map(|e| e.wire_bytes.clone())?
        };
        if !self.suppress_googlevideo_nxdomain()
            && name.ends_with("googlevideo.com")
            && extract_a_records(&resp).iter().any(|ip| self.is_dead_ip(*ip))
        {
            return None;
        }
        resp[0] = tx_id[0];
        resp[1] = tx_id[1];
        Some(resp)
    }

    /// Records a DNS response obtained via fallback transport (e.g. WARP MASQUE H2 TCP:53)
    /// into the domain/IP maps and short-lived cache.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn record_external_response(&self, query_wire: &[u8], resp_wire: &[u8]) {
        if resp_wire.len() < 12 {
            return;
        }
        if let Some((name, qtype, _)) = parse_question_key(query_wire) {
            self.record_resolved_ips(&name, resp_wire);
            let ttl_secs = extract_min_ttl(resp_wire).clamp(15, 300);
            let mut guard = self.cache.write().unwrap_or_else(|e| e.into_inner());
            if guard.len() > 1024 {
                let now = Instant::now();
                guard.retain(|_, v| v.expires_at > now);
            }
            guard.insert(
                (name, qtype),
                CachedResponse {
                    wire_bytes: resp_wire.to_vec(),
                    expires_at: Instant::now() + Duration::from_secs(ttl_secs),
                },
            );
        }
    }
}

fn build_a_query(host: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.trim().trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    pkt
}

fn parse_question_key(packet: &[u8]) -> Option<(String, u16, usize)> {
    if packet.len() < 13 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < packet.len() {
        let len = packet[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || pos + len > packet.len() {
            return None;
        }
        let label = String::from_utf8_lossy(&packet[pos..pos + len]).to_lowercase();
        labels.push(label);
        pos += len;
    }
    if pos + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    Some((labels.join("."), qtype, pos + 4))
}

fn extract_min_ttl(packet: &[u8]) -> u64 {
    if packet.len() < 12 {
        return 60;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut pos = 12usize;

    for _ in 0..qdcount {
        pos = match skip_name(packet, pos) {
            Some(p) if p + 4 <= packet.len() => p + 4,
            _ => return 60,
        };
    }

    let mut min_ttl = 300u64;
    for _ in 0..ancount {
        pos = match skip_name(packet, pos) {
            Some(p) => p,
            None => break,
        };
        if pos + 10 > packet.len() {
            break;
        }
        let ttl = u32::from_be_bytes([
            packet[pos + 4],
            packet[pos + 5],
            packet[pos + 6],
            packet[pos + 7],
        ]) as u64;
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        min_ttl = min_ttl.min(ttl);
        pos = pos + 10 + rdlen;
    }
    min_ttl
}

fn skip_name(packet: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0usize;
    while pos < packet.len() && steps < 64 {
        steps += 1;
        let b = packet[pos];
        if b == 0 {
            return Some(pos + 1);
        }
        if (b & 0xC0) == 0xC0 {
            if pos + 2 <= packet.len() {
                return Some(pos + 2);
            }
            return None;
        }
        pos += 1 + (b as usize);
    }
    None
}

fn build_empty_noerror(query: &[u8], q_end: usize) -> Vec<u8> {
    let end = q_end.min(query.len());
    let mut resp = query[..end].to_vec();
    if resp.len() >= 12 {
        resp[2] = (query[2] & 0x01) | 0x81; // QR=1, RD preserved
        resp[3] = 0x80; // RA=1, RCODE=0 (NOERROR)
        resp[4] = 0;
        resp[5] = 1; // QDCOUNT = 1
        resp[6] = 0;
        resp[7] = 0; // ANCOUNT = 0
        resp[8] = 0;
        resp[9] = 0;
        resp[10] = 0;
        resp[11] = 0;
    }
    resp
}

fn build_servfail(query: &[u8]) -> Vec<u8> {
    let mut resp = query.to_vec();
    if resp.len() >= 12 {
        resp[2] = (query[2] & 0x01) | 0x81;
        resp[3] = 0x82; // RA=1, RCODE=2 (SERVFAIL)
        resp[6] = 0;
        resp[7] = 0;
        resp[8] = 0;
        resp[9] = 0;
        resp[10] = 0;
        resp[11] = 0;
    }
    resp
}

fn extract_a_records(packet: &[u8]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if packet.len() < 12 {
        return out;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut pos = 12usize;

    for _ in 0..qdcount {
        pos = match skip_name(packet, pos) {
            Some(p) if p + 4 <= packet.len() => p + 4,
            _ => return out,
        };
    }

    for _ in 0..ancount {
        pos = match skip_name(packet, pos) {
            Some(p) => p,
            None => break,
        };
        if pos + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > packet.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            out.push(Ipv4Addr::new(
                packet[pos],
                packet[pos + 1],
                packet[pos + 2],
                packet[pos + 3],
            ));
        }
        pos += rdlen;
    }
    out
}

fn build_nxdomain(query: &[u8], q_end: usize) -> Vec<u8> {
    let end = q_end.min(query.len());
    let mut resp = query[..end].to_vec();
    if resp.len() >= 12 {
        resp[2] = (query[2] & 0x01) | 0x81; // QR=1, RD preserved
        resp[3] = 0x83; // RA=1, RCODE=3 (NXDOMAIN)
        resp[4] = 0;
        resp[5] = 1; // QDCOUNT = 1
        resp[6] = 0;
        resp[7] = 0; // ANCOUNT = 0
        resp[8] = 0;
        resp[9] = 0; // NSCOUNT = 0
        resp[10] = 0;
        resp[11] = 0; // ARCOUNT = 0
    }
    resp
}

fn extract_https_ipv4_hints(packet: &[u8]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if packet.len() < 12 {
        return out;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut pos = 12usize;

    for _ in 0..qdcount {
        pos = match skip_name(packet, pos) {
            Some(p) if p + 4 <= packet.len() => p + 4,
            _ => return out,
        };
    }

    for _ in 0..ancount {
        pos = match skip_name(packet, pos) {
            Some(p) => p,
            None => break,
        };
        if pos + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > packet.len() {
            break;
        }
        let rdata_end = pos + rdlen;
        if rtype == 65 && rdlen > 3 {
            // SVCB/HTTPS RDATA: SvcPriority (2B) + TargetName + SvcParams
            let mut p = pos + 2;
            if let Some(after_target) = skip_name(packet, p) {
                p = after_target;
                while p + 4 <= rdata_end {
                    let key = u16::from_be_bytes([packet[p], packet[p + 1]]);
                    let val_len = u16::from_be_bytes([packet[p + 2], packet[p + 3]]) as usize;
                    p += 4;
                    if p + val_len > rdata_end {
                        break;
                    }
                    if key == 4 && val_len.is_multiple_of(4) {
                        for &chunk in packet[p..p + val_len].as_chunks::<4>().0 {
                            out.push(Ipv4Addr::from(chunk));
                        }
                    }
                    p += val_len;
                }
            }
        }
        pos = rdata_end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_doh_endpoint_cooldown_and_preferred_ordering() {
        let doh = DohResolver::new("https://1.1.1.1/dns-query".to_string());
        doh.on_network_changed("cell_25002");

        let now = Instant::now();
        let initial = doh.ordered_doh_urls("https://1.1.1.1/dns-query", now);
        assert_eq!(initial[0], "https://1.1.1.1/dns-query");
        assert_eq!(initial[1], "https://8.8.8.8/dns-query");

        // Primary fails -> goes to tail during cooldown, 8.8.8.8 becomes immediate first choice
        doh.mark_endpoint_failed("https://1.1.1.1/dns-query");
        let after_fail = doh.ordered_doh_urls("https://1.1.1.1/dns-query", Instant::now());
        assert_eq!(after_fail[0], "https://8.8.8.8/dns-query");
        assert_eq!(after_fail.last().map(String::as_str), Some("https://1.1.1.1/dns-query"));

        // 8.8.8.8 succeeds -> remembered as preferred for cell_25002
        doh.mark_endpoint_ok("https://8.8.8.8/dns-query");

        // Switching to wifi_home clears cooldowns and starts fresh with primary 1.1.1.1
        doh.on_network_changed("wifi_home");
        let on_wifi = doh.ordered_doh_urls("https://1.1.1.1/dns-query", Instant::now());
        assert_eq!(on_wifi[0], "https://1.1.1.1/dns-query");

        // Returning to cell_25002 remembers 8.8.8.8 as preferred
        doh.on_network_changed("cell_25002");
        let back_on_cell = doh.ordered_doh_urls("https://1.1.1.1/dns-query", Instant::now());
        assert_eq!(back_on_cell[0], "https://8.8.8.8/dns-query");
    }

    #[test]
    fn test_stale_cache_fallback_returns_expired_entry_within_grace() {
        let doh = DohResolver::new("https://1.1.1.1/dns-query".to_string());
        let now = Instant::now();
        let wire = vec![0x11, 0x22, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        doh.cache.write().unwrap().insert(
            ("i.ytimg.com".to_string(), 1),
            CachedResponse {
                wire_bytes: wire,
                expires_at: now - Duration::from_secs(30),
            },
        );
        let stale = doh
            .lookup_stale_cache("i.ytimg.com", 1, [0xAB, 0xCD], now)
            .expect("stale hit within grace");
        assert_eq!(&stale[..2], &[0xAB, 0xCD]);

        // Past STALE_CACHE_GRACE -> None
        let too_old = doh.lookup_stale_cache(
            "i.ytimg.com",
            1,
            [0xAB, 0xCD],
            now + STALE_CACHE_GRACE + Duration::from_secs(1),
        );
        assert!(too_old.is_none());
    }

    #[test]
    fn test_dead_subnet_learning_and_network_isolation() {
        let doh = DohResolver::new("https://1.1.1.1/dns-query".to_string());
        doh.on_network_changed("cell_25002");

        let ip1 = Ipv4Addr::new(173, 194, 5, 41);
        let ip2 = Ipv4Addr::new(173, 194, 5, 42);
        let ip3 = Ipv4Addr::new(173, 194, 5, 99);

        // First failure blacklists only ip1, does not learn /24 yet
        assert!(!doh.record_googlevideo_failure(ip1));
        assert!(doh.is_dead_ip(ip1));
        assert!(!doh.is_learned_dead_subnet(ip3));
        assert!(!doh.is_dead_ip(ip3));

        // Second failure in same /24 learns 173.194.5.0/24 for cell_25002
        assert!(doh.record_googlevideo_failure(ip2));
        assert!(doh.is_learned_dead_subnet(ip3));
        assert!(doh.is_dead_ip(ip3));

        // Switching to another network isolates the learned /24 and blacklisted IPs
        doh.on_network_changed("wifi_friend");
        assert!(!doh.is_learned_dead_subnet(ip3));
        assert!(!doh.is_dead_ip(ip1));
        assert!(!doh.is_dead_ip(ip3));

        // Returning to cell_25002 keeps the learned /24 active
        doh.on_network_changed("cell_25002");
        assert!(doh.is_learned_dead_subnet(ip3));
        assert!(doh.is_dead_ip(ip3));
    }

    #[test]
    fn test_fallback_doh_urls_are_ip_only() {
        assert!(FALLBACK_DOH_URLS.contains(&"https://94.140.14.14/dns-query"));
        for url in FALLBACK_DOH_URLS {
            let host = url
                .strip_prefix("https://")
                .and_then(|s| s.split('/').next())
                .expect("valid https url");
            assert!(
                host.parse::<Ipv4Addr>().is_ok(),
                "fallback DoH URL must be IP-only to avoid circular DNS: {url}"
            );
        }
    }
}
