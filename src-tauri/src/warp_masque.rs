use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, Uri};
use rand::RngCore;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde::Deserialize;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

use crate::db::Database;
use crate::diagnostics;
use crate::doh_resolver::DohResolver;
use crate::dpi_engine;
#[cfg(unix)]
use crate::jni_bridge;
use crate::state::DpiStrategy;
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use std::collections::VecDeque;

const CF_API_HOST: &str = "api.cloudflareclient.com";
const CF_API_VERSION: &str = "v0a4471";
const MASQUE_CONNECT_AUTHORITY: &str = "cloudflareaccess.com:443";

pub const MASQUE_H2_ENDPOINTS: &[(Ipv4Addr, u16)] = &[
    (Ipv4Addr::new(162, 159, 198, 2), 443),
    (Ipv4Addr::new(162, 159, 198, 3), 443),
    (Ipv4Addr::new(162, 159, 198, 4), 443),
    (Ipv4Addr::new(162, 159, 198, 5), 443),
    (Ipv4Addr::new(162, 159, 198, 6), 443),
    (Ipv4Addr::new(162, 159, 198, 2), 8443),
    (Ipv4Addr::new(162, 159, 198, 3), 8443),
    (Ipv4Addr::new(162, 159, 198, 2), 4443),
    (Ipv4Addr::new(162, 159, 198, 2), 8095),
];

/// Reserve MASQUE H2 endpoints in adjacent Cloudflare /24 subnets.
/// Used strictly after primary `MASQUE_H2_ENDPOINTS` fail so normal startup stays fast.
pub const MASQUE_H2_RESERVE_ENDPOINTS: &[(Ipv4Addr, u16)] = &[
    (Ipv4Addr::new(162, 159, 197, 2), 443),
    (Ipv4Addr::new(162, 159, 197, 3), 443),
    (Ipv4Addr::new(162, 159, 197, 4), 443),
    (Ipv4Addr::new(162, 159, 199, 2), 443),
    (Ipv4Addr::new(162, 159, 199, 3), 443),
    (Ipv4Addr::new(162, 159, 199, 4), 443),
    (Ipv4Addr::new(162, 159, 197, 2), 8443),
    (Ipv4Addr::new(162, 159, 199, 2), 8443),
];

pub const MASQUE_CANDIDATE_SNIS: &[&str] = &[
    "google.com",
    "apple.com",
    "microsoft.com",
    "vk.com",
    "gosuslugi.ru",
    "ozon.ru",
    "mail.ru",
    "yandex.ru",
    "rutube.ru",
    "consumer-masque.cloudflareclient.com",
];

const P256_SPKI_HEADER: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
    0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

#[derive(Clone)]
pub struct MasqueAccount {
    pub pkcs8_der: Vec<u8>,
    pub ipv4: Ipv4Addr,
}

pub struct MasqueH2Tunnel {
    pub ipv4: Ipv4Addr,
    pub endpoint_label: String,
    pub sni: String,
    pub split_mode: String,
    pub tx_pkt_tx: mpsc::Sender<Vec<u8>>,
    pub rx_pkt_rx: mpsc::Receiver<Vec<u8>>,
    abort_handles: Vec<JoinHandle<()>>,
}

impl Drop for MasqueH2Tunnel {
    fn drop(&mut self) {
        for h in &self.abort_handles {
            h.abort();
        }
    }
}

trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

#[derive(Debug)]
struct MasqueNoVerify;

impl ServerCertVerifier for MasqueNoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

#[derive(Deserialize)]
struct CfRegResp {
    #[serde(default)]
    id: String,
    #[serde(default)]
    token: String,
    config: CfRegConfig,
}

#[derive(Deserialize)]
struct CfRegConfig {
    interface: CfRegInterface,
}

#[derive(Deserialize)]
struct CfRegInterface {
    addresses: CfRegAddresses,
}

#[derive(Deserialize)]
struct CfRegAddresses {
    v4: String,
}

pub async fn ensure_masque_account(
    db: &Database,
    doh: &DohResolver,
    slot_idx: usize,
) -> Result<MasqueAccount, String> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let rng = SystemRandom::new();
    let suffix = if slot_idx == 0 {
        String::new()
    } else {
        format!("_{slot_idx}")
    };
    let k_pkcs8 = format!("warp_masque_pkcs8_b64{suffix}");
    let k_v4 = format!("warp_masque_ipv4{suffix}");
    let k_id = format!("warp_masque_device_id{suffix}");

    if let (Ok(Some(pkcs8_b64)), Ok(Some(ipv4_str))) =
        (db.get_setting(&k_pkcs8), db.get_setting(&k_v4))
    {
        if let (Ok(pkcs8_der), Ok(ipv4)) = (b64.decode(&pkcs8_b64), ipv4_str.parse::<Ipv4Addr>()) {
            if EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8_der, &rng).is_ok()
            {
                return Ok(MasqueAccount { pkcs8_der, ipv4 });
            }
        }
    }

    diagnostics::record(
        "INFO",
        "warp_h2",
        format!("Enrolling Cloudflare WARP MASQUE ECDSA P-256 identity slot {slot_idx}..."),
    );

    let mut fake_wg = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut fake_wg);
    let mut serial_bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut serial_bytes);

    let reg_body = serde_json::json!({
        "key": b64.encode(fake_wg),
        "install_id": "",
        "fcm_token": "",
        "tos": "2025-01-01T00:00:00.000Z",
        "model": "Android",
        "serial_number": hex::encode(serial_bytes),
        "os_version": "",
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
        "locale": "en_US"
    });

    let reg_path = format!("/{CF_API_VERSION}/reg");
    let reg_resp: CfRegResp = cf_api_request(doh, "POST", &reg_path, None, &reg_body).await?;
    if reg_resp.id.is_empty() || reg_resp.token.is_empty() {
        return Err("Cloudflare MASQUE reg response missing id/token".to_string());
    }

    let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| "ECDSA P-256 key generation failed".to_string())?;
    let pkcs8_der = pkcs8_doc.as_ref().to_vec();
    let keypair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8_der, &rng)
        .map_err(|_| "ECDSA P-256 parse failed".to_string())?;
    let spki_der = build_p256_spki(keypair.public_key().as_ref())?;

    let enroll_body = serde_json::json!({
        "key": b64.encode(&spki_der),
        "key_type": "secp256r1",
        "tunnel_type": "masque"
    });
    let patch_path = format!("/{CF_API_VERSION}/reg/{}", reg_resp.id);
    let enrolled: CfRegResp =
        cf_api_request(doh, "PATCH", &patch_path, Some(&reg_resp.token), &enroll_body).await?;

    let ipv4 = enrolled
        .config
        .interface
        .addresses
        .v4
        .split('/')
        .next()
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .unwrap_or(Ipv4Addr::new(172, 16, 0, 2));

    let _ = db.set_setting(&k_pkcs8, &b64.encode(&pkcs8_der));
    let _ = db.set_setting(&k_v4, &ipv4.to_string());
    let _ = db.set_setting(&k_id, &reg_resp.id);

    diagnostics::record(
        "INFO",
        "warp_h2",
        format!(
            "MASQUE identity slot {slot_idx} enrolled (id={}, ipv4={ipv4})",
            reg_resp.id
        ),
    );

    Ok(MasqueAccount { pkcs8_der, ipv4 })
}

async fn cf_api_request<T: for<'de> Deserialize<'de>>(
    doh: &DohResolver,
    method: &str,
    path: &str,
    bearer_token: Option<&str>,
    body: &serde_json::Value,
) -> Result<T, String> {
    if let Ok(resp) = cf_api_direct(method, path, bearer_token, body).await {
        return Ok(resp);
    }

    let mut ips = doh.resolve_a(CF_API_HOST).await;
    if ips.is_empty() {
        ips.push(Ipv4Addr::new(162, 159, 137, 105));
        ips.push(Ipv4Addr::new(162, 159, 138, 105));
    }

    let mut last_err = "All Cloudflare API DPI-split attempts failed".to_string();
    for ip in ips.into_iter().take(4) {
        for split_mode in ["tls_record", "tls_record_oob", "sni_oob", "sni"] {
            match cf_api_dpi_split(ip, split_mode, method, path, bearer_token, body).await {
                Ok(r) => return Ok(r),
                Err(e) => last_err = e,
            }
        }
    }
    Err(last_err)
}

async fn cf_api_direct<T: for<'de> Deserialize<'de>>(
    method: &str,
    path: &str,
    bearer_token: Option<&str>,
    body: &serde_json::Value,
) -> Result<T, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(4))
        .connect_timeout(Duration::from_secs(3))
        .build()
        .map_err(|e| format!("reqwest build: {e}"))?;

    let url = format!("https://{CF_API_HOST}{path}");
    let req_method = match method {
        "PATCH" => reqwest::Method::PATCH,
        _ => reqwest::Method::POST,
    };
    let mut req = client
        .request(req_method, &url)
        .header("User-Agent", "WARP for Android")
        .header("CF-Client-Version", "a-6.35-4471")
        .header("Content-Type", "application/json; charset=UTF-8")
        .json(body);

    if let Some(tok) = bearer_token {
        req = req.header("Authorization", format!("Bearer {tok}"));
    }

    let resp = req.send().await.map_err(|e| format!("CF API {method} {path}: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.map_err(|e| format!("CF API read: {e}"))?;
    if !status.is_success() {
        return Err(format!("CF API {method} {path} HTTP {status}: {text}"));
    }
    serde_json::from_str::<T>(&text).map_err(|e| format!("CF API parse: {e}"))
}

async fn cf_api_dpi_split<T: for<'de> Deserialize<'de>>(
    ip: Ipv4Addr,
    split_mode: &str,
    method: &str,
    path: &str,
    bearer_token: Option<&str>,
    body: &serde_json::Value,
) -> Result<T, String> {
    use rustls::pki_types::ServerName;

    let tcp_sock = TcpSocket::new_v4().map_err(|e| format!("tcp socket: {e}"))?;
    #[cfg(unix)]
    if !jni_bridge::protect_socket(tcp_sock.as_raw_fd()) {
        return Err("protect_socket failed for CF API".to_string());
    }
    let remote = SocketAddr::V4(SocketAddrV4::new(ip, 443));
    let mut tcp = tokio::time::timeout(Duration::from_secs(4), tcp_sock.connect(remote))
        .await
        .map_err(|_| format!("connect {remote} timeout"))?
        .map_err(|e| format!("connect {remote}: {e}"))?;
    let _ = tcp.set_nodelay(true);

    let (client_io, mut bridge_io) = tokio::io::duplex(32768);
    let strategy = DpiStrategy {
        id: "warp_masque_reg_split".to_string(),
        name: "WARP MASQUE Reg".to_string(),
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
    let tls_cfg = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let server_name =
        ServerName::try_from(CF_API_HOST.to_string()).map_err(|e| format!("server name: {e}"))?;

    let mut tls = tokio::time::timeout(
        Duration::from_secs(5),
        connector.connect(server_name, client_io),
    )
    .await
    .map_err(|_| "CF API TLS timeout".to_string())?
    .map_err(|e| format!("CF API TLS: {e}"))?;

    let body_str = serde_json::to_string(body).map_err(|e| format!("json: {e}"))?;
    let auth_hdr = match bearer_token {
        Some(tok) => format!("Authorization: Bearer {tok}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {CF_API_HOST}\r\nUser-Agent: WARP for Android\r\nCF-Client-Version: a-6.35-4471\r\nContent-Type: application/json; charset=UTF-8\r\n{auth_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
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
        return Err(format!("malformed CF HTTP response ({}B)", raw_resp.len()));
    };
    let headers = String::from_utf8_lossy(&raw_resp[..hdr_end]);
    let body_raw = &raw_resp[hdr_end + 4..];
    let status_line = headers.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") && !status_line.contains(" 201 ") {
        return Err(format!("CF API {method} {path} status: {status_line}"));
    }

    let json_bytes = if headers.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        decode_chunked_body(body_raw)
    } else {
        body_raw.to_vec()
    };
    let json_body = String::from_utf8_lossy(&json_bytes);

    serde_json::from_str::<T>(json_body.trim()).map_err(|e| format!("CF JSON parse: {e}"))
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

pub fn build_p256_spki(uncompressed_pub: &[u8]) -> Result<Vec<u8>, String> {
    if uncompressed_pub.len() != 65 || uncompressed_pub[0] != 0x04 {
        return Err(format!(
            "Invalid P-256 uncompressed pubkey ({}B)",
            uncompressed_pub.len()
        ));
    }
    let mut spki = Vec::with_capacity(91);
    spki.extend_from_slice(&P256_SPKI_HEADER);
    spki.extend_from_slice(uncompressed_pub);
    Ok(spki)
}

fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn format_utc_time(unix_secs: u64) -> String {
    let days = (unix_secs / 86400) as i64;
    let sod = unix_secs % 86400;
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;

    // Howard Hinnant civil-from-days algorithm
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let yy = (year % 100).unsigned_abs();

    format!("{yy:02}{m:02}{d:02}{hour:02}{min:02}{sec:02}Z")
}

pub fn build_self_signed_p256_cert(pkcs8_der: &[u8]) -> Result<Vec<u8>, String> {
    let rng = SystemRandom::new();
    let keypair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_der, &rng)
        .map_err(|_| "Invalid ECDSA P-256 PKCS8".to_string())?;
    let spki = build_p256_spki(keypair.public_key().as_ref())?;

    // ecdsa-with-SHA256: 1.2.840.10045.4.3.2
    let sig_alg = [
        0x30u8, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02,
    ];

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_735_689_600);
    let not_before = format_utc_time(now.saturating_sub(3600));
    let not_after = format_utc_time(now.saturating_add(7 * 86400));

    let mut validity_inner = Vec::new();
    validity_inner.extend_from_slice(&der_wrap(0x17, not_before.as_bytes()));
    validity_inner.extend_from_slice(&der_wrap(0x17, not_after.as_bytes()));
    let validity = der_wrap(0x30, &validity_inner);

    let mut tbs_inner = Vec::with_capacity(200);
    tbs_inner.extend_from_slice(&[0xA0, 0x03, 0x02, 0x01, 0x02]); // version = v3 (2)
    tbs_inner.extend_from_slice(&[0x02, 0x01, 0x01]); // serialNumber = 1
    tbs_inner.extend_from_slice(&sig_alg); // signature
    tbs_inner.extend_from_slice(&[0x30, 0x00]); // issuer = empty SEQUENCE
    tbs_inner.extend_from_slice(&validity); // validity
    tbs_inner.extend_from_slice(&[0x30, 0x00]); // subject = empty SEQUENCE
    tbs_inner.extend_from_slice(&spki); // subjectPublicKeyInfo
    let tbs = der_wrap(0x30, &tbs_inner);

    let sig = keypair
        .sign(&rng, &tbs)
        .map_err(|_| "ECDSA P-256 sign failed".to_string())?;
    let mut bit_string_body = Vec::with_capacity(1 + sig.as_ref().len());
    bit_string_body.push(0x00);
    bit_string_body.extend_from_slice(sig.as_ref());
    let sig_bit_string = der_wrap(0x03, &bit_string_body);

    let mut cert_inner = Vec::with_capacity(tbs.len() + sig_alg.len() + sig_bit_string.len());
    cert_inner.extend_from_slice(&tbs);
    cert_inner.extend_from_slice(&sig_alg);
    cert_inner.extend_from_slice(&sig_bit_string);
    Ok(der_wrap(0x30, &cert_inner))
}

pub fn build_masque_tls_config(pkcs8_der: &[u8]) -> Result<ClientConfig, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert_der = build_self_signed_p256_cert(pkcs8_der)?;
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der.to_vec()));
    let mut cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(MasqueNoVerify))
        .with_client_auth_cert(vec![CertificateDer::from(cert_der)], key_der)
        .map_err(|e| format!("MASQUE mTLS config: {e}"))?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
}

pub async fn connect_masque_h2(
    account: &MasqueAccount,
    endpoint_ip: Ipv4Addr,
    port: u16,
    sni: &str,
    split_mode: &str,
    is_cellular: bool,
) -> Result<MasqueH2Tunnel, String> {
    let remote = SocketAddr::V4(SocketAddrV4::new(endpoint_ip, port));
    let tcp_sock = TcpSocket::new_v4().map_err(|e| format!("tcp socket: {e}"))?;
    #[cfg(unix)]
    if !jni_bridge::protect_socket(tcp_sock.as_raw_fd()) {
        return Err("protect_socket failed for MASQUE H2".to_string());
    }

    let tcp = tokio::time::timeout(Duration::from_secs(4), tcp_sock.connect(remote))
        .await
        .map_err(|_| format!("MASQUE connect {remote} timeout"))?
        .map_err(|e| format!("MASQUE connect {remote}: {e}"))?;
    let _ = tcp.set_nodelay(true);

    let mut abort_handles = Vec::new();
    let io: Box<dyn AsyncReadWrite> = if split_mode == "direct" {
        Box::new(tcp)
    } else {
        let (client_io, mut bridge_io) = tokio::io::duplex(262_144);
        let strategy = DpiStrategy {
            id: format!("masque_{split_mode}"),
            name: "MASQUE Split".to_string(),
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
        let mut raw_tcp = tcp;
        let pump = tokio::spawn(async move {
            let mut first_buf = vec![0u8; 8192];
            let Ok(n) = bridge_io.read(&mut first_buf).await else {
                return;
            };
            if n == 0 {
                return;
            }
            if dpi_engine::send_initial_payload(&mut raw_tcp, remote, &first_buf[..n], &strategy)
                .await
                .is_err()
            {
                return;
            }
            let _ = tokio::io::copy_bidirectional(&mut bridge_io, &mut raw_tcp).await;
        });
        abort_handles.push(pump);
        Box::new(client_io)
    };

    let tls_cfg = build_masque_tls_config(&account.pkcs8_der)?;
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let server_name =
        ServerName::try_from(sni.to_string()).map_err(|e| format!("MASQUE SNI: {e}"))?;

    let tls_stream =
        tokio::time::timeout(Duration::from_millis(3500), connector.connect(server_name, io))
            .await
            .map_err(|_| format!("MASQUE TLS {remote}[{sni}] ({split_mode}) timeout"))?
            .map_err(|e| format!("MASQUE TLS {remote}[{sni}] ({split_mode}): {e}"))?;

    let (init_win, conn_win) = if is_cellular {
        (98_304u32, 196_608u32)
    } else {
        (2 * 1024 * 1024u32, 4 * 1024 * 1024u32)
    };
    let mut h2_builder = h2::client::Builder::new();
    h2_builder
        .initial_window_size(init_win)
        .initial_connection_window_size(conn_win)
        .max_frame_size(16384);

    let (send_request, h2_conn) =
        tokio::time::timeout(Duration::from_secs(3), h2_builder.handshake(tls_stream))
            .await
            .map_err(|_| "MASQUE H2 handshake timeout".to_string())?
            .map_err(|e| format!("MASQUE H2 handshake: {e}"))?;

    let conn_handle = tokio::spawn(async move {
        if let Err(e) = h2_conn.await {
            diagnostics::record("WARN", "warp_h2", format!("MASQUE H2 conn ended: {e}"));
        }
    });
    abort_handles.push(conn_handle);

    let uri: Uri = MASQUE_CONNECT_AUTHORITY
        .parse()
        .map_err(|e| format!("MASQUE URI: {e}"))?;
    let mut req = Request::builder()
        .method(Method::CONNECT)
        .uri(uri)
        .body(())
        .map_err(|e| format!("MASQUE req build: {e}"))?;
    req.headers_mut().insert(
        HeaderName::from_static("cf-connect-proto"),
        HeaderValue::from_static("cf-connect-ip"),
    );
    req.headers_mut().insert(
        HeaderName::from_static("pq-enabled"),
        HeaderValue::from_static("false"),
    );
    req.headers_mut()
        .insert(HeaderName::from_static("user-agent"), HeaderValue::from_static(""));

    let mut send_request = send_request
        .ready()
        .await
        .map_err(|e| format!("MASQUE H2 ready: {e}"))?;
    let (resp_fut, send_stream) = send_request
        .send_request(req, false)
        .map_err(|e| format!("MASQUE send CONNECT: {e}"))?;

    let resp = tokio::time::timeout(Duration::from_millis(3500), resp_fut)
        .await
        .map_err(|_| "MASQUE CONNECT response timeout".to_string())?
        .map_err(|e| format!("MASQUE CONNECT response: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("MASQUE CONNECT HTTP {}", resp.status()));
    }

    let mut recv_stream = resp.into_body();
    let tx_cap = if is_cellular { 64 } else { 256 };
    let (tx_pkt_tx, mut tx_pkt_rx) = mpsc::channel::<Vec<u8>>(tx_cap);
    let (rx_pkt_tx, mut rx_pkt_rx) = mpsc::channel::<Vec<u8>>(1024);

    let mut tx_send_stream = send_stream;
    let tx_task = tokio::spawn(async move {
        while let Some(ip_pkt) = tx_pkt_rx.recv().await {
            let capsule = encode_datagram_capsule(&ip_pkt);
            let mut offset = 0usize;
            while offset < capsule.len() {
                let rem = capsule.len() - offset;
                tx_send_stream.reserve_capacity(rem);
                let cap = std::future::poll_fn(|cx| match tx_send_stream.poll_capacity(cx) {
                    Poll::Ready(Some(Ok(n))) if n > 0 => Poll::Ready(Some(n)),
                    Poll::Ready(Some(Ok(_))) => {
                        tx_send_stream.reserve_capacity(rem);
                        Poll::Pending
                    }
                    Poll::Ready(Some(Err(e))) => {
                        diagnostics::record("WARN", "warp_h2", format!("MASQUE H2 tx capacity err: {e}"));
                        Poll::Ready(None)
                    }
                    Poll::Ready(None) => {
                        diagnostics::record("WARN", "warp_h2", "MASQUE H2 tx capacity closed");
                        Poll::Ready(None)
                    }
                    Poll::Pending => Poll::Pending,
                })
                .await;
                let Some(avail) = cap else { return; };
                let chunk_len = avail.min(rem);
                let chunk = Bytes::copy_from_slice(&capsule[offset..offset + chunk_len]);
                if let Err(e) = tx_send_stream.send_data(chunk, false) {
                    diagnostics::record("WARN", "warp_h2", format!("MASQUE H2 tx send_data err: {e}"));
                    return;
                }
                offset += chunk_len;
            }
        }
    });
    abort_handles.push(tx_task);

    let rx_task = tokio::spawn(async move {
        let mut recv_buf: Vec<u8> = Vec::with_capacity(16384);
        loop {
            match recv_stream.data().await {
                Some(Ok(chunk)) => {
                    let _ = recv_stream.flow_control().release_capacity(chunk.len());
                    recv_buf.extend_from_slice(&chunk);

                    let (packets, consumed) = extract_datagram_capsules(&recv_buf);
                    if consumed > 0 {
                        recv_buf.drain(..consumed);
                    }
                    for pkt in packets {
                        if rx_pkt_tx.send(pkt).await.is_err() {
                            return;
                        }
                    }
                }
                Some(Err(e)) => {
                    diagnostics::record("WARN", "warp_h2", format!("MASQUE H2 rx ended: {e}"));
                    break;
                }
                None => {
                    diagnostics::record("WARN", "warp_h2", "MASQUE H2 rx ended: EOF");
                    break;
                }
            }
        }
    });
    abort_handles.push(rx_task);

    // Verify real data-plane connectivity over H2 CONNECT-IP with a DNS A query to 1.1.1.1:53
    let dns_query: [u8; 32] = [
        0xAB, 0xCE, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, b'w', b'w',
        b'w', 0x06, b'g', b'o', b'o', b'g', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01,
        0x00, 0x01,
    ];
    let probe_pkt = crate::tun_router::build_ipv4_udp_packet(
        account.ipv4,
        54322,
        Ipv4Addr::new(1, 1, 1, 1),
        53,
        &dns_query,
    );
    if tx_pkt_tx.send(probe_pkt).await.is_err() {
        return Err("MASQUE H2 probe send failed".to_string());
    }

    let probe_deadline = tokio::time::Instant::now() + Duration::from_millis(2500);
    loop {
        let rem = probe_deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(format!("MASQUE H2 {remote}[{sni}] ({split_mode}) probe timeout"));
        }
        match tokio::time::timeout(rem, rx_pkt_rx.recv()).await {
            Ok(Some(pkt)) => {
                if pkt.len() >= 20 && (pkt[0] >> 4) == 4 {
                    break;
                }
            }
            Ok(None) => {
                return Err(format!(
                    "MASQUE H2 {remote}[{sni}] ({split_mode}) closed during probe"
                ));
            }
            Err(_) => {
                return Err(format!("MASQUE H2 {remote}[{sni}] ({split_mode}) probe timeout"));
            }
        }
    }

    Ok(MasqueH2Tunnel {
        ipv4: account.ipv4,
        endpoint_label: format!("H2:{remote}[{sni}]({split_mode})"),
        sni: sni.to_string(),
        split_mode: split_mode.to_string(),
        tx_pkt_tx,
        rx_pkt_rx,
        abort_handles,
    })
}

struct VirtualVerifyDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualVerifyDevice {
    fn new() -> Self {
        Self {
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
        }
    }
}

struct VerifyRxTok(Vec<u8>);
impl RxToken for VerifyRxTok {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VerifyTxTok<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for VerifyTxTok<'a> {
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

impl Device for VirtualVerifyDevice {
    type RxToken<'a> = VerifyRxTok where Self: 'a;
    type TxToken<'a> = VerifyTxTok<'a> where Self: 'a;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VerifyRxTok(pkt), VerifyTxTok(&mut self.tx_queue)))
    }
    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VerifyTxTok(&mut self.tx_queue))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1280;
        caps
    }
}

/// Verifies that the tunnel passes >= 28 KiB from Cloudflare over port 443 so 16 KB TSPU-capped SNIs fail immediately.
pub async fn verify_masque_not_16kb_capped(
    tun: &mut MasqueH2Tunnel,
    doh: &DohResolver,
) -> Result<(), String> {
    let target_ip = doh
        .resolve_a("speed.cloudflare.com")
        .await
        .into_iter()
        .next()
        .unwrap_or(Ipv4Addr::new(104, 16, 132, 229));

    let mut device = VirtualVerifyDevice::new();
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
    let rx_buf = tcp::SocketBuffer::new(vec![0u8; 65_536]);
    let tx_buf = tcp::SocketBuffer::new(vec![0u8; 32_768]);
    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
    sock.set_congestion_control(tcp::CongestionControl::Cubic);
    sock.set_timeout(Some(smoltcp::time::Duration::from_secs(4)));
    sock.connect(iface.context(), (IpAddress::Ipv4(target_ip), 443), 55123)
        .map_err(|e| format!("verify connect: {e:?}"))?;
    let handle = sockets.add(sock);

    let (app_out_tx, mut app_out_rx) = mpsc::channel::<Vec<u8>>(64);
    let (app_in_tx, mut app_in_rx) = mpsc::channel::<Vec<u8>>(64);

    let mut tls_handle = tokio::spawn(async move {
        let (client_io, mut bridge_io) = tokio::io::duplex(65_536);
        let bridge_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            let mut write_closed = false;
            loop {
                tokio::select! {
                    maybe_in = app_in_rx.recv(), if !write_closed => {
                        match maybe_in {
                            Some(data) => {
                                if bridge_io.write_all(&data).await.is_err() {
                                    break;
                                }
                            }
                            None => {
                                write_closed = true;
                                let _ = bridge_io.shutdown().await;
                            }
                        }
                    }
                    res = bridge_io.read(&mut buf) => {
                        match res {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if app_out_tx.send(buf[..n].to_vec()).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });

        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let sname = ServerName::try_from("speed.cloudflare.com".to_string())
            .map_err(|e| format!("verify sni: {e}"))?;
        let mut tls = tokio::time::timeout(
            Duration::from_millis(2500),
            connector.connect(sname, client_io),
        )
        .await
        .map_err(|_| "verify TLS timeout".to_string())?
        .map_err(|e| format!("verify TLS: {e}"))?;

        let req = "GET /__down?bytes=32768 HTTP/1.1\r\nHost: speed.cloudflare.com\r\nConnection: close\r\n\r\n";
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("verify write: {e}"))?;
        tls.flush().await.map_err(|e| format!("verify flush: {e}"))?;

        let mut total = 0usize;
        let mut buf = vec![0u8; 16384];
        let dl = tokio::time::Instant::now() + Duration::from_millis(4500);
        while tokio::time::Instant::now() < dl {
            let rem = dl.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(rem, tls.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    total += n;
                    if total >= 28_672 {
                        bridge_task.abort();
                        return Ok(total);
                    }
                }
                Ok(Err(e)) => {
                    bridge_task.abort();
                    return Err(format!("verify read err after {total}B: {e}"));
                }
                Err(_) => break,
            }
        }
        bridge_task.abort();
        if total >= 28_672 {
            Ok(total)
        } else {
            Err(format!("verify stalled at {total}B (<28KB TSPU cutoff)"))
        }
    });

    let mut pending_out = VecDeque::<u8>::new();
    let mut established = false;
    let mut tick = tokio::time::interval(Duration::from_millis(2));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let overall_dl = tokio::time::Instant::now() + Duration::from_millis(5500);

    let res = loop {
        if tokio::time::Instant::now() >= overall_dl {
            tls_handle.abort();
            break Err("16KB anti-throttle verify overall timeout".to_string());
        }
        tokio::select! {
            r = &mut tls_handle => {
                break match r {
                    Ok(inner) => inner.map(|_| ()),
                    Err(e) => Err(format!("verify task: {e}")),
                };
            }
            maybe_pkt = tun.rx_pkt_rx.recv() => {
                match maybe_pkt {
                    Some(pkt) => {
                        device.rx_queue.push_back(pkt);
                        while let Ok(more) = tun.rx_pkt_rx.try_recv() {
                            device.rx_queue.push_back(more);
                        }
                    }
                    None => {
                        tls_handle.abort();
                        break Err("tunnel closed during 28KB verify".to_string());
                    }
                }
            }
            maybe_chunk = app_out_rx.recv() => {
                if let Some(c) = maybe_chunk {
                    pending_out.extend(c);
                }
            }
            _ = tick.tick() => {}
        }

        while let Ok(c) = app_out_rx.try_recv() {
            pending_out.extend(c);
        }

        iface.poll(SmolInstant::now(), &mut device, &mut sockets);
        {
            let sock = sockets.get_mut::<tcp::Socket>(handle);
            if sock.state() == tcp::State::Established {
                established = true;
            }
            if established {
                while !pending_out.is_empty() && sock.can_send() {
                    let (a, b) = pending_out.as_slices();
                    let s = if !a.is_empty() { a } else { b };
                    if s.is_empty() {
                        break;
                    }
                    if let Ok(sent) = sock.send_slice(s) {
                        if sent == 0 {
                            break;
                        }
                        pending_out.drain(..sent);
                    } else {
                        break;
                    }
                }
                if sock.can_recv() && app_in_tx.capacity() > 0 {
                    let mut out = Vec::new();
                    let _ = sock.recv(|d| {
                        out.extend_from_slice(d);
                        (d.len(), ())
                    });
                    if !out.is_empty() {
                        let _ = app_in_tx.try_send(out);
                    }
                }
            }
        }
        iface.poll(SmolInstant::now(), &mut device, &mut sockets);

        while let Some(pkt) = device.tx_queue.pop_front() {
            if tun.tx_pkt_tx.send(pkt).await.is_err() {
                tls_handle.abort();
                return Err("tunnel tx closed during 28KB verify".to_string());
            }
        }
    };

    res
}

pub fn append_quic_varint(dst: &mut Vec<u8>, v: u64) {
    if v < 64 {
        dst.push(v as u8);
    } else if v < 16384 {
        let b = (v as u16 | 0x4000).to_be_bytes();
        dst.extend_from_slice(&b);
    } else if v < (1 << 30) {
        let b = (v as u32 | 0x8000_0000).to_be_bytes();
        dst.extend_from_slice(&b);
    } else {
        let b = (v | 0xC000_0000_0000_0000).to_be_bytes();
        dst.extend_from_slice(&b);
    }
}

pub fn parse_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let n = 1usize << (first >> 6);
    if buf.len() < n {
        return None;
    }
    let mut v = (first & 0x3F) as u64;
    for &b in &buf[1..n] {
        v = (v << 8) | (b as u64);
    }
    Some((v, n))
}

pub fn encode_datagram_capsule(ip_pkt: &[u8]) -> Vec<u8> {
    // Cloudflare H2 CONNECT-IP DATAGRAM capsule carries the raw IP packet directly without context_id prefix
    let mut out = Vec::with_capacity(4 + ip_pkt.len());
    append_quic_varint(&mut out, 0);
    append_quic_varint(&mut out, ip_pkt.len() as u64);
    out.extend_from_slice(ip_pkt);
    out
}

pub fn extract_datagram_capsules(buf: &[u8]) -> (Vec<Vec<u8>>, usize) {
    let mut packets = Vec::new();
    let mut offset = 0usize;

    while offset < buf.len() {
        let Some((cap_type, tlen)) = parse_quic_varint(&buf[offset..]) else {
            break;
        };
        let Some(len_offset) = offset.checked_add(tlen) else {
            break;
        };
        let Some((cap_len_u64, llen)) = parse_quic_varint(&buf[len_offset..]) else {
            break;
        };
        let Ok(cap_len) = usize::try_from(cap_len_u64) else {
            break;
        };
        let header_len = tlen + llen;
        let Some(total_len) = header_len.checked_add(cap_len) else {
            break;
        };
        let Some(end_offset) = offset.checked_add(total_len) else {
            break;
        };
        if end_offset > buf.len() {
            break;
        }
        let payload = &buf[offset + header_len..end_offset];
        if cap_type == 0 {
            if payload.len() >= 20 && (payload[0] >> 4 == 4 || payload[0] >> 4 == 6) {
                packets.push(payload.to_vec());
            } else if payload.len() > 20
                && payload[0] == 0x00
                && (payload[1] >> 4 == 4 || payload[1] >> 4 == 6)
            {
                packets.push(payload[1..].to_vec());
            }
        }
        offset = end_offset;
    }

    (packets, offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_p256_spki_and_self_signed_cert_loads_in_rustls() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("generate pkcs8");
        let kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                .expect("parse pkcs8");
        let spki = build_p256_spki(kp.public_key().as_ref()).expect("spki");
        assert_eq!(spki.len(), 91);

        let cfg = build_masque_tls_config(pkcs8.as_ref()).expect("rustls client config");
        assert_eq!(cfg.alpn_protocols, vec![b"h2".to_vec()]);
    }

    #[test]
    fn test_masque_capsule_varint_roundtrip() {
        for v in [0u64, 1, 63, 64, 1280, 16383, 16384, 1_000_000] {
            let mut enc = Vec::new();
            append_quic_varint(&mut enc, v);
            let (dec, used) = parse_quic_varint(&enc).expect("decode varint");
            assert_eq!(dec, v);
            assert_eq!(used, enc.len());
        }

        let mut pkt1 = vec![0x45u8; 24];
        pkt1[2..4].copy_from_slice(&24u16.to_be_bytes());
        let mut pkt2 = vec![0x45u8; 28];
        pkt2[2..4].copy_from_slice(&28u16.to_be_bytes());
        let mut stream = Vec::new();
        // Control capsule type=1 (ADDRESS_ASSIGN) that should be skipped cleanly
        append_quic_varint(&mut stream, 1);
        append_quic_varint(&mut stream, 3);
        stream.extend_from_slice(&[0xDE, 0xAD, 0xBE]);
        stream.extend_from_slice(&encode_datagram_capsule(&pkt1));
        stream.extend_from_slice(&encode_datagram_capsule(&pkt2));
        // Partial trailing capsule
        stream.extend_from_slice(&[0x00, 0x20, 0x45, 0x00]);

        let (out, consumed) = extract_datagram_capsules(&stream);
        assert_eq!(out, vec![pkt1, pkt2]);
        assert_eq!(stream.len() - consumed, 4);

        // Oversized 62-bit varint length must not truncate or overflow
        let mut huge = Vec::new();
        append_quic_varint(&mut huge, 0);
        append_quic_varint(&mut huge, (u32::MAX as u64) + 20);
        huge.extend_from_slice(&[0x45; 24]);
        let (huge_out, huge_consumed) = extract_datagram_capsules(&huge);
        assert!(huge_out.is_empty());
        assert_eq!(huge_consumed, 0);
    }

    #[test]
    fn test_masque_decode_chunked_body_utf8_boundary() {
        let payload = "{\"note\":\"Тест\"}".as_bytes();
        // Split right inside multi-byte 'Т' (0xD0 0xA2)
        let split_idx = 10;
        let mut raw = Vec::new();
        raw.extend_from_slice(format!("{split_idx:x}\r\n").as_bytes());
        raw.extend_from_slice(&payload[..split_idx]);
        raw.extend_from_slice(b"\r\n");
        raw.extend_from_slice(format!("{:x}\r\n", payload.len() - split_idx).as_bytes());
        raw.extend_from_slice(&payload[split_idx..]);
        raw.extend_from_slice(b"\r\n0\r\n\r\n");

        assert_eq!(decode_chunked_body(&raw), payload);
    }
}
