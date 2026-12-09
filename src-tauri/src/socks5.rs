use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

#[cfg(unix)]
use crate::jni_bridge;

#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug, Clone)]
pub enum Socks5Target {
    Domain(String, u16),
    Ipv4(Ipv4Addr, u16),
}

fn format_proxy_addr_for_error(addr: SocketAddr) -> String {
    if addr.ip().is_loopback() {
        format!("{}:<port>", addr.ip())
    } else {
        addr.to_string()
    }
}

/// Connects to `proxy_host:proxy_port` using a TUN-protected socket (`protect_socket`)
/// and performs an RFC 1928 SOCKS5 `CONNECT` (with optional RFC 1929 username/password auth).
pub async fn connect_via_socks5(
    proxy_host: &str,
    proxy_port: u16,
    username: &str,
    password: &str,
    target: Socks5Target,
) -> Result<TcpStream, String> {
    let host = proxy_host.trim();
    if host.is_empty() || proxy_port == 0 {
        return Err("Некорректный адрес SOCKS5 прокси".to_string());
    }

    let proxy_addr: SocketAddr = if let Ok(ip) = host.parse::<Ipv4Addr>() {
        SocketAddr::V4(SocketAddrV4::new(ip, proxy_port))
    } else {
        let mut addrs = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::lookup_host((host, proxy_port)),
        )
        .await
        .map_err(|_| format!("Таймаут DNS для SOCKS5 {host}"))?
        .map_err(|e| format!("Ошибка DNS для SOCKS5 {host}: {e}"))?;
        addrs
            .find(|a| a.is_ipv4())
            .ok_or_else(|| format!("Не найден IPv4-адрес для SOCKS5 {host}"))?
    };

    let sock = TcpSocket::new_v4().map_err(|e| format!("TcpSocket error: {e}"))?;
    #[cfg(unix)]
    if !proxy_addr.ip().is_loopback() && !jni_bridge::protect_socket(sock.as_raw_fd()) {
        return Err("protect_socket вернул false для SOCKS5".to_string());
    }

    let safe_proxy_label = format_proxy_addr_for_error(proxy_addr);
    let mut stream = tokio::time::timeout(Duration::from_secs(4), sock.connect(proxy_addr))
        .await
        .map_err(|_| format!("Таймаут подключения к SOCKS5 {safe_proxy_label}"))?
        .map_err(|e| format!("Не удалось подключиться к SOCKS5 {safe_proxy_label}: {e}"))?;
    let _ = stream.set_nodelay(true);

    // RFC 1928 Greeting
    let has_auth = !username.is_empty();
    let greeting: &[u8] = if has_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        stream.write_all(greeting).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| "SOCKS5 greeting write timeout".to_string())?
    .map_err(|e| format!("SOCKS5 greeting write err: {e}"))?;

    let mut method_resp = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut method_resp))
        .await
        .map_err(|_| "SOCKS5 greeting timeout".to_string())?
        .map_err(|e| format!("SOCKS5 greeting read err: {e}"))?;

    if method_resp[0] != 0x05 {
        return Err(format!("Неподдерживаемая версия SOCKS: {}", method_resp[0]));
    }

    match method_resp[1] {
        0x00 => {}
        0x02 => {
            if !has_auth {
                return Err("SOCKS5 требует логин и пароль".to_string());
            }
            let u_bytes = username.as_bytes();
            let p_bytes = password.as_bytes();
            if u_bytes.len() > 255 || p_bytes.len() > 255 {
                return Err("Логин или пароль SOCKS5 длиннее 255 байт".to_string());
            }
            let mut auth_req = Vec::with_capacity(3 + u_bytes.len() + p_bytes.len());
            auth_req.push(0x01); // RFC 1929 version
            auth_req.push(u_bytes.len() as u8);
            auth_req.extend_from_slice(u_bytes);
            auth_req.push(p_bytes.len() as u8);
            auth_req.extend_from_slice(p_bytes);
            tokio::time::timeout(Duration::from_secs(3), async {
                stream.write_all(&auth_req).await?;
                stream.flush().await
            })
            .await
            .map_err(|_| "SOCKS5 auth write timeout".to_string())?
            .map_err(|e| format!("SOCKS5 auth write err: {e}"))?;

            let mut auth_resp = [0u8; 2];
            tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut auth_resp))
                .await
                .map_err(|_| "SOCKS5 auth timeout".to_string())?
                .map_err(|e| format!("SOCKS5 auth read err: {e}"))?;
            if auth_resp[1] != 0x00 {
                return Err(format!(
                    "Ошибка авторизации SOCKS5 (status=0x{:02x})",
                    auth_resp[1]
                ));
            }
        }
        0xFF => return Err("SOCKS5 отклонил все методы авторизации".to_string()),
        other => return Err(format!("SOCKS5 вернул неизвестный метод 0x{other:02x}")),
    }

    // RFC 1928 CONNECT request
    let mut req = Vec::with_capacity(262);
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
    match target {
        Socks5Target::Domain(ref dom, port) => {
            let db = dom.as_bytes();
            if db.is_empty() || db.len() > 255 {
                return Err(format!("Некорректный домен для SOCKS5 CONNECT: {dom}"));
            }
            req.push(0x03); // ATYP = DOMAINNAME
            req.push(db.len() as u8);
            req.extend_from_slice(db);
            req.extend_from_slice(&port.to_be_bytes());
        }
        Socks5Target::Ipv4(ip, port) => {
            req.push(0x01); // ATYP = IPv4
            req.extend_from_slice(&ip.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
    }

    tokio::time::timeout(Duration::from_secs(3), async {
        stream.write_all(&req).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| "SOCKS5 CONNECT write timeout".to_string())?
    .map_err(|e| format!("SOCKS5 CONNECT write err: {e}"))?;

    let mut hdr = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut hdr))
        .await
        .map_err(|_| "SOCKS5 CONNECT timeout".to_string())?
        .map_err(|e| format!("SOCKS5 CONNECT read err: {e}"))?;

    if hdr[0] != 0x05 {
        return Err(format!("Неверный ответ SOCKS5 VER={}", hdr[0]));
    }
    if hdr[1] != 0x00 {
        let reason = match hdr[1] {
            0x01 => "general failure",
            0x02 => "connection not allowed",
            0x03 => "network unreachable",
            0x04 => "host unreachable",
            0x05 => "connection refused",
            0x06 => "TTL expired",
            0x07 => "command not supported",
            0x08 => "address type not supported",
            _ => "unknown error",
        };
        return Err(format!("SOCKS5 CONNECT ошибка 0x{:02x} ({reason})", hdr[1]));
    }

    // Consume BND.ADDR + BND.PORT with an explicit timeout so a stalled proxy cannot leak tasks/FDs
    tokio::time::timeout(Duration::from_secs(4), async {
        match hdr[3] {
            0x01 => {
                let mut rest = [0u8; 6];
                stream
                    .read_exact(&mut rest)
                    .await
                    .map_err(|e| format!("SOCKS5 bind IPv4 read err: {e}"))
            }
            0x03 => {
                let mut len_buf = [0u8; 1];
                stream
                    .read_exact(&mut len_buf)
                    .await
                    .map_err(|e| format!("SOCKS5 bind domain len read err: {e}"))?;
                let mut rest = vec![0u8; len_buf[0] as usize + 2];
                stream
                    .read_exact(&mut rest)
                    .await
                    .map_err(|e| format!("SOCKS5 bind domain read err: {e}"))
            }
            0x04 => {
                let mut rest = [0u8; 18];
                stream
                    .read_exact(&mut rest)
                    .await
                    .map_err(|e| format!("SOCKS5 bind IPv6 read err: {e}"))
            }
            other => Err(format!("SOCKS5 неизвестный ATYP в ответе: 0x{other:02x}")),
        }
    })
    .await
    .map_err(|_| "SOCKS5 bind reply timeout".to_string())??;

    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn test_format_proxy_addr_redacts_loopback_port() {
        let loop_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41234));
        assert_eq!(format_proxy_addr_for_error(loop_addr), "127.0.0.1:<port>");
        let ext_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 1080));
        assert_eq!(format_proxy_addr_for_error(ext_addr), "198.51.100.7:1080");
    }

    #[tokio::test]
    async fn test_connect_via_socks5_redacts_loopback_port_on_connect_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let closed_port = listener.local_addr().expect("addr").port();
        drop(listener);

        let err = connect_via_socks5(
            "127.0.0.1",
            closed_port,
            "",
            "",
            Socks5Target::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 443),
        )
        .await
        .unwrap_err();
        assert!(
            !err.contains(&closed_port.to_string()),
            "loopback port must not leak into error: {err}"
        );
        assert!(err.contains("127.0.0.1:<port>"));
    }
}
