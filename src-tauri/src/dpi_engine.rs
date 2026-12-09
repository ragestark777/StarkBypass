use std::io;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::diagnostics;
use crate::state::DpiStrategy;

/// Sets `TCP_MAXSEG` on a socket descriptor before `connect()` (per `tpws --mss`)
/// so the server responds with smaller TLS/video segments on the return path.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn set_tcp_maxseg(fd: i32, mss: i32) {
    #[cfg(unix)]
    unsafe {
        let rc = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_MAXSEG,
            &mss as *const i32 as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        );
        if rc != 0 {
            diagnostics::record(
                "WARN",
                "dpi",
                format!("setsockopt TCP_MAXSEG({mss}) failed: {}", io::Error::last_os_error()),
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (fd, mss);
    }
}

/// Sends 1 urgent out-of-band byte (`MSG_OOB` per `byedpi --oob`) on an established TCP socket.
#[cfg(unix)]
fn send_oob_byte(stream: &TcpStream, byte: u8) -> io::Result<()> {
    let fd = stream.as_raw_fd();
    loop {
        let n = unsafe {
            libc::send(
                fd,
                &byte as *const u8 as *const libc::c_void,
                1,
                libc::MSG_OOB,
            )
        };
        if n >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(not(unix))]
fn send_oob_byte(_stream: &TcpStream, _byte: u8) -> io::Result<()> {
    Ok(())
}

/// Finds the byte range `(start, end)` of the SNI hostname inside a TLS ClientHello record.
pub fn find_tls_sni_range(buf: &[u8]) -> Option<(usize, usize)> {
    if buf.len() < 44 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    if buf[5] != 0x01 {
        return None;
    }

    let mut pos = 5 + 4;
    pos += 2 + 32;
    if pos >= buf.len() {
        return None;
    }

    let session_id_len = buf[pos] as usize;
    pos += 1 + session_id_len;
    if pos + 2 > buf.len() {
        return None;
    }

    let cipher_suites_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;
    if pos >= buf.len() {
        return None;
    }

    let compression_len = buf[pos] as usize;
    pos += 1 + compression_len;
    if pos + 2 > buf.len() {
        return None;
    }

    let extensions_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    let extensions_end = (pos + extensions_len).min(buf.len());

    while pos + 4 <= extensions_end {
        let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ext_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > extensions_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let name_type = buf[pos + 2];
            let name_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
            let name_start = pos + 5;
            let name_end = name_start + name_len;
            if name_type == 0 && name_len > 0 && name_end <= pos + ext_len {
                return Some((name_start, name_end));
            }
        }
        pos += ext_len;
    }
    None
}

/// Modifies HTTP `Host:` header casing (`hOsT:`) and returns `(modified_bytes, split_offset)`.
pub fn transform_http_host(payload: &[u8]) -> Option<(Vec<u8>, usize)> {
    let methods = [b"GET ".as_slice(), b"POST", b"HEAD", b"PUT ", b"DELE", b"OPTI"];
    if payload.len() < 16 || !methods.iter().any(|m| payload.starts_with(m)) {
        return None;
    }
    let text = std::str::from_utf8(payload).ok()?;
    if let Some(idx) = text.find("\r\nHost:") {
        let mut out = payload.to_vec();
        out[idx + 2..idx + 7].copy_from_slice(b"hOsT:");
        return Some((out, idx + 4));
    }
    None
}

/// Computes multi-stage split offsets for an initial TLS ClientHello or HTTP payload.
#[allow(dead_code)]
pub fn plan_initial_segments(
    payload: &[u8],
    port: u16,
    strategy: &DpiStrategy,
) -> (Vec<u8>, Vec<usize>, Option<String>, u64) {
    let (data, pts, sni, delay, _) = plan_initial_segments_with_oob(payload, port, strategy);
    (data, pts, sni, delay)
}

fn plan_initial_segments_with_oob(
    payload: &[u8],
    port: u16,
    strategy: &DpiStrategy,
) -> (Vec<u8>, Vec<usize>, Option<String>, u64, Option<usize>) {
    let base_delay = (strategy.frag_delay_ms as u64).clamp(1, 10);

    if port == 80 && strategy.http_host_mod {
        if let Some((modified, split_at)) = transform_http_host(payload) {
            let cut = split_at.clamp(2, modified.len().saturating_sub(1).max(2));
            return (modified.clone(), vec![cut, modified.len()], None, base_delay, None);
        }
    }

    if port == 443 && strategy.split_mode != "none" {
        if let Some((sni_start, sni_end)) = find_tls_sni_range(payload) {
            let sni_name = String::from_utf8_lossy(&payload[sni_start..sni_end]).to_string();
            let frag = (strategy.fragment_size as usize).clamp(1, 4);

            if matches!(
                strategy.split_mode.as_str(),
                "tls_record" | "tls_record_3way" | "tls_record_1byte" | "tls_record_oob" | "tls_record_mid"
            ) && payload.len() >= 10
            {
                let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
                let mid_sni = sni_start + ((sni_end - sni_start) / 2).max(1);
                if 5 + rec_len <= payload.len()
                    && sni_start > 6
                    && sni_end > sni_start
                    && sni_end <= 5 + rec_len
                {
                    let ver = payload[2];
                    let end = 5 + rec_len;
                    let tail = &payload[end..];
                    let mut out = Vec::with_capacity(payload.len() + 128);
                    let mut pts = Vec::new();

                    let push_rec = |dst: &mut Vec<u8>, slice: &[u8]| {
                        dst.extend_from_slice(&[0x16, 0x03, ver]);
                        dst.extend_from_slice(&(slice.len() as u16).to_be_bytes());
                        dst.extend_from_slice(slice);
                    };

                    if strategy.split_mode == "tls_record_oob" {
                        // byedpi `--tlsrec 0+sm` + `--oob`: 1-byte TCP lead + 1 urgent MSG_OOB byte + mid-SNI TLS record split
                        push_rec(&mut out, &payload[5..mid_sni]);
                        let rec2_start = out.len();
                        push_rec(&mut out, &payload[mid_sni..end]);
                        out.extend_from_slice(tail);
                        let total = out.len();
                        pts = vec![1usize.min(rec2_start), rec2_start, total];
                        return (out, pts, Some(sni_name), base_delay, Some(0));
                    } else if strategy.split_mode == "tls_record_1byte" {
                        // 1-byte TCP lead + 2-byte TLS records across entire SNI hostname
                        push_rec(&mut out, &payload[5..sni_start]);
                        pts.push(1);
                        pts.push(out.len());

                        let mut pos = sni_start;
                        while pos < sni_end {
                            let next = (pos + 2).min(sni_end);
                            push_rec(&mut out, &payload[pos..next]);
                            pts.push(out.len());
                            pos = next;
                        }

                        if sni_end < end {
                            push_rec(&mut out, &payload[sni_end..end]);
                        }
                        out.extend_from_slice(tail);
                        if out.len() > *pts.last().unwrap_or(&0) {
                            pts.push(out.len());
                        }
                        return (out, pts, Some(sni_name), base_delay, None);
                    } else if strategy.split_mode == "tls_record_3way" {
                        push_rec(&mut out, &payload[5..sni_start]);
                        let r1_end = out.len();
                        pts.push(1);
                        pts.push(r1_end);
                        let r2_start = out.len();
                        push_rec(&mut out, &payload[sni_start..mid_sni]);
                        pts.push(r2_start + 5);
                        pts.push(out.len());
                        push_rec(&mut out, &payload[mid_sni..end]);
                        out.extend_from_slice(tail);
                        pts.push(out.len());
                        return (out, pts, Some(sni_name), base_delay, None);
                    } else {
                        push_rec(&mut out, &payload[5..mid_sni]);
                        let rec2_start = out.len();
                        push_rec(&mut out, &payload[mid_sni..end]);
                        out.extend_from_slice(tail);
                        let total = out.len();
                        pts = vec![1usize.min(rec2_start), rec2_start, total];
                        return (out, pts, Some(sni_name), base_delay, None);
                    }
                }
            }

            let mut pts = Vec::new();
            if strategy.split_mode == "fixed" {
                let mut cur = 0usize;
                while cur < payload.len().min(72) {
                    cur = (cur + frag).min(payload.len());
                    pts.push(cur);
                }
                if *pts.last().unwrap_or(&0) < payload.len() {
                    pts.push(payload.len());
                }
                return (payload.to_vec(), pts, Some(sni_name), base_delay, None);
            }

            if strategy.split_mode == "sni_oob" {
                // Zapret/ByeDPI `--split-tls=sni --oob`: 1B lead + split at SNI mid with urgent MSG_OOB byte
                let mid_sni = sni_start + ((sni_end - sni_start) / 2).max(1);
                pts = vec![1usize.min(mid_sni), mid_sni, payload.len()];
                return (payload.to_vec(), pts, Some(sni_name), base_delay, Some(1));
            }

            if strategy.split_mode == "pos1_sni" {
                // Zapret uni7: 1-byte first TCP segment + SNI start + SNI mid
                let mid_sni = sni_start + ((sni_end - sni_start) / 2).max(1);
                pts = vec![1usize.min(sni_start), sni_start, mid_sni, payload.len()];
                return (payload.to_vec(), pts, Some(sni_name), base_delay, None);
            }

            // Multi-stage SNI split:
            let pre1 = 2usize.min(sni_start);
            if pre1 > 0 {
                pts.push(pre1);
            }
            if sni_start > 5 {
                pts.push(5);
            }
            if sni_start > *pts.last().unwrap_or(&0) {
                pts.push(sni_start);
            }

            let mid_sni = sni_start + ((sni_end - sni_start) / 2).max(1);
            let mut cur = sni_start;
            while cur < mid_sni {
                cur = (cur + frag).min(mid_sni);
                pts.push(cur);
            }
            if sni_end > cur {
                pts.push(sni_end);
            }

            if payload.len() > sni_end {
                pts.push(payload.len());
            }

            return (payload.to_vec(), pts, Some(sni_name), base_delay, None);
        }
    }

    (payload.to_vec(), vec![payload.len()], None, base_delay, None)
}

/// Applies non-root userspace TCP segmentation with TCP_NODELAY, optional MSG_OOB, flush, and explicit pacing delay.
pub async fn send_initial_payload(
    stream: &mut TcpStream,
    peer: SocketAddr,
    payload: &[u8],
    strategy: &DpiStrategy,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);

    let (data, split_points, sni_opt, delay_ms, oob_chunk_idx) =
        plan_initial_segments_with_oob(payload, peer.port(), strategy);
    if split_points.len() <= 1 {
        stream.write_all(&data).await?;
        stream.flush().await?;
        return Ok(());
    }

    let mut prev = 0usize;
    let mut sent_chunks = 0usize;

    for next in split_points {
        if next > prev && next <= data.len() {
            stream.write_all(&data[prev..next]).await?;
            stream.flush().await?;
            if oob_chunk_idx == Some(sent_chunks) {
                let _ = send_oob_byte(stream, 0x00);
            }
            sent_chunks += 1;
            if next < data.len() {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            prev = next;
        }
    }

    if let Some(sni) = sni_opt {
        diagnostics::record(
            "INFO",
            "dpi",
            format!(
                "TLS split [{}]: {} -> {} chunks ({}ms{})",
                strategy.id,
                sni,
                sent_chunks,
                delay_ms,
                if oob_chunk_idx.is_some() { "+OOB" } else { "" }
            ),
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_find_tls_sni_range_rejects_empty_sni_name() {
        // Minimal TLS ClientHello with SNI extension (0x0000) containing a 0-length host_name
        let mut ch = vec![
            0x16, 0x03, 0x01, 0x00, 0x35, // TLS record header
            0x01, 0x00, 0x00, 0x31, // Handshake ClientHello
            0x03, 0x03, // Client version
        ];
        ch.extend_from_slice(&[0u8; 32]); // Random
        ch.push(0); // Session ID len = 0
        ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // Cipher suites
        ch.extend_from_slice(&[0x01, 0x00]); // Compression
        ch.extend_from_slice(&[0x00, 0x09]); // Extensions len = 9
        ch.extend_from_slice(&[0x00, 0x00, 0x00, 0x05]); // SNI ext, len = 5
        ch.extend_from_slice(&[0x00, 0x03, 0x00, 0x00, 0x00]); // list_len=3, type=0, name_len=0

        assert_eq!(find_tls_sni_range(&ch), None);
    }
}
