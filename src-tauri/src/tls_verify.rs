use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::diagnostics;

/// Custom rustls 0.23 `ServerCertVerifier` for DPI-bypass / SNI-fronting paths.
///
/// Behavior (soft mode — never blocks DPI bypass):
/// 1. Extracts SPKI SHA-256 (lowercase hex) from the leaf certificate.
/// 2. If `pinned_spki_sha256` is non-empty and matches, accepts immediately.
/// 3. Otherwise verifies the certificate chain against `webpki-roots`:
///    - Full match or `NotValidForName` / `NotValidForNameContext` (expected under SNI fronting)
///      means the CA chain itself is valid.
///    - Any other chain failure (e.g. self-signed / unknown issuer / expired) logs a `WARN`
///      into diagnostics (with SPKI SHA-256 for manual pinning) and tracks TOFU changes,
///      while still allowing the connection in soft mode.
/// 4. Always cryptographically verifies TLS 1.2 and TLS 1.3 handshake signatures.
#[derive(Debug)]
pub struct SoftChainCertVerifier {
    tag: &'static str,
    pinned_spki_sha256: &'static [&'static str],
    webpki: Option<Arc<WebPkiServerVerifier>>,
    tofu_spki: Mutex<HashMap<String, String>>,
}

impl SoftChainCertVerifier {
    pub fn new(tag: &'static str, pinned_spki_sha256: &'static [&'static str]) -> Self {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), provider)
            .build()
            .ok();
        if webpki.is_none() {
            diagnostics::record(
                "WARN",
                tag,
                "Failed to initialize WebPkiServerVerifier; running in soft-only TLS mode",
            );
        }
        Self {
            tag,
            pinned_spki_sha256,
            webpki,
            tofu_spki: Mutex::new(HashMap::new()),
        }
    }

    fn check_tofu(&self, peer_key: &str, spki_hex: &str) -> Option<String> {
        let mut guard = self.tofu_spki.lock().ok()?;
        match guard.get(peer_key) {
            Some(prev) if prev != spki_hex => {
                let old = prev.clone();
                guard.insert(peer_key.to_string(), spki_hex.to_string());
                Some(old)
            }
            Some(_) => None,
            None => {
                if guard.len() > 256 {
                    guard.clear();
                }
                guard.insert(peer_key.to_string(), spki_hex.to_string());
                None
            }
        }
    }
}

impl ServerCertVerifier for SoftChainCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let spki_hex = extract_spki_sha256_hex(end_entity.as_ref())
            .unwrap_or_else(|| sha256_hex(end_entity.as_ref()));
        let peer_label = server_name.to_str();

        if !self.pinned_spki_sha256.is_empty() {
            if self
                .pinned_spki_sha256
                .iter()
                .any(|pin| pin.eq_ignore_ascii_case(&spki_hex))
            {
                return Ok(ServerCertVerified::assertion());
            }
            diagnostics::record(
                "WARN",
                self.tag,
                format!(
                    "TLS SPKI pin mismatch for {peer_label} (got sha256:{spki_hex}); continuing in soft mode"
                ),
            );
        }

        if let Some(ref webpki) = self.webpki {
            match webpki.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ) {
                Ok(verified) => return Ok(verified),
                Err(rustls::Error::InvalidCertificate(
                    CertificateError::NotValidForName
                    | CertificateError::NotValidForNameContext { .. },
                )) => {
                    // Chain is valid against webpki-roots; hostname mismatch is expected for SNI fronting.
                    if let Some(prev) = self.check_tofu(&peer_label, &spki_hex) {
                        diagnostics::record(
                            "WARN",
                            self.tag,
                            format!(
                                "TLS SPKI changed (TOFU) for {peer_label}: {prev} -> {spki_hex}"
                            ),
                        );
                    }
                    return Ok(ServerCertVerified::assertion());
                }
                Err(err) => {
                    let tofu_note = match self.check_tofu(&peer_label, &spki_hex) {
                        Some(prev) => format!("; TOFU changed from {prev}"),
                        None => String::new(),
                    };
                    diagnostics::record(
                        "WARN",
                        self.tag,
                        format!(
                            "TLS cert chain warning for {peer_label} (spki_sha256={spki_hex}): {err}{tofu_note}; continuing in soft mode"
                        ),
                    );
                }
            }
        }

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if let Some(ref webpki) = self.webpki {
            webpki.verify_tls12_signature(message, cert, dss)
        } else {
            let algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;
            rustls::crypto::verify_tls12_signature(message, cert, dss, &algs)
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if let Some(ref webpki) = self.webpki {
            webpki.verify_tls13_signature(message, cert, dss)
        } else {
            let algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;
            rustls::crypto::verify_tls13_signature(message, cert, dss, &algs)
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        if let Some(ref webpki) = self.webpki {
            webpki.supported_verify_schemes()
        } else {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
}

/// Extracts the raw DER-encoded `SubjectPublicKeyInfo` from an X.509 certificate
/// and returns its lowercase hex SHA-256 digest.
pub fn extract_spki_sha256_hex(cert_der: &[u8]) -> Option<String> {
    let spki = extract_spki_der(cert_der)?;
    Some(sha256_hex(spki))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Minimal bounds-checked DER TLV reader to extract `subjectPublicKeyInfo`
/// from an X.509 `Certificate` (`SEQUENCE { tbsCertificate SEQUENCE { ... } }`).
fn extract_spki_der(cert_der: &[u8]) -> Option<&[u8]> {
    let (cert_tag, cert_val, _) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs_rem, _) = read_der_tlv(cert_val)?;
    if tbs_tag != 0x30 {
        return None;
    }

    // Optional [0] EXPLICIT version
    if tbs_rem.first().copied() == Some(0xA0) {
        let (_, _, rest) = read_der_tlv(tbs_rem)?;
        tbs_rem = rest;
    }

    // Skip: serialNumber, signature, issuer, validity, subject (5 fields)
    for _ in 0..5 {
        let (_, _, rest) = read_der_tlv(tbs_rem)?;
        tbs_rem = rest;
    }

    // 6th mandatory field is subjectPublicKeyInfo (SEQUENCE, tag 0x30)
    let (spki_tag, _, rest_after_spki) = read_der_tlv(tbs_rem)?;
    if spki_tag != 0x30 {
        return None;
    }
    let spki_len = tbs_rem.len().checked_sub(rest_after_spki.len())?;
    Some(&tbs_rem[..spki_len])
}

/// Reads one DER TLV element, returning `(tag, value_slice, remaining_slice)`.
fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, hdr_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_bytes)
    };
    let end = hdr_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[hdr_len..end], &input[end..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    #[test]
    fn extracts_spki_sha256_from_der_certificate() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let cert_der = crate::warp_masque::build_self_signed_p256_cert(pkcs8.as_ref()).unwrap();

        let spki_hex = extract_spki_sha256_hex(&cert_der).expect("should parse SPKI");
        assert_eq!(spki_hex.len(), 64);
        assert!(spki_hex.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn soft_verifier_allows_self_signed_cert_with_warning() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let cert_der = crate::warp_masque::build_self_signed_p256_cert(pkcs8.as_ref()).unwrap();

        let verifier = SoftChainCertVerifier::new("test_tls", &[]);
        let sname = ServerName::try_from("google.com").unwrap();
        let res = verifier.verify_server_cert(
            &CertificateDer::from(cert_der),
            &[],
            &sname,
            &[],
            UnixTime::now(),
        );
        assert!(res.is_ok(), "soft mode must not block self-signed cert");
    }

    #[test]
    fn reject_truncated_der_safely() {
        assert!(extract_spki_sha256_hex(&[]).is_none());
        assert!(extract_spki_sha256_hex(&[0x30, 0x82, 0x01]).is_none());
    }
}
