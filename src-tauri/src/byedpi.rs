#![cfg_attr(not(unix), allow(dead_code))]

use serde::{Deserialize, Serialize};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{watch, Notify};

use crate::diagnostics;
use crate::jni_bridge;

pub const CIADPI_VERSION_TAG: &str = "v0.17.3";
pub const MAX_CIADPI_PARAMS_LEN: usize = 8192;
pub const MAX_BYEDPI_IMPORT_BYTES: usize = 512 * 1024;
pub const MAX_SAVED_PRESETS: usize = 40;
const MAX_CIADPI_BUF_SIZE: u64 = 65_536;
const MAX_CIADPI_MAX_CONN: u64 = 1024;

/// Default ByeDPI (ciadpi) command-line parameters (listen address/port are appended separately).
pub const DEFAULT_CIADPI_PARAMS: &str = r#"-T3 -o1 -s1+s -s2+s -s5+s -r-5+se -An -H:"google.com" -d7:11+sm -s6+s -d9+s -s12+s -d15+s -s20+s -d25+s -s30+s -d35+s -r1+s -S -a3 -As -d3 -d3+s -s6+s -d9+s -s12+s -d15+s -s20+s -d25+s -s30+s -d35+s -S -a3 -H:"youtube.com googlevideo.com ggpht.com ytimg.com googleapis.com googleusercontent.com cloudflare.com cloudflare.dev workers.dev x.com twitter.com twimg.com discord.com discordapp.com" -o1+h -a3 -As -f-200+nme -a3 -As -d3:11+sm -Qr -t7 -S -a3 -An -H:"google.com twitch.tv ttvnw.net twitchcdn.net jtvnw.net live-video.net gateway.discord.gg cdn.discordapp.com media.discordapp.com discord.media discord.gg discord.media russia34.discord.media" -f1 -d3:11+sm -s1:11+sm -An -H:"wa-firebaselogging.googleapis.com wa-mtalk.googleapis.com wa-mtalk-staging.googleapis.com g.whatsapp.net chat.cdn.whatsapp.net crashlogs.whatsapp.net cdn.whatsapp.net snr.whatsapp.net translate.whatsapp.com v.whatsapp.com chat.whatsapp.com account.whatsapp.com faq.whatsapp.com autodiscover.whatsapp.com media-qro1-1.cdn.whatsapp.net media-mxp1-1.cdn.whatsapp.net media-gru1-1.cdn.whatsapp.net media-mad1-1.cdn.whatsapp.net whatsappbrand.com whatsapp.cc whatsapp-plus.me whatsapp-plus.info whatsapp-plus.net whatsapp.com www.whatsapp.com whatsapp.net wa.me api.whatsapp.com api.whatsapp.net graph.whatsapp.com graph.whatsapp.net mmg.whatsapp.net static.whatsapp.net web.whatsapp.com scontent.whatsapp.net mmx-ds.cdn.whatsapp.net" -r-3+s -o1 -q2+sm -a2"#;

const PORT_PICK_MAX_ATTEMPTS: usize = 8;
const READY_TIMEOUT: Duration = Duration::from_secs(5);
const READY_POLL_INTERVAL: Duration = Duration::from_millis(50);
const SOCKS5_PROBE_IO_TIMEOUT: Duration = Duration::from_millis(250);
#[cfg(unix)]
const GRACEFUL_TERM_TIMEOUT: Duration = Duration::from_millis(600);
const SYNC_STOP_WAIT_TIMEOUT: Duration = Duration::from_millis(1200);
const MAX_DIAG_LINES_PER_RUN: usize = 32;
const MAX_DIAG_LINE_CHARS: usize = 160;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByeDpiState {
    Stopped,
    Starting,
    Running,
    Backoff,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ByeDpiStatus {
    pub state: ByeDpiState,
    pub running: bool,
    pub version: String,
    pub restart_count: u32,
    pub tun_loop_packets: u64,
    pub flows_routed: u64,
    pub flows_fallback: u64,
    pub local_only_failed_flows: u64,
    pub active_yt_route: String,
    pub last_yt_switch_reason: String,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestartPolicy {
    pub base_delay: Duration,
    pub max_delay: Duration,
    pub max_attempts: u32,
    pub stable_uptime_reset: Duration,
}

impl Default for RestartPolicy {
    fn default() -> Self {
        Self {
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(16),
            max_attempts: 5,
            stable_uptime_reset: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartDecision {
    RestartAfter(Duration),
    Exhausted,
}

/// Clock-injected state machine for ByeDPI process lifecycle, backoff, and retry cap.
#[derive(Debug, Clone)]
pub struct RestartTracker {
    policy: RestartPolicy,
    state: ByeDpiState,
    ready_since: Option<Instant>,
    next_retry_at: Option<Instant>,
    consecutive_failures: u32,
    total_restarts: u32,
}

impl RestartTracker {
    pub fn new(policy: RestartPolicy) -> Self {
        Self {
            policy,
            state: ByeDpiState::Stopped,
            ready_since: None,
            next_retry_at: None,
            consecutive_failures: 0,
            total_restarts: 0,
        }
    }

    pub fn state(&self) -> ByeDpiState {
        self.state
    }

    #[cfg(test)]
    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    pub fn total_restarts(&self) -> u32 {
        self.total_restarts
    }

    #[allow(dead_code)]
    pub fn next_retry_at(&self) -> Option<Instant> {
        self.next_retry_at
    }

    pub fn on_starting(&mut self) {
        self.state = ByeDpiState::Starting;
        self.ready_since = None;
        self.next_retry_at = None;
    }

    pub fn on_ready(&mut self, now: Instant) {
        self.state = ByeDpiState::Running;
        self.ready_since = Some(now);
        self.next_retry_at = None;
    }

    pub fn on_unexpected_exit(&mut self, now: Instant) -> RestartDecision {
        if self
            .ready_since
            .is_some_and(|t| now.saturating_duration_since(t) >= self.policy.stable_uptime_reset)
        {
            self.consecutive_failures = 0;
        }
        self.ready_since = None;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);

        if self.consecutive_failures > self.policy.max_attempts {
            self.state = ByeDpiState::Failed;
            self.next_retry_at = None;
            return RestartDecision::Exhausted;
        }

        let shift = self.consecutive_failures.saturating_sub(1).min(16);
        let mult = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        let delay = self
            .policy
            .base_delay
            .saturating_mul(mult)
            .min(self.policy.max_delay);

        self.total_restarts = self.total_restarts.saturating_add(1);
        self.state = ByeDpiState::Backoff;
        self.next_retry_at = Some(now + delay);
        RestartDecision::RestartAfter(delay)
    }

    pub fn on_stopped(&mut self) {
        self.state = ByeDpiState::Stopped;
        self.ready_since = None;
        self.next_retry_at = None;
        self.consecutive_failures = 0;
    }

    #[allow(dead_code)]
    pub fn is_retry_due(&self, now: Instant) -> bool {
        self.state == ByeDpiState::Backoff && self.next_retry_at.is_some_and(|t| now >= t)
    }
}

/// Pure port selection helper for testability.
pub fn select_available_port<F>(mut try_bind: F, max_attempts: usize) -> Result<u16, String>
where
    F: FnMut() -> io::Result<u16>,
{
    let attempts = max_attempts.max(1);
    let mut last_err = String::from("no port candidates tried");
    for _ in 0..attempts {
        match try_bind() {
            Ok(port) if port > 0 => return Ok(port),
            Ok(_) => last_err = "ephemeral bind returned port 0".to_string(),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(format!(
        "failed to reserve free loopback port after {attempts} attempts: {last_err}"
    ))
}

/// Reserves a random free TCP port on `127.0.0.1`.
pub fn pick_free_loopback_port() -> Result<u16, String> {
    select_available_port(
        || {
            let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                0,
            )))?;
            Ok(listener.local_addr()?.port())
        },
        PORT_PICK_MAX_ATTEMPTS,
    )
}

/// Shell-style argument tokenizer supporting single/double quotes and escaping without invoking a shell.
/// Source: ByeByeDPI (`app/src/main/java/io/github/romanvht/byedpi/utility/ArgumentsUtils.kt`, `shellSplit`).
pub fn shell_split(input: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote_char: Option<char> = None;
    let mut escaping = false;
    let mut closed_quote_immediately_before = false;

    let chars: Vec<char> = input.chars().collect();
    for (idx, &c) in chars.iter().enumerate() {
        if escaping {
            current.push(c);
            escaping = false;
            closed_quote_immediately_before = false;
        } else if let Some(q) = quote_char {
            if c == '\\' && chars.get(idx + 1).copied() == Some(q) {
                escaping = true;
            } else if c == q {
                quote_char = None;
                closed_quote_immediately_before = true;
            } else {
                current.push(c);
            }
        } else if c == '\'' || c == '"' {
            quote_char = Some(c);
            closed_quote_immediately_before = false;
        } else if c.is_whitespace() {
            if !current.is_empty() || closed_quote_immediately_before {
                tokens.push(std::mem::take(&mut current));
            }
            closed_quote_immediately_before = false;
        } else {
            current.push(c);
            closed_quote_immediately_before = false;
        }
    }

    if quote_char.is_some() {
        return Err("незакрытая кавычка в параметрах ByeDPI".to_string());
    }
    if !current.is_empty() || closed_quote_immediately_before {
        tokens.push(current);
    }

    Ok(tokens)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ByeDpiParamPreset {
    pub name: String,
    pub params: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ByeDpiParamsBundle {
    pub app: String,
    pub format: String,
    pub active_params: String,
    pub presets: Vec<ByeDpiParamPreset>,
}

const BYEDPI_BUNDLE_APP: &str = "com.starkbypass.app";
const BYEDPI_BUNDLE_FORMAT: &str = "byedpi_params_v1";

// Option tables strictly matching `third_party/byedpi/main.c` (`hufrea/byedpi` v0.17.3, lines 128-194).
const MANAGED_SHORT_FLAGS: &[char] = &['i', 'p', 'D', 'w', 'h', 'v', 'P'];
const MANAGED_LONG_FLAGS: &[&str] = &[
    "ip",
    "port",
    "daemon",
    "pidfile",
    "help",
    "version",
    "protect-path",
];

const ALLOWED_NO_ARG_SHORT_FLAGS: &[char] = &['N', 'X', 'U', 'F', 'S', 'Z', 'Y'];
const ALLOWED_ARG_SHORT_FLAGS: &[char] = &[
    'I', 'b', 'c', 'A', 'L', 'u', 'T', 'K', 'H', 'V', 'R', 's', 'd', 'o', 'q', 'f', 'n', 't',
    'l', 'O', 'Q', 'e', 'M', 'r', 'm', 'a', 'g', 'W', 'j',
];

const DISALLOWED_SECURITY_SHORT_FLAGS: &[char] = &['y', 'C', 'B', 'G', 'E', 'x'];
const DISALLOWED_SECURITY_LONG_FLAGS: &[&str] = &[
    "cache-dump",
    "connect-to",
    "copy",
    "http-connect",
    "transparent",
    "debug",
];

const ALLOWED_NO_ARG_LONG_FLAGS: &[&str] = &[
    "no-domain",
    "no-ipv6",
    "no-udp",
    "tfo",
    "md5sig",
    "wait-send",
    "drop-sack",
];

const ALLOWED_ARG_LONG_FLAGS: &[&str] = &[
    "conn-ip",
    "buf-size",
    "max-conn",
    "auto",
    "auto-mode",
    "cache-ttl",
    "timeout",
    "proto",
    "hosts",
    "pf",
    "round",
    "split",
    "disorder",
    "oob",
    "disoob",
    "fake",
    "fake-sni",
    "ttl",
    "fake-data",
    "fake-offset",
    "fake-tls-mod",
    "oob-data",
    "mod-http",
    "tlsrec",
    "tlsminor",
    "udp-fake",
    "def-ttl",
    "await-int",
    "ipset",
];

fn validate_flag_value(flag_display: &str, canonical: &str, val: &str) -> Result<(), String> {
    if val.is_empty() {
        return Err(format!("Пустое значение у флага {flag_display}"));
    }
    match canonical {
        // In third_party/byedpi/main.c (`ftob`), any value not starting with ':' is opened as a file path via fopen().
        // Restricting to inline `:...` payloads prevents arbitrary file read/exfiltration from app storage.
        "hosts" | "ipset" | "fake-data" => {
            if !val.starts_with(':') || val.len() < 2 {
                return Err(format!(
                    "Флаг {flag_display} допускает только встроенное значение с префиксом ':' (чтение файлов запрещено)"
                ));
            }
        }
        "buf-size" => {
            let n = val.parse::<u64>().map_err(|_| {
                format!("Некорректное числовое значение для {flag_display}: {val}")
            })?;
            if !(1..=MAX_CIADPI_BUF_SIZE).contains(&n) {
                return Err(format!(
                    "Значение {flag_display} должно быть в диапазоне 1..={MAX_CIADPI_BUF_SIZE}"
                ));
            }
        }
        "max-conn" => {
            let n = val.parse::<u64>().map_err(|_| {
                format!("Некорректное числовое значение для {flag_display}: {val}")
            })?;
            if !(1..=MAX_CIADPI_MAX_CONN).contains(&n) {
                return Err(format!(
                    "Значение {flag_display} должно быть в диапазоне 1..={MAX_CIADPI_MAX_CONN}"
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

fn short_flag_canonical(ch: char) -> &'static str {
    match ch {
        'H' => "hosts",
        'j' => "ipset",
        'l' => "fake-data",
        'b' => "buf-size",
        'c' => "max-conn",
        _ => "",
    }
}

/// Parses and validates `ciadpi` parameters strictly against `third_party/byedpi/main.c` (`v0.17.3`).
/// Enforces length limit, rejects control characters, shell-splits quotes, and validates every flag.
pub fn validate_ciadpi_params(raw_params: &str) -> Result<Vec<String>, String> {
    let trimmed = raw_params.trim();
    if trimmed.is_empty() {
        return Err("Параметры ByeDPI не могут быть пустыми".to_string());
    }
    if trimmed.len() > MAX_CIADPI_PARAMS_LEN {
        return Err(format!(
            "Строка параметров ByeDPI слишком длинная ({} > {MAX_CIADPI_PARAMS_LEN} байт)",
            trimmed.len()
        ));
    }
    if trimmed
        .chars()
        .any(|c| c == '\0' || (c.is_control() && !c.is_whitespace()))
    {
        return Err("Параметры ByeDPI содержат недопустимые управляющие символы".to_string());
    }

    let tokens = shell_split(trimmed)?;
    if tokens.is_empty() {
        return Err("Параметры ByeDPI не могут быть пустыми".to_string());
    }

    let mut idx = 0usize;
    while idx < tokens.len() {
        let tok = &tokens[idx];
        if tok == "-" || tok == "--" || !tok.starts_with('-') {
            return Err(format!("Недопустимый аргумент ByeDPI: {tok}"));
        }

        if let Some(long_part) = tok.strip_prefix("--") {
            let (name, inline_val) = match long_part.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (long_part, None),
            };
            if MANAGED_LONG_FLAGS.contains(&name) {
                return Err(format!(
                    "Флаг --{name} управляется приложением автоматически и не задаётся вручную"
                ));
            }
            if DISALLOWED_SECURITY_LONG_FLAGS.contains(&name) {
                return Err(format!(
                    "Флаг --{name} запрещён политикой безопасности приложения"
                ));
            }
            if ALLOWED_NO_ARG_LONG_FLAGS.contains(&name) {
                if inline_val.is_some() {
                    return Err(format!("Флаг --{name} не принимает значение"));
                }
                idx += 1;
            } else if ALLOWED_ARG_LONG_FLAGS.contains(&name) {
                let flag_display = format!("--{name}");
                if let Some(val) = inline_val {
                    validate_flag_value(&flag_display, name, val)?;
                    idx += 1;
                } else {
                    if idx + 1 >= tokens.len() || tokens[idx + 1].is_empty() {
                        return Err(format!("Отсутствует значение для флага --{name}"));
                    }
                    validate_flag_value(&flag_display, name, &tokens[idx + 1])?;
                    idx += 2;
                }
            } else {
                return Err(format!("Неизвестный флаг ByeDPI: --{name}"));
            }
            continue;
        }

        // Short flag or short-flag cluster (matching getopt_long semantics in main.c)
        let chars: Vec<char> = tok[1..].chars().collect();
        let mut ci = 0usize;
        let mut consumed_next = false;
        while ci < chars.len() {
            let ch = chars[ci];
            if MANAGED_SHORT_FLAGS.contains(&ch) {
                return Err(format!(
                    "Флаг -{ch} управляется приложением автоматически и не задаётся вручную"
                ));
            }
            if DISALLOWED_SECURITY_SHORT_FLAGS.contains(&ch) {
                return Err(format!(
                    "Флаг -{ch} запрещён политикой безопасности приложения"
                ));
            }
            if ALLOWED_NO_ARG_SHORT_FLAGS.contains(&ch) {
                ci += 1;
                continue;
            }
            if ALLOWED_ARG_SHORT_FLAGS.contains(&ch) {
                let flag_display = format!("-{ch}");
                let canonical = short_flag_canonical(ch);
                // Remaining characters in this token are the argument; otherwise next token is consumed
                if ci + 1 < chars.len() {
                    let inline_val: String = chars[ci + 1..].iter().collect();
                    validate_flag_value(&flag_display, canonical, &inline_val)?;
                    break;
                }
                if idx + 1 >= tokens.len() || tokens[idx + 1].is_empty() {
                    return Err(format!("Отсутствует значение для флага -{ch}"));
                }
                validate_flag_value(&flag_display, canonical, &tokens[idx + 1])?;
                consumed_next = true;
                break;
            }
            return Err(format!("Неизвестный флаг ByeDPI: -{ch}"));
        }
        idx += if consumed_next { 2 } else { 1 };
    }

    Ok(tokens)
}

/// Builds the argument vector for `ciadpi` without using a shell.
/// Listen address/port (`-i 127.0.0.1 -p <port>`) are always prepended explicitly.
pub fn build_ciadpi_argv(listen_port: u16, raw_params: &str) -> Result<Vec<String>, String> {
    if listen_port == 0 {
        return Err("некорректный порт прослушивания ByeDPI: 0".to_string());
    }
    let user_args = validate_ciadpi_params(raw_params)?;
    let mut argv = Vec::with_capacity(user_args.len() + 4);
    argv.push("-i".to_string());
    argv.push("127.0.0.1".to_string());
    argv.push("-p".to_string());
    argv.push(listen_port.to_string());
    argv.extend(user_args);
    Ok(argv)
}

/// Serializes active ByeDPI params and saved presets to JSON (inspired by ByeByeDPI SettingsUtils/HistoryUtils).
pub fn export_byedpi_params_bundle(
    active_params: &str,
    presets: &[ByeDpiParamPreset],
) -> Result<String, String> {
    let bundle = ByeDpiParamsBundle {
        app: BYEDPI_BUNDLE_APP.to_string(),
        format: BYEDPI_BUNDLE_FORMAT.to_string(),
        active_params: active_params.trim().to_string(),
        presets: presets.to_vec(),
    };
    serde_json::to_string_pretty(&bundle)
        .map_err(|e| format!("Не удалось сериализовать параметры ByeDPI: {e}"))
}

/// Parses and validates an imported ByeDPI parameter list (JSON bundle or line-separated text).
pub fn parse_byedpi_params_import(content: &str) -> Result<ByeDpiParamsBundle, String> {
    if content.len() > MAX_BYEDPI_IMPORT_BYTES {
        return Err(format!(
            "Файл или текст импорта слишком большой ({} > {MAX_BYEDPI_IMPORT_BYTES} байт)",
            content.len()
        ));
    }
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("Пустой файл или текст импорта".to_string());
    }

    if trimmed.starts_with('{') {
        let parsed: ByeDpiParamsBundle = serde_json::from_str(trimmed)
            .map_err(|e| format!("Некорректный JSON параметров ByeDPI: {e}"))?;
        if parsed.format != BYEDPI_BUNDLE_FORMAT {
            return Err(format!("Неподдерживаемый формат файла: {}", parsed.format));
        }
        let active = parsed.active_params.trim().to_string();
        if !active.is_empty() {
            validate_ciadpi_params(&active)?;
        }
        let mut clean_presets = Vec::new();
        for item in parsed.presets.into_iter().take(MAX_SAVED_PRESETS) {
            let p = item.params.trim().to_string();
            if p.is_empty() {
                continue;
            }
            validate_ciadpi_params(&p)?;
            let name = item.name.trim();
            clean_presets.push(ByeDpiParamPreset {
                name: if name.is_empty() {
                    format!("Пресет {}", clean_presets.len() + 1)
                } else {
                    name.chars().take(64).collect()
                },
                params: p,
            });
        }
        if active.is_empty() && clean_presets.is_empty() {
            return Err("В импорте нет ни одной строки параметров".to_string());
        }
        let effective_active = if active.is_empty() {
            clean_presets
                .first()
                .map(|p| p.params.clone())
                .unwrap_or_default()
        } else {
            active
        };
        return Ok(ByeDpiParamsBundle {
            app: BYEDPI_BUNDLE_APP.to_string(),
            format: BYEDPI_BUNDLE_FORMAT.to_string(),
            active_params: effective_active,
            presets: clean_presets,
        });
    }

    // Plain-text fallback: one parameter string per non-empty non-comment line
    let mut presets = Vec::new();
    for (idx, raw_line) in trimmed.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if presets.len() >= MAX_SAVED_PRESETS {
            break;
        }
        validate_ciadpi_params(line)
            .map_err(|e| format!("Строка {}: {e}", idx + 1))?;
        presets.push(ByeDpiParamPreset {
            name: format!("Импорт {}", presets.len() + 1),
            params: line.to_string(),
        });
    }
    let Some(first) = presets.first() else {
        return Err("Не найдено строк параметров ByeDPI".to_string());
    };
    Ok(ByeDpiParamsBundle {
        app: BYEDPI_BUNDLE_APP.to_string(),
        format: BYEDPI_BUNDLE_FORMAT.to_string(),
        active_params: first.params.clone(),
        presets,
    })
}

/// Performs a real RFC 1928 SOCKS5 NO-AUTH greeting handshake (`[5, 1, 0]` -> `[5, 0]`).
/// Source: ByeByeDPI (`app/src/main/java/io/github/romanvht/byedpi/services/NativeSession.kt`, `awaitProxy`).
pub async fn probe_socks5_ready(port: u16, io_timeout: Duration) -> bool {
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let Ok(Ok(mut stream)) = tokio::time::timeout(io_timeout, tokio::net::TcpStream::connect(addr)).await else {
        return false;
    };
    if tokio::time::timeout(io_timeout, stream.write_all(&[0x05, 0x01, 0x00]))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        return false;
    }
    let mut resp = [0u8; 2];
    match tokio::time::timeout(io_timeout, stream.read_exact(&mut resp)).await {
        Ok(Ok(_)) => resp == [0x05, 0x00],
        _ => false,
    }
}

/// Strips control characters and redacts IP addresses and hostnames from `ciadpi` stdout/stderr
/// before recording into diagnostics so user browsing targets are never leaked.
pub fn sanitize_ciadpi_log_line(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut out_tokens = Vec::new();
    for token in trimmed.split_whitespace() {
        out_tokens.push(redact_sensitive_token(token));
    }
    let joined = out_tokens.join(" ");
    if joined.chars().count() > MAX_DIAG_LINE_CHARS {
        let truncated: String = joined.chars().take(MAX_DIAG_LINE_CHARS).collect();
        Some(format!("{truncated}..."))
    } else {
        Some(joined)
    }
}

fn redact_sensitive_token(token: &str) -> String {
    if let Some((prefix, value)) = token.split_once('=') {
        if !prefix.is_empty() && !value.is_empty() {
            let redacted = redact_sensitive_value(value);
            return format!("{prefix}={redacted}");
        }
    }
    redact_sensitive_value(token)
}

fn redact_sensitive_value(token: &str) -> String {
    let core = token.trim_matches(|c: char| matches!(c, ',' | ';' | ':' | '(' | ')' | '[' | ']' | '\'' | '"'));
    if core.is_empty() {
        return token.to_string();
    }

    // Preserve bare loopback/unspecified address and known binary/source filenames
    if core == "127.0.0.1"
        || core == "0.0.0.0"
        || core.ends_with("libciadpi.so")
        || core.ends_with(".c")
        || core.ends_with(".h")
    {
        return token.to_string();
    }
    if core.starts_with("127.0.0.1:") {
        return "127.0.0.1:<port>".to_string();
    }

    // Redact URLs (e.g. https://secret.example.com/path)
    if let Some((_, rest)) = core.split_once("://") {
        if !rest.is_empty() {
            return "<url>".to_string();
        }
    }

    // Bracketed IPv6 with optional port (e.g. [2a00:1450:4001:808::200e]:443)
    if let Some((bracket_ipv6, port_part)) = core.split_once("]:") {
        let ipv6_inner = bracket_ipv6.trim_start_matches('[');
        if ipv6_inner.matches(':').count() >= 2
            && ipv6_inner
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.' || c == '%')
            && !port_part.is_empty()
            && port_part.chars().all(|c| c.is_ascii_digit())
        {
            return "<ip>".to_string();
        }
    }

    // IPv4 or IPv4:port
    let host_part = core.split(':').next().unwrap_or(core);
    if host_part.parse::<Ipv4Addr>().is_ok() {
        return "<ip>".to_string();
    }

    // IPv6 (contains at least two colons and hex chars)
    if core.matches(':').count() >= 2
        && core
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.' || c == '%')
    {
        return "<ip>".to_string();
    }

    // Domain/hostname (e.g. foo.bar.com, foo.bar.com., example.xn--p1ai, or host:443), avoiding versions like 0.17.3
    let normalized_host = host_part.trim_end_matches('.');
    if normalized_host.contains('.')
        && !normalized_host.contains('/')
        && !normalized_host.contains('\\')
        && normalized_host.len() >= 4
    {
        let labels: Vec<&str> = normalized_host.split('.').collect();
        let valid_labels = labels.len() >= 2
            && labels.iter().all(|l| {
                !l.is_empty()
                    && l.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            });
        let tld_ok = labels.last().is_some_and(|tld| {
            (tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()))
                || (tld.len() > 4 && tld.to_ascii_lowercase().starts_with("xn--"))
        });
        if valid_labels && tld_ok {
            return "<host>".to_string();
        }
    }

    token.to_string()
}

struct SupervisorExitGuard {
    active_count: Arc<(Mutex<usize>, Condvar)>,
    done_notify: Arc<Notify>,
}

impl Drop for SupervisorExitGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.active_count;
        let mut active = lock.lock().unwrap_or_else(|e| e.into_inner());
        *active = active.saturating_sub(1);
        if *active == 0 {
            cvar.notify_all();
            self.done_notify.notify_waiters();
        }
    }
}

pub struct ByeDpiManager {
    binary_override: RwLock<Option<PathBuf>>,
    params: RwLock<String>,
    policy: RestartPolicy,
    lifecycle_lock: Mutex<()>,
    tracker: Mutex<RestartTracker>,
    bound_port: AtomicU16,
    listen_port: AtomicU16,
    restart_count: AtomicU32,
    tun_loop_packets: AtomicU64,
    tun_ciadpi_port_hits: AtomicU64,
    flows_routed: AtomicU64,
    flows_fallback: AtomicU64,
    local_only_failed_flows: AtomicU64,
    active_yt_route: RwLock<String>,
    last_yt_switch_reason: RwLock<String>,
    generation: AtomicU64,
    last_error: RwLock<Option<String>>,
    rt_handle: Mutex<Option<tokio::runtime::Handle>>,
    shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
    active_supervisors: Arc<(Mutex<usize>, Condvar)>,
    supervisor_done_notify: Arc<Notify>,
    ready_notify: Arc<Notify>,
}

impl ByeDpiManager {
    pub fn new(initial_params: String) -> Self {
        let params = if initial_params.trim().is_empty() {
            DEFAULT_CIADPI_PARAMS.to_string()
        } else {
            initial_params
        };
        Self {
            binary_override: RwLock::new(None),
            params: RwLock::new(params),
            policy: RestartPolicy::default(),
            lifecycle_lock: Mutex::new(()),
            tracker: Mutex::new(RestartTracker::new(RestartPolicy::default())),
            bound_port: AtomicU16::new(0),
            listen_port: AtomicU16::new(0),
            restart_count: AtomicU32::new(0),
            tun_loop_packets: AtomicU64::new(0),
            tun_ciadpi_port_hits: AtomicU64::new(0),
            flows_routed: AtomicU64::new(0),
            flows_fallback: AtomicU64::new(0),
            local_only_failed_flows: AtomicU64::new(0),
            active_yt_route: RwLock::new("byedpi".to_string()),
            last_yt_switch_reason: RwLock::new("initial".to_string()),
            generation: AtomicU64::new(0),
            last_error: RwLock::new(None),
            rt_handle: Mutex::new(None),
            shutdown_tx: Mutex::new(None),
            active_supervisors: Arc::new((Mutex::new(0), Condvar::new())),
            supervisor_done_notify: Arc::new(Notify::new()),
            ready_notify: Arc::new(Notify::new()),
        }
    }

    #[cfg(test)]
    pub fn with_binary_and_policy(
        binary: PathBuf,
        params: String,
        policy: RestartPolicy,
    ) -> Self {
        let mgr = Self::new(params);
        *mgr.binary_override.write().unwrap_or_else(|e| e.into_inner()) = Some(binary);
        *mgr.tracker.lock().unwrap_or_else(|e| e.into_inner()) = RestartTracker::new(policy);
        Self { policy, ..mgr }
    }

    pub fn set_runtime_handle(&self, handle: Option<tokio::runtime::Handle>) {
        *self.rt_handle.lock().unwrap_or_else(|e| e.into_inner()) = handle;
    }

    #[allow(dead_code)]
    pub fn set_params(&self, params: String) {
        *self.params.write().unwrap_or_else(|e| e.into_inner()) = params;
    }

    #[allow(dead_code)]
    pub fn params(&self) -> String {
        self.params.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    #[allow(dead_code)]
    pub fn listen_port(&self) -> Option<u16> {
        let port = self.listen_port.load(Ordering::Acquire);
        if port > 0 && self.is_running() {
            Some(port)
        } else {
            None
        }
    }

    /// Returns the loopback port currently reserved/bound by `ciadpi` (including during startup)
    /// for TUN loop detection.
    pub fn active_or_starting_port(&self) -> Option<u16> {
        let port = self.bound_port.load(Ordering::Acquire);
        if port > 0 {
            Some(port)
        } else {
            None
        }
    }

    pub fn record_tun_loop_packet(&self, hit_ciadpi_port: bool) -> u64 {
        if hit_ciadpi_port {
            self.tun_ciadpi_port_hits.fetch_add(1, Ordering::Relaxed);
        }
        self.tun_loop_packets.fetch_add(1, Ordering::Relaxed) + 1
    }

    #[allow(dead_code)]
    pub fn tun_loop_packets(&self) -> u64 {
        self.tun_loop_packets.load(Ordering::Relaxed)
    }

    #[allow(dead_code)]
    pub fn tun_ciadpi_port_hits(&self) -> u64 {
        self.tun_ciadpi_port_hits.load(Ordering::Relaxed)
    }

    pub fn record_flow_routed(&self) {
        self.flows_routed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_flow_fallback(&self) {
        self.flows_fallback.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_local_only_failed_flow(&self) {
        self.local_only_failed_flows.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_active_yt_route(&self, route: &str, reason: &str) {
        *self
            .active_yt_route
            .write()
            .unwrap_or_else(|e| e.into_inner()) = route.to_string();
        *self
            .last_yt_switch_reason
            .write()
            .unwrap_or_else(|e| e.into_inner()) = reason.to_string();
    }

    pub fn is_running(&self) -> bool {
        self.tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .state()
            == ByeDpiState::Running
    }

    pub fn status(&self) -> ByeDpiStatus {
        let state = self
            .tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .state();
        ByeDpiStatus {
            state,
            running: state == ByeDpiState::Running,
            version: CIADPI_VERSION_TAG.to_string(),
            restart_count: self.restart_count.load(Ordering::Relaxed),
            tun_loop_packets: self.tun_loop_packets.load(Ordering::Relaxed),
            flows_routed: self.flows_routed.load(Ordering::Relaxed),
            flows_fallback: self.flows_fallback.load(Ordering::Relaxed),
            local_only_failed_flows: self.local_only_failed_flows.load(Ordering::Relaxed),
            active_yt_route: self
                .active_yt_route
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            last_yt_switch_reason: self
                .last_yt_switch_reason
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            last_error: self.last_error.read().unwrap_or_else(|e| e.into_inner()).clone(),
        }
    }

    #[allow(dead_code)]
    pub async fn wait_until_ready(&self, timeout: Duration) -> bool {
        if self.is_running() {
            return true;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let state = self
                .tracker
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .state();
            match state {
                ByeDpiState::Running => return true,
                ByeDpiState::Stopped | ByeDpiState::Failed => return false,
                ByeDpiState::Starting | ByeDpiState::Backoff => {}
            }
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return self.is_running();
            }
            let _ = tokio::time::timeout(
                rem.min(Duration::from_millis(200)),
                self.ready_notify.notified(),
            )
            .await;
        }
    }

    fn resolve_binary_path(&self) -> Option<PathBuf> {
        if let Some(ref custom) = *self.binary_override.read().unwrap_or_else(|e| e.into_inner()) {
            return Some(custom.clone());
        }
        jni_bridge::ciadpi_binary_path()
    }

    pub fn start_async(self: &Arc<Self>) {
        let Some(binary_path) = self.resolve_binary_path() else {
            let msg = "ByeDPI binary path is not configured (nativeLibraryDir unavailable)".to_string();
            diagnostics::record("WARN", "byedpi", &msg);
            *self.last_error.write().unwrap_or_else(|e| e.into_inner()) = Some(msg);
            return;
        };
        if !binary_path.is_file() {
            let msg = format!(
                "ByeDPI binary not found at {} (extractNativeLibs required)",
                binary_path.display()
            );
            diagnostics::record("WARN", "byedpi", &msg);
            *self.last_error.write().unwrap_or_else(|e| e.into_inner()) = Some(msg);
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
            let msg = "ByeDPI start skipped: Tokio runtime is not active".to_string();
            diagnostics::record("WARN", "byedpi", &msg);
            *self.last_error.write().unwrap_or_else(|e| e.into_inner()) = Some(msg);
            return;
        };

        let _life = self.lifecycle_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.signal_stop_locked();

        let my_gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let (sh_tx, sh_rx) = watch::channel(false);
        *self.shutdown_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(sh_tx);
        {
            let mut tr = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            *tr = RestartTracker::new(self.policy);
            tr.on_starting();
        }
        self.bound_port.store(0, Ordering::Release);
        self.listen_port.store(0, Ordering::Release);
        self.restart_count.store(0, Ordering::Relaxed);
        *self.last_error.write().unwrap_or_else(|e| e.into_inner()) = None;

        {
            let (lock, _) = &*self.active_supervisors;
            let mut active = lock.lock().unwrap_or_else(|e| e.into_inner());
            *active = active.saturating_add(1);
        }
        // Construct guard before spawning so even an unpolled dropped task decrements active_supervisors
        let exit_guard = SupervisorExitGuard {
            active_count: self.active_supervisors.clone(),
            done_notify: self.supervisor_done_notify.clone(),
        };

        let mgr = self.clone();
        handle.spawn(async move {
            mgr.run_supervisor(my_gen, binary_path, sh_rx, exit_guard).await;
        });
    }

    fn signal_stop_locked(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        if let Some(tx) = self.shutdown_tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = tx.send(true);
        }
        self.bound_port.store(0, Ordering::Release);
        self.listen_port.store(0, Ordering::Release);
        {
            let mut tr = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            tr.on_stopped();
        }
        self.ready_notify.notify_waiters();
    }

    pub fn stop(&self) {
        {
            let _life = self.lifecycle_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.signal_stop_locked();
        }

        // Synchronously wait for child termination & reaping when called off a Tokio worker thread
        if tokio::runtime::Handle::try_current().is_err() {
            let (lock, cvar) = &*self.active_supervisors;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if *guard > 0 {
                let _ = cvar.wait_timeout_while(guard, SYNC_STOP_WAIT_TIMEOUT, |active| *active > 0);
            }
        }
    }

    #[allow(dead_code)]
    pub async fn stop_async(&self) {
        {
            let _life = self.lifecycle_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.signal_stop_locked();
        }
        self.wait_stopped_async().await;
    }

    #[allow(dead_code)]
    pub async fn wait_stopped_async(&self) {
        let deadline = tokio::time::Instant::now() + SYNC_STOP_WAIT_TIMEOUT;
        loop {
            // Register waiter BEFORE checking active_supervisors to eliminate lost-wakeup races
            let notified = self.supervisor_done_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let active = *self
                .active_supervisors
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if active == 0 {
                break;
            }
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            let _ = tokio::time::timeout(rem, notified).await;
        }
    }

    async fn run_supervisor(
        self: Arc<Self>,
        my_gen: u64,
        binary_path: PathBuf,
        mut shutdown_rx: watch::Receiver<bool>,
        _exit_guard: SupervisorExitGuard,
    ) {

        loop {
            if self.is_superseded(my_gen, &shutdown_rx) {
                break;
            }

            {
                let mut tr = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
                if self.generation.load(Ordering::SeqCst) == my_gen {
                    tr.on_starting();
                }
            }
            if !self.is_superseded(my_gen, &shutdown_rx) {
                self.bound_port.store(0, Ordering::Release);
                self.listen_port.store(0, Ordering::Release);
            }

            let port = match pick_free_loopback_port() {
                Ok(p) => p,
                Err(err) => {
                    diagnostics::record("ERROR", "byedpi", format!("Port allocation failed: {err}"));
                    *self.last_error.write().unwrap_or_else(|e| e.into_inner()) = Some(err);
                    if !self.handle_crash_and_backoff(my_gen, &mut shutdown_rx).await {
                        break;
                    }
                    continue;
                }
            };

            let raw_params = self.params.read().unwrap_or_else(|e| e.into_inner()).clone();
            let argv = match build_ciadpi_argv(port, &raw_params) {
                Ok(a) => a,
                Err(err) => {
                    diagnostics::record("ERROR", "byedpi", format!("Invalid ByeDPI params: {err}"));
                    *self.last_error.write().unwrap_or_else(|e| e.into_inner()) = Some(err);
                    if !self.is_superseded(my_gen, &shutdown_rx) {
                        let mut tr = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
                        tr.on_stopped();
                    }
                    break;
                }
            };

            if self.is_superseded(my_gen, &shutdown_rx) {
                break;
            }
            self.bound_port.store(port, Ordering::Release);
            let mut child = match spawn_ciadpi_child(&binary_path, &argv) {
                Ok(c) => c,
                Err(err) => {
                    if self.generation.load(Ordering::SeqCst) == my_gen {
                        self.bound_port.store(0, Ordering::Release);
                    }
                    diagnostics::record("ERROR", "byedpi", format!("Failed to spawn ciadpi: {err}"));
                    *self.last_error.write().unwrap_or_else(|e| e.into_inner()) = Some(err);
                    if !self.handle_crash_and_backoff(my_gen, &mut shutdown_rx).await {
                        break;
                    }
                    continue;
                }
            };

            let stdout_task = child.stdout.take().map(|stdout| {
                tokio::spawn(drain_pipe_to_diagnostics(stdout, "stdout"))
            });
            let stderr_task = child.stderr.take().map(|stderr| {
                tokio::spawn(drain_pipe_to_diagnostics(stderr, "stderr"))
            });

            // Wait for real SOCKS5 readiness handshake ([5, 1, 0] -> [5, 0])
            let ready_outcome =
                wait_for_child_ready(&mut child, port, READY_TIMEOUT, &mut shutdown_rx).await;

            let exit_reason = match ready_outcome {
                ReadyOutcome::Ready => {
                    if self.is_superseded(my_gen, &shutdown_rx) {
                        terminate_child_cleanly(&mut child).await;
                        reap_pipe_tasks(stdout_task, stderr_task).await;
                        break;
                    }
                    self.listen_port.store(port, Ordering::Release);
                    {
                        let mut tr = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
                        tr.on_ready(Instant::now());
                    }
                    *self.last_error.write().unwrap_or_else(|e| e.into_inner()) = None;
                    self.ready_notify.notify_waiters();
                    diagnostics::record(
                        "INFO",
                        "byedpi",
                        format!("ByeDPI ({CIADPI_VERSION_TAG}) ready on loopback"),
                    );
                    jni_bridge::emit_status_event();

                    // Wait without polling until either child exits or stop is requested
                    tokio::select! {
                        status = child.wait() => {
                            match status {
                                Ok(st) => Some(format!("ciadpi exited unexpectedly ({st})")),
                                Err(e) => Some(format!("ciadpi wait error: {e}")),
                            }
                        }
                        _ = shutdown_rx.changed() => {
                            terminate_child_cleanly(&mut child).await;
                            None
                        }
                    }
                }
                ReadyOutcome::Shutdown => {
                    terminate_child_cleanly(&mut child).await;
                    None
                }
                ReadyOutcome::ExitedEarly(msg) => Some(msg),
                ReadyOutcome::TimedOut => {
                    terminate_child_cleanly(&mut child).await;
                    Some("ciadpi readiness SOCKS5 probe timed out".to_string())
                }
            };

            reap_pipe_tasks(stdout_task, stderr_task).await;

            if self.is_superseded(my_gen, &shutdown_rx) {
                break;
            }
            self.bound_port.store(0, Ordering::Release);
            self.listen_port.store(0, Ordering::Release);

            if let Some(reason) = exit_reason {
                diagnostics::record("WARN", "byedpi", &reason);
                *self.last_error.write().unwrap_or_else(|e| e.into_inner()) = Some(reason);
                jni_bridge::emit_status_event();
                if !self.handle_crash_and_backoff(my_gen, &mut shutdown_rx).await {
                    break;
                }
            } else {
                break;
            }
        }

        if self.generation.load(Ordering::SeqCst) == my_gen {
            self.bound_port.store(0, Ordering::Release);
            self.listen_port.store(0, Ordering::Release);
            {
                let mut tr = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
                if tr.state() != ByeDpiState::Failed {
                    tr.on_stopped();
                }
            }
            self.ready_notify.notify_waiters();
            jni_bridge::emit_status_event();
        }
    }

    fn is_superseded(&self, my_gen: u64, shutdown_rx: &watch::Receiver<bool>) -> bool {
        *shutdown_rx.borrow() || self.generation.load(Ordering::SeqCst) != my_gen
    }

    async fn handle_crash_and_backoff(
        &self,
        my_gen: u64,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> bool {
        if self.is_superseded(my_gen, shutdown_rx) {
            return false;
        }
        let decision = {
            let mut tr = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            let dec = tr.on_unexpected_exit(Instant::now());
            self.restart_count.store(tr.total_restarts(), Ordering::Relaxed);
            dec
        };
        match decision {
            RestartDecision::RestartAfter(delay) => {
                diagnostics::record(
                    "INFO",
                    "byedpi",
                    format!(
                        "Scheduling ByeDPI restart #{} in {}ms",
                        self.restart_count.load(Ordering::Relaxed),
                        delay.as_millis()
                    ),
                );
                tokio::select! {
                    _ = tokio::time::sleep(delay) => !self.is_superseded(my_gen, shutdown_rx),
                    _ = shutdown_rx.changed() => false,
                }
            }
            RestartDecision::Exhausted => {
                diagnostics::record(
                    "ERROR",
                    "byedpi",
                    format!(
                        "ByeDPI restart limit reached ({} consecutive failures); staying stopped",
                        self.policy.max_attempts
                    ),
                );
                self.ready_notify.notify_waiters();
                jni_bridge::emit_status_event();
                false
            }
        }
    }
}

enum ReadyOutcome {
    Ready,
    Shutdown,
    ExitedEarly(String),
    TimedOut,
}

async fn wait_for_child_ready(
    child: &mut Child,
    port: u16,
    timeout: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> ReadyOutcome {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if *shutdown_rx.borrow() {
            return ReadyOutcome::Shutdown;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                return ReadyOutcome::ExitedEarly(format!(
                    "ciadpi exited before readiness ({status})"
                ));
            }
            Ok(None) => {}
            Err(e) => {
                return ReadyOutcome::ExitedEarly(format!("ciadpi try_wait error: {e}"));
            }
        }

        let ready = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return ReadyOutcome::Shutdown;
                }
                false
            }
            ok = probe_socks5_ready(port, SOCKS5_PROBE_IO_TIMEOUT) => ok,
        };
        if ready {
            return ReadyOutcome::Ready;
        }

        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return ReadyOutcome::TimedOut;
        }

        tokio::select! {
            _ = tokio::time::sleep(rem.min(READY_POLL_INTERVAL)) => {}
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return ReadyOutcome::Shutdown;
                }
            }
            status = child.wait() => {
                return match status {
                    Ok(st) => ReadyOutcome::ExitedEarly(format!("ciadpi exited before readiness ({st})")),
                    Err(e) => ReadyOutcome::ExitedEarly(format!("ciadpi wait error: {e}")),
                };
            }
        }
    }
}

fn spawn_ciadpi_child(binary_path: &PathBuf, argv: &[String]) -> Result<Child, String> {
    let mut cmd = Command::new(binary_path);
    cmd.args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let parent_pid = unsafe { libc::getpid() };
        // Ensure child receives SIGKILL automatically if the Android app process is killed by LMK.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent_pid {
                    libc::_exit(1);
                }
                Ok(())
            });
        }
    }

    cmd.spawn()
        .map_err(|e| format!("spawn {} failed: {e}", binary_path.display()))
}

async fn terminate_child_cleanly(child: &mut Child) {
    // Send SIGTERM first on Unix while child has not been reaped yet (zero PID-reuse race).
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        if tokio::time::timeout(GRACEFUL_TERM_TIMEOUT, child.wait())
            .await
            .is_ok()
        {
            return;
        }
    }

    let _ = child.kill().await;
    let _ = child.wait().await;
}

async fn drain_pipe_to_diagnostics<R>(pipe: R, stream_name: &'static str)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut lines = BufReader::new(pipe).lines();
    let mut logged = 0usize;
    while let Ok(Some(line)) = lines.next_line().await {
        if logged >= MAX_DIAG_LINES_PER_RUN {
            continue;
        }
        if let Some(sanitized) = sanitize_ciadpi_log_line(&line) {
            diagnostics::record("INFO", "byedpi", format!("[{stream_name}] {sanitized}"));
            logged += 1;
        }
    }
}

async fn reap_pipe_tasks(
    stdout_task: Option<tokio::task::JoinHandle<()>>,
    stderr_task: Option<tokio::task::JoinHandle<()>>,
) {
    let wait_budget = Duration::from_millis(200);
    if let Some(mut t) = stdout_task {
        if tokio::time::timeout(wait_budget, &mut t).await.is_err() {
            t.abort();
        }
    }
    if let Some(mut t) = stderr_task {
        if tokio::time::timeout(wait_budget, &mut t).await.is_err() {
            t.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener as TokioTcpListener;

    #[test]
    fn test_restart_tracker_backoff_cap_and_exhaustion() {
        let t0 = Instant::now();
        let policy = RestartPolicy {
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(4),
            max_attempts: 4,
            stable_uptime_reset: Duration::from_secs(60),
        };
        let mut tr = RestartTracker::new(policy);
        assert_eq!(tr.state(), ByeDpiState::Stopped);

        tr.on_starting();
        assert_eq!(tr.state(), ByeDpiState::Starting);
        tr.on_ready(t0);
        assert_eq!(tr.state(), ByeDpiState::Running);

        // 1st crash after 5s -> 500ms backoff
        assert_eq!(
            tr.on_unexpected_exit(t0 + Duration::from_secs(5)),
            RestartDecision::RestartAfter(Duration::from_millis(500))
        );
        assert_eq!(tr.state(), ByeDpiState::Backoff);
        assert_eq!(tr.total_restarts(), 1);
        assert!(!tr.is_retry_due(t0 + Duration::from_millis(5499)));
        assert!(tr.is_retry_due(t0 + Duration::from_millis(5500)));

        // 2nd crash -> 1000ms
        tr.on_starting();
        assert_eq!(
            tr.on_unexpected_exit(t0 + Duration::from_secs(6)),
            RestartDecision::RestartAfter(Duration::from_secs(1))
        );
        // 3rd crash -> 2000ms
        tr.on_starting();
        assert_eq!(
            tr.on_unexpected_exit(t0 + Duration::from_secs(8)),
            RestartDecision::RestartAfter(Duration::from_secs(2))
        );
        // 4th crash -> 4000ms (capped at max_delay)
        tr.on_starting();
        assert_eq!(
            tr.on_unexpected_exit(t0 + Duration::from_secs(11)),
            RestartDecision::RestartAfter(Duration::from_secs(4))
        );
        assert_eq!(tr.total_restarts(), 4);

        // 5th consecutive crash exceeds max_attempts (4) -> Exhausted & Failed
        tr.on_starting();
        assert_eq!(
            tr.on_unexpected_exit(t0 + Duration::from_secs(16)),
            RestartDecision::Exhausted
        );
        assert_eq!(tr.state(), ByeDpiState::Failed);
        assert_eq!(tr.total_restarts(), 4);
    }

    #[test]
    fn test_restart_tracker_resets_backoff_after_stable_uptime_and_stop() {
        let t0 = Instant::now();
        let policy = RestartPolicy {
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(16),
            max_attempts: 3,
            stable_uptime_reset: Duration::from_secs(60),
        };
        let mut tr = RestartTracker::new(policy);

        tr.on_starting();
        assert_eq!(
            tr.on_unexpected_exit(t0 + Duration::from_secs(1)),
            RestartDecision::RestartAfter(Duration::from_millis(500))
        );
        tr.on_starting();
        assert_eq!(
            tr.on_unexpected_exit(t0 + Duration::from_secs(2)),
            RestartDecision::RestartAfter(Duration::from_secs(1))
        );
        assert_eq!(tr.consecutive_failures(), 2);

        // Now process runs stably for 65s >= 60s before crashing
        tr.on_starting();
        tr.on_ready(t0 + Duration::from_secs(5));
        assert_eq!(
            tr.on_unexpected_exit(t0 + Duration::from_secs(70)),
            RestartDecision::RestartAfter(Duration::from_millis(500))
        );
        assert_eq!(tr.consecutive_failures(), 1);
        assert_eq!(tr.total_restarts(), 3);

        // Explicit stop clears state & consecutive failures
        tr.on_stopped();
        assert_eq!(tr.state(), ByeDpiState::Stopped);
        assert_eq!(tr.consecutive_failures(), 0);
        assert!(tr.next_retry_at().is_none());
    }

    #[test]
    fn test_select_available_port_retries_and_errors_cleanly() {
        let mut seq = vec![
            Err(io::Error::new(io::ErrorKind::AddrInUse, "in use")),
            Ok(0),
            Ok(42123),
        ]
        .into_iter();
        let port = select_available_port(|| seq.next().unwrap_or(Ok(0)), 5)
            .expect("should pick first valid port");
        assert_eq!(port, 42123);

        let err = select_available_port(
            || Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied")),
            3,
        )
        .expect_err("all failures must return Err");
        assert!(err.contains("3 attempts"));

        let real_port = pick_free_loopback_port().expect("OS should bind free loopback port");
        assert!(real_port > 0);
    }

    #[test]
    fn test_default_ciadpi_params_passes_parsing_and_validation() {
        let parsed = validate_ciadpi_params(DEFAULT_CIADPI_PARAMS)
            .expect("DEFAULT_CIADPI_PARAMS must pass strict v0.17.3 flag validation");
        assert!(parsed.contains(&"-T3".to_string()));
        assert!(parsed.contains(&"-Qr".to_string()));
        assert!(parsed
            .iter()
            .any(|t| t.starts_with("-H:youtube.com googlevideo.com")));
        assert!(parsed.iter().any(|t| t == "-q2+sm"));

        let argv = build_ciadpi_argv(19090, DEFAULT_CIADPI_PARAMS)
            .expect("build_ciadpi_argv must succeed for DEFAULT_CIADPI_PARAMS");
        assert_eq!(&argv[..4], &["-i", "127.0.0.1", "-p", "19090"]);
        assert_eq!(&argv[4..], parsed.as_slice());
    }

    #[test]
    fn test_shell_split_and_build_ciadpi_argv() {
        // Unclosed quote is rejected
        assert!(shell_split(r#"-H:"unclosed.com"#).is_err());

        // Valid short/long flags and clustered flags pass
        let argv = build_ciadpi_argv(
            19090,
            r#"-SN -o1 --split=1+s --hosts :google.com -H:"youtube.com googlevideo.com""#,
        )
        .expect("argv build");
        assert_eq!(
            argv,
            vec![
                "-i",
                "127.0.0.1",
                "-p",
                "19090",
                "-SN",
                "-o1",
                "--split=1+s",
                "--hosts",
                ":google.com",
                "-H:youtube.com googlevideo.com",
            ]
        );
    }

    #[test]
    fn test_validate_ciadpi_params_rejects_invalid_flags_and_limits() {
        // Unknown short/long flags
        assert!(validate_ciadpi_params("-z1").is_err());
        assert!(validate_ciadpi_params("--unknown-flag").is_err());
        // Supervisor-managed flags
        assert!(validate_ciadpi_params("-i 0.0.0.0 -o1").is_err());
        assert!(validate_ciadpi_params("-p 1080 -o1").is_err());
        assert!(validate_ciadpi_params("--daemon -o1").is_err());
        assert!(validate_ciadpi_params("-h").is_err());
        assert!(validate_ciadpi_params("-v").is_err());
        // Missing value for arg-taking flag
        assert!(validate_ciadpi_params("-o").is_err());
        assert!(validate_ciadpi_params("--split").is_err());
        // Bare positional or empty
        assert!(validate_ciadpi_params("   ").is_err());
        assert!(validate_ciadpi_params("ciadpi -o1").is_err());
        // Excessive length
        let huge = format!("-H:{}", "a".repeat(MAX_CIADPI_PARAMS_LEN));
        assert!(validate_ciadpi_params(&huge).is_err());
    }

    #[test]
    fn test_byedpi_params_export_and_import_json_and_text() {
        let presets = vec![ByeDpiParamPreset {
            name: "YouTube default".to_string(),
            params: DEFAULT_CIADPI_PARAMS.to_string(),
        }];
        let json = export_byedpi_params_bundle(DEFAULT_CIADPI_PARAMS, &presets)
            .expect("export bundle");
        assert!(!json.contains("127.0.0.1"));

        let imported = parse_byedpi_params_import(&json).expect("import json bundle");
        assert_eq!(imported.active_params, DEFAULT_CIADPI_PARAMS);
        assert_eq!(imported.presets.len(), 1);

        // Line-based plain text import (with comments)
        let txt = "# comment\n-o1 -s1+s\n\n-d3 -S -a3\n";
        let from_txt = parse_byedpi_params_import(txt).expect("import plain text");
        assert_eq!(from_txt.active_params, "-o1 -s1+s");
        assert_eq!(from_txt.presets.len(), 2);

        // Invalid flag in import is rejected
        assert!(parse_byedpi_params_import("-o1\n--bogus-flag\n").is_err());
    }

    #[test]
    fn test_sanitize_ciadpi_log_line_redacts_user_targets_but_keeps_errors() {
        assert_eq!(sanitize_ciadpi_log_line("   \r\n\t  "), None);

        let err_line = sanitize_ciadpi_log_line("bind: Address already in use on 127.0.0.1:1080")
            .expect("error line kept");
        assert_eq!(err_line, "bind: Address already in use on 127.0.0.1:<port>");

        let user_line = sanitize_ciadpi_log_line(
            "connect 142.250.74.206:443 host=rr1.googlevideo.com ipv6=2a00:1450:4001:808::200e",
        )
        .expect("sanitized line");
        assert!(!user_line.contains("142.250.74.206"));
        assert!(!user_line.contains("googlevideo"));
        assert!(!user_line.contains("2a00:1450"));
        assert!(user_line.contains("<ip>"));
        assert!(user_line.contains("<host>"));
    }

    #[tokio::test]
    async fn test_probe_socks5_ready_handshake_accepts_only_valid_reply() {
        // Valid SOCKS5 server returning [0x05, 0x00]
        let ok_listener = TokioTcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ok mock");
        let ok_port = ok_listener.local_addr().expect("addr").port();
        let ok_task = tokio::spawn(async move {
            let (mut sock, _) = ok_listener.accept().await.expect("accept");
            let mut req = [0u8; 3];
            sock.read_exact(&mut req).await.expect("read greeting");
            assert_eq!(req, [0x05, 0x01, 0x00]);
            sock.write_all(&[0x05, 0x00]).await.expect("write reply");
        });
        assert!(probe_socks5_ready(ok_port, Duration::from_secs(1)).await);
        ok_task.await.expect("ok mock done");

        // Invalid server returning wrong method [0x05, 0xFF]
        let bad_listener = TokioTcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind bad mock");
        let bad_port = bad_listener.local_addr().expect("addr").port();
        let bad_task = tokio::spawn(async move {
            let (mut sock, _) = bad_listener.accept().await.expect("accept");
            let mut req = [0u8; 3];
            let _ = sock.read_exact(&mut req).await;
            let _ = sock.write_all(&[0x05, 0xFF]).await;
        });
        assert!(!probe_socks5_ready(bad_port, Duration::from_secs(1)).await);
        bad_task.await.expect("bad mock done");

        // Closed port returns false
        let closed_port = pick_free_loopback_port().expect("pick closed port");
        assert!(!probe_socks5_ready(closed_port, Duration::from_millis(150)).await);
    }

    #[tokio::test]
    async fn test_manager_stop_and_missing_binary_state() {
        let mgr = Arc::new(ByeDpiManager::with_binary_and_policy(
            PathBuf::from("/nonexistent/path/libciadpi.so"),
            DEFAULT_CIADPI_PARAMS.to_string(),
            RestartPolicy::default(),
        ));
        mgr.start_async();
        let st = mgr.status();
        assert_eq!(st.state, ByeDpiState::Stopped);
        assert!(!st.running);
        assert!(st.last_error.is_some());
        mgr.stop_async().await;
        assert_eq!(mgr.status().state, ByeDpiState::Stopped);
    }

    #[test]
    fn test_tun_loop_packet_counters_track_total_and_ciadpi_port_hits() {
        let mgr = ByeDpiManager::new(DEFAULT_CIADPI_PARAMS.to_string());
        assert_eq!(mgr.tun_loop_packets(), 0);
        assert_eq!(mgr.tun_ciadpi_port_hits(), 0);
        assert_eq!(mgr.status().tun_loop_packets, 0);

        assert_eq!(mgr.record_tun_loop_packet(false), 1);
        assert_eq!(mgr.record_tun_loop_packet(true), 2);
        assert_eq!(mgr.record_tun_loop_packet(true), 3);

        assert_eq!(mgr.tun_loop_packets(), 3);
        assert_eq!(mgr.tun_ciadpi_port_hits(), 2);
        assert_eq!(mgr.status().tun_loop_packets, 3);
    }

    #[test]
    fn test_validate_ciadpi_params_blocks_file_io_redirect_and_dos_flags() {
        // File read via ftob() without ':' prefix must be rejected
        assert!(validate_ciadpi_params("-l /data/data/com.starkbypass.app/files/starkbypass.db").is_err());
        assert!(validate_ciadpi_params("--fake-data=/etc/passwd").is_err());
        assert!(validate_ciadpi_params("-H /etc/hosts").is_err());
        assert!(validate_ciadpi_params("--hosts /etc/hosts").is_err());
        assert!(validate_ciadpi_params("-j /tmp/ipset.txt").is_err());
        assert!(validate_ciadpi_params("--ipset=/tmp/ipset.txt").is_err());
        assert!(validate_ciadpi_params("-H:").is_err());

        // Arbitrary traffic redirect / cache file overwrite / infinite-loop / unsafe proxy modes
        assert!(validate_ciadpi_params("-C 1.2.3.4").is_err());
        assert!(validate_ciadpi_params("--connect-to=1.2.3.4").is_err());
        assert!(validate_ciadpi_params("-y /tmp/dump.txt").is_err());
        assert!(validate_ciadpi_params("--cache-dump -").is_err());
        assert!(validate_ciadpi_params("-B 1").is_err());
        assert!(validate_ciadpi_params("--copy 1").is_err());
        assert!(validate_ciadpi_params("-G -o1").is_err());
        assert!(validate_ciadpi_params("-E -o1").is_err());
        assert!(validate_ciadpi_params("-x 2 -o1").is_err());

        // Resource exhaustion bounds
        assert!(validate_ciadpi_params("-b 999999999").is_err());
        assert!(validate_ciadpi_params("-b 0").is_err());
        assert!(validate_ciadpi_params("-c 20000").is_err());
        assert!(validate_ciadpi_params("--max-conn=0").is_err());

        // Inline ':' payloads and safe bounded values must still pass
        assert!(validate_ciadpi_params(DEFAULT_CIADPI_PARAMS).is_ok());
        assert!(validate_ciadpi_params(r#"-H:"youtube.com" -l :fake -j :1.1.1.1 -b 16384 -c 256"#).is_ok());
        assert!(validate_ciadpi_params("--hosts=:youtube.com --fake-data=:abc --ipset=:1.1.1.1").is_ok());
    }

    #[test]
    fn test_parse_byedpi_params_import_enforces_size_limit() {
        let oversized = "a".repeat(MAX_BYEDPI_IMPORT_BYTES + 1);
        let err = parse_byedpi_params_import(&oversized).unwrap_err();
        assert!(err.contains("слишком большой"));
    }

    #[test]
    fn test_redact_sensitive_value_covers_bracketed_ipv6_urls_punycode_and_fqdn() {
        assert_eq!(redact_sensitive_value("[2a00:1450:4001:808::200e]:443"), "<ip>");
        assert_eq!(redact_sensitive_value("https://secret.example.com/token=123"), "<url>");
        assert_eq!(redact_sensitive_value("secret.example.com."), "<host>");
        assert_eq!(redact_sensitive_value("site.xn--p1ai"), "<host>");
        assert_eq!(redact_sensitive_value("127.0.0.1:41234"), "127.0.0.1:<port>");
    }

    #[test]
    fn test_supervisor_exit_guard_refcounts_overlapping_generations() {
        let active = Arc::new((Mutex::new(2usize), Condvar::new()));
        let notify = Arc::new(Notify::new());
        let g1 = SupervisorExitGuard {
            active_count: active.clone(),
            done_notify: notify.clone(),
        };
        let g2 = SupervisorExitGuard {
            active_count: active.clone(),
            done_notify: notify,
        };
        drop(g1);
        assert_eq!(*active.0.lock().unwrap(), 1);
        drop(g2);
        assert_eq!(*active.0.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn test_wait_stopped_async_wakes_immediately_without_lost_wakeup() {
        let mgr = Arc::new(ByeDpiManager::new(DEFAULT_CIADPI_PARAMS.to_string()));
        {
            let mut active = mgr.active_supervisors.0.lock().unwrap();
            *active = 1;
        }
        let guard = SupervisorExitGuard {
            active_count: mgr.active_supervisors.clone(),
            done_notify: mgr.supervisor_done_notify.clone(),
        };
        let mgr_wait = mgr.clone();
        let waiter = tokio::spawn(async move {
            let started = Instant::now();
            mgr_wait.wait_stopped_async().await;
            started.elapsed()
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(guard);
        let elapsed = waiter.await.expect("waiter finished");
        assert!(
            elapsed < Duration::from_millis(400),
            "wait_stopped_async must wake immediately instead of timing out (elapsed={elapsed:?})"
        );
    }
}
