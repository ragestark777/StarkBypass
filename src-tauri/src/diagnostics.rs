use serde::Serialize;
use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LOG_ENTRIES: usize = 1000;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub timestamp_ms: u64,
    pub level: String,
    pub module: String,
    pub message: String,
}

static LOG_BUFFER: OnceLock<Mutex<VecDeque<LogEntry>>> = OnceLock::new();

fn buffer() -> &'static Mutex<VecDeque<LogEntry>> {
    LOG_BUFFER.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES)))
}

pub fn record(level: &str, module: &str, message: impl Into<String>) {
    let msg = message.into();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    match level {
        "ERROR" => tracing::error!(target: "stark", "[{}] {}", module, msg),
        "WARN" => tracing::warn!(target: "stark", "[{}] {}", module, msg),
        _ => tracing::info!(target: "stark", "[{}] {}", module, msg),
    }

    if let Ok(mut guard) = buffer().lock() {
        if guard.len() >= MAX_LOG_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(LogEntry {
            timestamp_ms: ts,
            level: level.to_string(),
            module: module.to_string(),
            message: msg,
        });
    }
}

pub fn list_logs() -> Vec<LogEntry> {
    buffer()
        .lock()
        .map(|g| g.iter().cloned().collect())
        .unwrap_or_default()
}

pub fn export_text(header: &str) -> String {
    let mut out = String::from(header);
    if !out.ends_with('\n') {
        out.push('\n');
    }

    let entries = list_logs();
    let alerts: Vec<&LogEntry> = entries
        .iter()
        .filter(|e| e.level == "ERROR" || e.level == "WARN")
        .collect();

    out.push_str("\n=== Recent Warnings & Errors ===\n");
    if alerts.is_empty() {
        out.push_str("(none)\n");
    } else {
        let start = alerts.len().saturating_sub(25);
        for entry in &alerts[start..] {
            out.push_str(&format!(
                "[{}] [{}] [{}] {}\n",
                entry.timestamp_ms, entry.level, entry.module, entry.message
            ));
        }
    }

    out.push_str(&format!("\n=== Event Log ({} entries) ===\n", entries.len()));
    for entry in &entries {
        out.push_str(&format!(
            "[{}] [{}] [{}] {}\n",
            entry.timestamp_ms, entry.level, entry.module, entry.message
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_export_text_includes_alerts_and_event_log() {
        record("INFO", "test", "normal info event");
        record("WARN", "test", "sample warning event");
        record("ERROR", "test", "sample error event");

        let exported = export_text("StarkBypass Diagnostics Header");
        assert!(exported.contains("StarkBypass Diagnostics Header"));
        assert!(exported.contains("=== Recent Warnings & Errors ==="));
        assert!(exported.contains("sample warning event"));
        assert!(exported.contains("sample error event"));
        assert!(exported.contains("=== Event Log ("));
        assert!(exported.contains("normal info event"));
    }
}
