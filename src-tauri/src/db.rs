use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_SERVICE_PROBES_ROWS: i64 = 200;

use crate::state::{DpiStrategy, NetworkContext};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRule {
    pub package_name: String,
    pub app_label: String,
    pub rule_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceProbeRecord {
    pub service_name: String,
    pub latency_ms: u64,
    pub ok: bool,
    pub strategy_id: String,
    pub checked_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasqueComboRecord {
    pub network_key: String,
    pub endpoint: String,
    pub sni: String,
    pub good_rx_count: u32,
    pub best_rx_bytes: u64,
    pub best_uptime_secs: u64,
    pub penalty: u32,
    pub last_reason: String,
    pub penalty_updated_unix: u64,
    pub last_touched_unix: u64,
}

pub struct Database {
    conn: Mutex<Connection>,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self, rusqlite::Error> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_millis(5000))?;
        let db = Self {
            conn: Mutex::new(conn),
        };
        db.init_schema()?;
        db.seed_defaults()?;
        Ok(db)
    }

    pub fn open_in_memory() -> Result<Self, rusqlite::Error> {
        let conn = Connection::open_in_memory()?;
        conn.busy_timeout(Duration::from_millis(5000))?;
        let db = Self {
            conn: Mutex::new(conn),
        };
        db.init_schema()?;
        db.seed_defaults()?;
        Ok(db)
    }

    fn init_schema(&self) -> Result<(), rusqlite::Error> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS strategies (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                is_preset INTEGER NOT NULL DEFAULT 0,
                split_mode TEXT NOT NULL,
                fragment_size INTEGER NOT NULL,
                disorder INTEGER NOT NULL,
                fake_ttl INTEGER NOT NULL,
                fake_repeats INTEGER NOT NULL,
                frag_delay_ms INTEGER NOT NULL DEFAULT 3,
                quic_drop INTEGER NOT NULL,
                http_host_mod INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS network_profiles (
                network_key TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                network_type TEXT NOT NULL,
                strategy_id TEXT NOT NULL,
                last_tuned_at INTEGER NOT NULL,
                youtube_route TEXT NOT NULL DEFAULT 'warp',
                FOREIGN KEY (strategy_id) REFERENCES strategies(id)
            );

            CREATE TABLE IF NOT EXISTS app_rules (
                package_name TEXT NOT NULL,
                app_label TEXT NOT NULL,
                rule_type TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (package_name, rule_type)
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS traffic_stats (
                date_key TEXT PRIMARY KEY,
                rx_bytes INTEGER NOT NULL DEFAULT 0,
                tx_bytes INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS service_probes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                network_key TEXT NOT NULL,
                service_name TEXT NOT NULL,
                strategy_id TEXT NOT NULL,
                latency_ms INTEGER NOT NULL,
                ok INTEGER NOT NULL,
                checked_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS masque_combo_stats (
                network_key TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                sni TEXT NOT NULL,
                good_rx_count INTEGER NOT NULL DEFAULT 0,
                best_rx_bytes INTEGER NOT NULL DEFAULT 0,
                best_uptime_secs INTEGER NOT NULL DEFAULT 0,
                penalty INTEGER NOT NULL DEFAULT 0,
                last_reason TEXT NOT NULL DEFAULT '',
                penalty_updated_unix INTEGER NOT NULL DEFAULT 0,
                last_touched_unix INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (network_key, endpoint, sni)
            );
            "#,
        )?;
        if !table_has_column(&conn, "strategies", "frag_delay_ms")? {
            conn.execute(
                "ALTER TABLE strategies ADD COLUMN frag_delay_ms INTEGER NOT NULL DEFAULT 3",
                [],
            )?;
        }
        if !table_has_column(&conn, "network_profiles", "youtube_route")? {
            conn.execute(
                "ALTER TABLE network_profiles ADD COLUMN youtube_route TEXT NOT NULL DEFAULT 'warp'",
                [],
            )?;
        }
        migrate_app_rules_composite_pk(&mut conn)?;
        Ok(())
    }

    fn seed_defaults(&self) -> Result<(), rusqlite::Error> {
        let now = now_secs() as i64;
        let presets = vec![
            DpiStrategy {
                id: "auto_balanced".into(),
                name: "Авто (Сбалансированный)".into(),
                is_preset: true,
                split_mode: "sni".into(),
                fragment_size: 2,
                disorder: true,
                fake_ttl: 0,
                fake_repeats: 0,
                frag_delay_ms: 3,
                quic_drop: true,
                http_host_mod: true,
            },
            DpiStrategy {
                id: "sni_soft".into(),
                name: "TLS Record 3-way (Мягкий)".into(),
                is_preset: true,
                split_mode: "tls_record_3way".into(),
                fragment_size: 2,
                disorder: false,
                fake_ttl: 0,
                fake_repeats: 0,
                frag_delay_ms: 4,
                quic_drop: true,
                http_host_mod: true,
            },
            DpiStrategy {
                id: "fake_ttl_aggressive".into(),
                name: "TLS Record + SNI-сплит".into(),
                is_preset: true,
                split_mode: "tls_record".into(),
                fragment_size: 1,
                disorder: true,
                fake_ttl: 0,
                fake_repeats: 0,
                frag_delay_ms: 4,
                quic_drop: true,
                http_host_mod: true,
            },
            DpiStrategy {
                id: "mobile_carrier".into(),
                name: "TLS Record 1-byte TCP (Мобильный)".into(),
                is_preset: true,
                split_mode: "tls_record_3way".into(),
                fragment_size: 1,
                disorder: true,
                fake_ttl: 0,
                fake_repeats: 0,
                frag_delay_ms: 5,
                quic_drop: true,
                http_host_mod: true,
            },
            DpiStrategy {
                id: "byedpi_oob_tlsrec".into(),
                name: "ByeDPI OOB + TLS Record".into(),
                is_preset: true,
                split_mode: "tls_record_oob".into(),
                fragment_size: 1,
                disorder: false,
                fake_ttl: 0,
                fake_repeats: 0,
                frag_delay_ms: 3,
                quic_drop: true,
                http_host_mod: true,
            },
            DpiStrategy {
                id: "zapret_sni_oob".into(),
                name: "Zapret SNI + MSG_OOB".into(),
                is_preset: true,
                split_mode: "sni_oob".into(),
                fragment_size: 1,
                disorder: true,
                fake_ttl: 0,
                fake_repeats: 0,
                frag_delay_ms: 3,
                quic_drop: true,
                http_host_mod: true,
            },
            DpiStrategy {
                id: "doh_quic_only".into(),
                name: "Только DoH + QUIC Drop".into(),
                is_preset: true,
                split_mode: "none".into(),
                fragment_size: 4,
                disorder: false,
                fake_ttl: 0,
                fake_repeats: 0,
                frag_delay_ms: 1,
                quic_drop: true,
                http_host_mod: false,
            },
        ];

        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        for s in presets {
            conn.execute(
                r#"
                INSERT INTO strategies
                (id, name, is_preset, split_mode, fragment_size, disorder, fake_ttl, fake_repeats, frag_delay_ms, quic_drop, http_host_mod, created_at)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    split_mode = excluded.split_mode,
                    fragment_size = excluded.fragment_size,
                    disorder = excluded.disorder,
                    fake_ttl = 0,
                    fake_repeats = 0,
                    frag_delay_ms = excluded.frag_delay_ms,
                    http_host_mod = excluded.http_host_mod
                "#,
                params![
                    s.id,
                    s.name,
                    s.is_preset as i32,
                    s.split_mode,
                    s.fragment_size as i32,
                    s.disorder as i32,
                    0i32,
                    0i32,
                    s.frag_delay_ms as i32,
                    s.quic_drop as i32,
                    s.http_host_mod as i32,
                    now,
                ],
            )?;
        }
        conn.execute("UPDATE strategies SET fake_ttl = 0, fake_repeats = 0", [])?;

        conn.execute(
            "INSERT OR IGNORE INTO settings (key, value) VALUES ('split_tunnel_mode', 'allow_selected')",
            [],
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO settings (key, value) VALUES ('doh_url', 'https://1.1.1.1/dns-query')",
            [],
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO settings (key, value) VALUES ('last_strategy_id', 'auto_balanced')",
            [],
        )?;

        let user_customized: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'apps_user_customized'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let existing_allow_rules: i64 = conn.query_row(
            "SELECT COUNT(*) FROM app_rules WHERE rule_type = 'allow'",
            [],
            |r| r.get(0),
        )?;
        if user_customized.as_deref() != Some("1") && existing_allow_rules == 0 {
            let defaults = [
                ("com.google.android.youtube", "YouTube"),
                ("com.google.android.apps.youtube.music", "YouTube Music"),
                ("app.revanced.android.youtube", "YouTube ReVanced"),
                ("org.schabi.newpipe", "NewPipe"),
                ("com.discord", "Discord"),
                ("org.telegram.messenger", "Telegram"),
                ("org.telegram.messenger.web", "Telegram Web"),
                ("org.thunderdog.challegram", "Telegram X"),
                ("com.android.chrome", "Chrome"),
                ("org.mozilla.firefox", "Firefox"),
                ("com.yandex.browser", "Яндекс Браузер"),
                ("com.brave.browser", "Brave"),
                ("com.opera.browser", "Opera"),
                ("com.microsoft.emmx", "Edge"),
            ];
            for (pkg, label) in defaults {
                conn.execute(
                    "INSERT OR IGNORE INTO app_rules (package_name, app_label, rule_type, updated_at) VALUES (?1, ?2, 'allow', ?3)",
                    params![pkg, label, now],
                )?;
            }
        }
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT value FROM settings WHERE key = ?1",
            params![key],
            |r| r.get(0),
        )
        .optional()
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn set_settings_batch(&self, pairs: &[(&str, &str)]) -> Result<(), rusqlite::Error> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        for (key, value) in pairs {
            tx.execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_strategies(&self) -> Result<Vec<DpiStrategy>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, name, is_preset, split_mode, fragment_size, disorder, fake_ttl, fake_repeats, frag_delay_ms, quic_drop, http_host_mod FROM strategies ORDER BY is_preset DESC, created_at ASC",
        )?;
        let rows = stmt.query_map([], row_to_strategy)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_strategy(&self, id: &str) -> Result<Option<DpiStrategy>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT id, name, is_preset, split_mode, fragment_size, disorder, fake_ttl, fake_repeats, frag_delay_ms, quic_drop, http_host_mod FROM strategies WHERE id = ?1",
            params![id],
            row_to_strategy,
        )
        .optional()
    }

    pub fn save_strategy(&self, s: &DpiStrategy) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            r#"
            INSERT INTO strategies
            (id, name, is_preset, split_mode, fragment_size, disorder, fake_ttl, fake_repeats, frag_delay_ms, quic_drop, http_host_mod, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                split_mode = excluded.split_mode,
                fragment_size = excluded.fragment_size,
                disorder = excluded.disorder,
                fake_ttl = 0,
                fake_repeats = 0,
                frag_delay_ms = excluded.frag_delay_ms,
                quic_drop = excluded.quic_drop,
                http_host_mod = excluded.http_host_mod
            "#,
            params![
                s.id,
                s.name,
                s.is_preset as i32,
                s.split_mode,
                s.fragment_size as i32,
                s.disorder as i32,
                0i32,
                0i32,
                s.frag_delay_ms as i32,
                s.quic_drop as i32,
                s.http_host_mod as i32,
                now_secs() as i64,
            ],
        )?;
        Ok(())
    }

    pub fn set_strategy_quic_drop(&self, id: &str, quic_drop: bool) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "UPDATE strategies SET quic_drop = ?1 WHERE id = ?2",
            params![quic_drop as i32, id],
        )?;
        Ok(())
    }

    pub fn get_default_or_last_strategy(&self) -> Result<DpiStrategy, rusqlite::Error> {
        if let Some(last_id) = self.get_setting("last_strategy_id")? {
            if let Some(strat) = self.get_strategy(&last_id)? {
                return Ok(strat);
            }
        }
        Ok(self.get_strategy("auto_balanced")?.unwrap_or_default())
    }

    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    pub fn get_network_strategy(&self, network_key: &str) -> Result<Option<DpiStrategy>, rusqlite::Error> {
        let strat_id: Option<String> = {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            conn.query_row(
                "SELECT strategy_id FROM network_profiles WHERE network_key = ?1",
                params![network_key],
                |r| r.get(0),
            )
            .optional()?
        };
        if let Some(id) = strat_id {
            self.get_strategy(&id)
        } else {
            Ok(None)
        }
    }

    pub fn bind_network_strategy(
        &self,
        net: &NetworkContext,
        strategy_id: &str,
    ) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            r#"
            INSERT INTO network_profiles (network_key, display_name, network_type, strategy_id, last_tuned_at)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(network_key) DO UPDATE SET
                display_name = excluded.display_name,
                network_type = excluded.network_type,
                strategy_id = excluded.strategy_id,
                last_tuned_at = excluded.last_tuned_at
            "#,
            params![
                net.network_key,
                net.display_name,
                net.network_type,
                strategy_id,
                now_secs() as i64,
            ],
        )?;
        Ok(())
    }

    pub fn get_network_youtube_route(
        &self,
        network_key: &str,
    ) -> Result<Option<String>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT youtube_route FROM network_profiles WHERE network_key = ?1",
            params![network_key],
            |r| r.get(0),
        )
        .optional()
    }

    pub fn set_network_youtube_route(
        &self,
        net: &NetworkContext,
        strategy_id: &str,
        youtube_route: &str,
    ) -> Result<(), rusqlite::Error> {
        let norm = match youtube_route {
            "byedpi" => "byedpi",
            "local_dpi" => "local_dpi",
            _ => "warp",
        };
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            r#"
            INSERT INTO network_profiles (network_key, display_name, network_type, strategy_id, last_tuned_at, youtube_route)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(network_key) DO UPDATE SET
                display_name = excluded.display_name,
                network_type = excluded.network_type,
                strategy_id = excluded.strategy_id,
                last_tuned_at = excluded.last_tuned_at,
                youtube_route = excluded.youtube_route
            "#,
            params![
                net.network_key,
                net.display_name,
                net.network_type,
                strategy_id,
                now_secs() as i64,
                norm,
            ],
        )?;
        Ok(())
    }

    pub fn list_app_rules(&self, rule_type: Option<&str>) -> Result<Vec<AppRule>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        if let Some(rt) = rule_type {
            let mut stmt = conn.prepare(
                "SELECT package_name, app_label, rule_type FROM app_rules WHERE rule_type = ?1 ORDER BY app_label ASC",
            )?;
            let rows = stmt.query_map(params![rt], |r| {
                Ok(AppRule {
                    package_name: r.get(0)?,
                    app_label: r.get(1)?,
                    rule_type: r.get(2)?,
                })
            })?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT package_name, app_label, rule_type FROM app_rules ORDER BY app_label ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(AppRule {
                    package_name: r.get(0)?,
                    app_label: r.get(1)?,
                    rule_type: r.get(2)?,
                })
            })?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn upsert_app_rule(
        &self,
        package_name: &str,
        app_label: &str,
        rule_type: &str,
        enabled: bool,
    ) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if enabled {
            conn.execute(
                r#"
                INSERT INTO app_rules (package_name, app_label, rule_type, updated_at)
                VALUES (?1, ?2, ?3, ?4)
                ON CONFLICT(package_name, rule_type) DO UPDATE SET
                    app_label = excluded.app_label,
                    updated_at = excluded.updated_at
                "#,
                params![package_name, app_label, rule_type, now_secs() as i64],
            )?;
        } else {
            conn.execute(
                "DELETE FROM app_rules WHERE package_name = ?1 AND rule_type = ?2",
                params![package_name, rule_type],
            )?;
        }
        Ok(())
    }

    pub fn clear_app_rules(&self, rule_type: &str) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM app_rules WHERE rule_type = ?1", params![rule_type])?;
        Ok(())
    }

    pub fn replace_app_rules(&self, rule_type: &str, rules: &[(String, String)]) -> Result<(), rusqlite::Error> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM app_rules WHERE rule_type = ?1", params![rule_type])?;
        let now = now_secs() as i64;
        for (pkg, label) in rules {
            tx.execute(
                r#"
                INSERT INTO app_rules (package_name, app_label, rule_type, updated_at)
                VALUES (?1, ?2, ?3, ?4)
                ON CONFLICT(package_name, rule_type) DO UPDATE SET
                    app_label = excluded.app_label,
                    updated_at = excluded.updated_at
                "#,
                params![pkg, label, rule_type, now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn record_service_probe(
        &self,
        network_key: &str,
        probe: &ServiceProbeRecord,
    ) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO service_probes (network_key, service_name, strategy_id, latency_ms, ok, checked_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                network_key,
                probe.service_name,
                probe.strategy_id,
                probe.latency_ms as i64,
                probe.ok as i32,
                probe.checked_at as i64,
            ],
        )?;
        let _ = conn.execute(
            "DELETE FROM service_probes WHERE id NOT IN (SELECT id FROM service_probes ORDER BY id DESC LIMIT ?1)",
            params![MAX_SERVICE_PROBES_ROWS],
        );
        Ok(())
    }

    pub fn load_masque_combo_stats(
        &self,
        network_key: &str,
        limit: usize,
    ) -> Result<Vec<MasqueComboRecord>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT network_key, endpoint, sni, good_rx_count, best_rx_bytes, best_uptime_secs, penalty, last_reason, penalty_updated_unix, last_touched_unix \
             FROM masque_combo_stats WHERE network_key = ?1 ORDER BY last_touched_unix DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![network_key, limit as i64], |r| {
            Ok(MasqueComboRecord {
                network_key: r.get(0)?,
                endpoint: r.get(1)?,
                sni: r.get(2)?,
                good_rx_count: r.get::<_, i64>(3)?.max(0) as u32,
                best_rx_bytes: r.get::<_, i64>(4)?.max(0) as u64,
                best_uptime_secs: r.get::<_, i64>(5)?.max(0) as u64,
                penalty: r.get::<_, i64>(6)?.max(0) as u32,
                last_reason: r.get(7)?,
                penalty_updated_unix: r.get::<_, i64>(8)?.max(0) as u64,
                last_touched_unix: r.get::<_, i64>(9)?.max(0) as u64,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn upsert_masque_combo_stat(
        &self,
        rec: &MasqueComboRecord,
        max_per_network: usize,
    ) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            r#"
            INSERT INTO masque_combo_stats (
                network_key, endpoint, sni, good_rx_count, best_rx_bytes, best_uptime_secs,
                penalty, last_reason, penalty_updated_unix, last_touched_unix
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ON CONFLICT(network_key, endpoint, sni) DO UPDATE SET
                good_rx_count = excluded.good_rx_count,
                best_rx_bytes = excluded.best_rx_bytes,
                best_uptime_secs = excluded.best_uptime_secs,
                penalty = excluded.penalty,
                last_reason = excluded.last_reason,
                penalty_updated_unix = excluded.penalty_updated_unix,
                last_touched_unix = excluded.last_touched_unix
            "#,
            params![
                rec.network_key,
                rec.endpoint,
                rec.sni,
                rec.good_rx_count as i64,
                rec.best_rx_bytes as i64,
                rec.best_uptime_secs as i64,
                rec.penalty as i64,
                rec.last_reason,
                rec.penalty_updated_unix as i64,
                rec.last_touched_unix as i64,
            ],
        )?;
        let _ = conn.execute(
            "DELETE FROM masque_combo_stats WHERE network_key = ?1 AND rowid NOT IN (\
             SELECT rowid FROM masque_combo_stats WHERE network_key = ?1 ORDER BY last_touched_unix DESC LIMIT ?2)",
            params![rec.network_key, max_per_network as i64],
        );
        Ok(())
    }
}

fn row_to_strategy(r: &rusqlite::Row) -> Result<DpiStrategy, rusqlite::Error> {
    Ok(DpiStrategy {
        id: r.get(0)?,
        name: r.get(1)?,
        is_preset: r.get::<_, i32>(2)? != 0,
        split_mode: r.get(3)?,
        fragment_size: r.get::<_, i32>(4)? as u8,
        disorder: r.get::<_, i32>(5)? != 0,
        fake_ttl: r.get::<_, i32>(6)? as u8,
        fake_repeats: r.get::<_, i32>(7)? as u8,
        frag_delay_ms: r.get::<_, i32>(8)? as u8,
        quic_drop: r.get::<_, i32>(9)? != 0,
        http_host_mod: r.get::<_, i32>(10)? != 0,
    })
}

fn table_has_column(conn: &Connection, table: &str, col: &str) -> Result<bool, rusqlite::Error> {
    let pragma = match table {
        "strategies" => "PRAGMA table_info(strategies)",
        "network_profiles" => "PRAGMA table_info(network_profiles)",
        "app_rules" => "PRAGMA table_info(app_rules)",
        _ => return Ok(false),
    };
    let mut stmt = conn.prepare(pragma)?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
    for name in rows {
        if name?.eq_ignore_ascii_case(col) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn migrate_app_rules_composite_pk(conn: &mut Connection) -> Result<(), rusqlite::Error> {
    let mut rule_type_is_pk = false;
    {
        let mut stmt = conn.prepare("PRAGMA table_info(app_rules)")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, i32>(5)?)))?;
        for row in rows {
            let (name, pk) = row?;
            if name.eq_ignore_ascii_case("rule_type") && pk > 0 {
                rule_type_is_pk = true;
            }
        }
    }
    if rule_type_is_pk {
        return Ok(());
    }

    let tx = conn.transaction()?;
    tx.execute_batch(
        r#"
        DROP TABLE IF EXISTS app_rules_v2;
        CREATE TABLE app_rules_v2 (
            package_name TEXT NOT NULL,
            app_label TEXT NOT NULL,
            rule_type TEXT NOT NULL,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (package_name, rule_type)
        );
        INSERT OR IGNORE INTO app_rules_v2 (package_name, app_label, rule_type, updated_at)
            SELECT package_name, app_label, rule_type, updated_at FROM app_rules;
        DROP TABLE app_rules;
        ALTER TABLE app_rules_v2 RENAME TO app_rules;
        "#,
    )?;
    tx.commit()?;
    Ok(())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_app_rules_composite_pk_allows_same_package_in_allow_and_disallow() {
        let db = Database::open_in_memory().expect("open_in_memory");
        db.upsert_app_rule("com.google.android.youtube", "YouTube", "disallow", true)
            .expect("insert disallow rule");
        db.replace_app_rules(
            "allow",
            &[
                ("com.google.android.youtube".to_string(), "YouTube".to_string()),
                ("com.discord".to_string(), "Discord".to_string()),
            ],
        )
        .expect("replace allow rules must not collide with disallow rules");

        let allow = db.list_app_rules(Some("allow")).expect("list allow");
        let disallow = db.list_app_rules(Some("disallow")).expect("list disallow");
        assert_eq!(allow.len(), 2);
        assert_eq!(disallow.len(), 1);
        assert_eq!(disallow[0].package_name, "com.google.android.youtube");
    }

    #[test]
    fn test_legacy_app_rules_table_migrates_to_composite_pk() {
        let tmp_dir = std::env::temp_dir().join("starkbypass_db_app_rules_mig_test");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).expect("mkdir");
        let db_path = tmp_dir.join("legacy.db");

        {
            let conn = Connection::open(&db_path).expect("create legacy db");
            conn.execute_batch(
                r#"
                CREATE TABLE app_rules (
                    package_name TEXT PRIMARY KEY,
                    app_label TEXT NOT NULL,
                    rule_type TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                INSERT INTO app_rules (package_name, app_label, rule_type, updated_at)
                VALUES ('com.google.android.youtube', 'YouTube', 'disallow', 1000);
                "#,
            )
            .expect("seed legacy app_rules");
        }

        let db = Database::open(&db_path).expect("open & migrate");
        db.replace_app_rules(
            "allow",
            &[("com.google.android.youtube".to_string(), "YouTube".to_string())],
        )
        .expect("replace allow after migration must succeed");

        assert_eq!(db.list_app_rules(Some("allow")).unwrap().len(), 1);
        assert_eq!(db.list_app_rules(Some("disallow")).unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_set_settings_batch_is_atomic_and_service_probes_are_capped() {
        let db = Database::open_in_memory().expect("open");
        db.set_settings_batch(&[("k1", "v1"), ("k2", "v2")])
            .expect("batch write");
        assert_eq!(db.get_setting("k1").unwrap().as_deref(), Some("v1"));
        assert_eq!(db.get_setting("k2").unwrap().as_deref(), Some("v2"));

        for i in 0..220u64 {
            db.record_service_probe(
                "wifi_test",
                &ServiceProbeRecord {
                    service_name: "YouTube".into(),
                    latency_ms: i,
                    ok: true,
                    strategy_id: "auto_balanced".into(),
                    checked_at: i,
                },
            )
            .expect("record probe");
        }
        let count: i64 = db
            .conn
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM service_probes", [], |r| r.get(0))
            .expect("count probes");
        assert_eq!(count, MAX_SERVICE_PROBES_ROWS);
    }
}
