use std::path::Path;

use hmac::{Hmac, Mac};
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::error::{Result, RiskGuardError};
use crate::models::{
    AdminConfig, AdminSession, AppRule, AuditEntry, GateMode, KeywordMatchType, KeywordRule,
    KeywordScope, ListType, PendingChange, PendingChangeStatus, Platform, QuotaRule, ScheduleMode,
    ScheduleRule, SiteMatchType, SiteRule, TargetType, TypingChallenge, TypingMode, UsageRecord,
};

type HmacSha256 = Hmac<Sha256>;

pub struct PolicyStore {
    conn: Connection,
    seal_key: Vec<u8>,
}

impl PolicyStore {
    pub fn open(path: impl AsRef<Path>, seal_key: Vec<u8>) -> Result<Self> {
        let conn = Connection::open(path)?;
        let store = Self { conn, seal_key };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory(seal_key: Vec<u8>) -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn, seal_key };
        store.init_schema()?;
        Ok(store)
    }

    pub fn seal_key(&self) -> &[u8] {
        &self.seal_key
    }

    fn init_schema(&self) -> Result<()> {
        self.conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS admin_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                pin_hash TEXT,
                gate_mode TEXT NOT NULL,
                cooldown_seconds INTEGER NOT NULL,
                confirmation_window_seconds INTEGER NOT NULL,
                admin_session_seconds INTEGER NOT NULL,
                typing_length INTEGER NOT NULL,
                typing_mode TEXT NOT NULL,
                typing_max_mistakes INTEGER NOT NULL,
                allow_immediate_tighten INTEGER NOT NULL,
                uninstall_locked INTEGER NOT NULL,
                strict_whitelist_mode INTEGER NOT NULL,
                adult_shield_enabled INTEGER NOT NULL,
                whitelist_overrides_adult INTEGER NOT NULL,
                safesearch_enabled INTEGER NOT NULL,
                doh_block_enabled INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS site_rules (
                id TEXT PRIMARY KEY,
                pattern TEXT NOT NULL,
                match_type TEXT NOT NULL,
                list_type TEXT NOT NULL,
                category TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS keyword_rules (
                id TEXT PRIMARY KEY,
                keyword TEXT NOT NULL,
                match_type TEXT NOT NULL,
                list_type TEXT NOT NULL,
                scope TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS app_rules (
                id TEXT PRIMARY KEY,
                platform TEXT NOT NULL,
                identifier TEXT NOT NULL,
                display_name TEXT NOT NULL,
                list_type TEXT NOT NULL,
                category TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS schedules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                days_mask INTEGER NOT NULL,
                start_minute INTEGER NOT NULL,
                end_minute INTEGER NOT NULL,
                mode TEXT NOT NULL,
                target_type TEXT NOT NULL,
                target_identifier TEXT NOT NULL,
                enabled INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS quotas (
                id TEXT PRIMARY KEY,
                target_type TEXT NOT NULL,
                target_identifier TEXT NOT NULL,
                daily_limit_seconds INTEGER NOT NULL,
                reset_hour INTEGER NOT NULL,
                enabled INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS usage_ledger (
                date_key TEXT NOT NULL,
                target_type TEXT NOT NULL,
                target_identifier TEXT NOT NULL,
                used_seconds INTEGER NOT NULL,
                last_monotonic_ms INTEGER NOT NULL,
                PRIMARY KEY (date_key, target_type, target_identifier)
            );

            CREATE TABLE IF NOT EXISTS pending_changes (
                id TEXT PRIMARY KEY,
                action_summary TEXT NOT NULL,
                requested_wall_ts INTEGER NOT NULL,
                requested_monotonic_ms INTEGER NOT NULL,
                accumulated_elapsed_seconds INTEGER NOT NULL,
                last_checked_wall_ts INTEGER NOT NULL,
                last_checked_monotonic_ms INTEGER NOT NULL,
                required_wait_seconds INTEGER NOT NULL,
                confirmation_window_seconds INTEGER NOT NULL,
                window_opened_wall_ts INTEGER,
                status TEXT NOT NULL,
                requires_typing_after_wait INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS typing_challenges (
                id TEXT PRIMARY KEY,
                nonce TEXT NOT NULL,
                expected_text TEXT NOT NULL,
                mode TEXT NOT NULL,
                max_mistakes INTEGER NOT NULL,
                issued_wall_ts INTEGER NOT NULL,
                expires_wall_ts INTEGER NOT NULL,
                verified INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS admin_sessions (
                token TEXT PRIMARY KEY,
                issued_wall_ts INTEGER NOT NULL,
                expires_wall_ts INTEGER NOT NULL,
                unlocked_via TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                category TEXT NOT NULL,
                action TEXT NOT NULL,
                details TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS policy_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            "#,
        )?;

        let exists: Option<i64> = self
            .conn
            .query_row("SELECT id FROM admin_config WHERE id = 1", [], |r| r.get(0))
            .optional()?;

        if exists.is_none() {
            let def = AdminConfig::default();
            self.conn.execute(
                r#"
                INSERT INTO admin_config (
                    id, pin_hash, gate_mode, cooldown_seconds, confirmation_window_seconds,
                    admin_session_seconds, typing_length, typing_mode, typing_max_mistakes,
                    allow_immediate_tighten, uninstall_locked, strict_whitelist_mode,
                    adult_shield_enabled, whitelist_overrides_adult, safesearch_enabled,
                    doh_block_enabled
                ) VALUES (1, NULL, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                "#,
                params![
                    def.gate_mode.as_str(),
                    def.cooldown_seconds as i64,
                    def.confirmation_window_seconds as i64,
                    def.admin_session_seconds as i64,
                    def.typing_length as i64,
                    def.typing_mode.as_str(),
                    def.typing_max_mistakes as i64,
                    def.allow_immediate_tighten as i64,
                    def.uninstall_locked as i64,
                    def.strict_whitelist_mode as i64,
                    def.adult_shield_enabled as i64,
                    def.whitelist_overrides_adult as i64,
                    def.safesearch_enabled as i64,
                    def.doh_block_enabled as i64,
                ],
            )?;
            self.update_policy_seal()?;
        }

        Ok(())
    }

    pub fn get_admin_config(&self) -> Result<(AdminConfig, Option<String>)> {
        self.conn
            .query_row(
                r#"
                SELECT pin_hash, gate_mode, cooldown_seconds, confirmation_window_seconds,
                       admin_session_seconds, typing_length, typing_mode, typing_max_mistakes,
                       allow_immediate_tighten, uninstall_locked, strict_whitelist_mode,
                       adult_shield_enabled, whitelist_overrides_adult, safesearch_enabled,
                       doh_block_enabled
                FROM admin_config WHERE id = 1
                "#,
                [],
                |row| {
                    let pin_hash: Option<String> = row.get(0)?;
                    let gate_mode_str: String = row.get(1)?;
                    let typing_mode_str: String = row.get(6)?;
                    Ok((
                        AdminConfig {
                            pin_configured: pin_hash.is_some(),
                            gate_mode: GateMode::parse(&gate_mode_str).unwrap_or(GateMode::Either),
                            cooldown_seconds: row.get::<_, i64>(2)? as u64,
                            confirmation_window_seconds: row.get::<_, i64>(3)? as u64,
                            admin_session_seconds: row.get::<_, i64>(4)? as u64,
                            typing_length: row.get::<_, i64>(5)? as usize,
                            typing_mode: TypingMode::parse(&typing_mode_str)
                                .unwrap_or(TypingMode::Prose),
                            typing_max_mistakes: row.get::<_, i64>(7)? as u32,
                            allow_immediate_tighten: row.get::<_, i64>(8)? != 0,
                            uninstall_locked: row.get::<_, i64>(9)? != 0,
                            strict_whitelist_mode: row.get::<_, i64>(10)? != 0,
                            adult_shield_enabled: row.get::<_, i64>(11)? != 0,
                            whitelist_overrides_adult: row.get::<_, i64>(12)? != 0,
                            safesearch_enabled: row.get::<_, i64>(13)? != 0,
                            doh_block_enabled: row.get::<_, i64>(14)? != 0,
                        },
                        pin_hash,
                    ))
                },
            )
            .map_err(Into::into)
    }

    pub fn set_pin_hash(&self, pin_hash: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE admin_config SET pin_hash = ?1 WHERE id = 1",
            params![pin_hash],
        )?;
        self.update_policy_seal()
    }

    pub fn save_admin_config(&self, cfg: &AdminConfig) -> Result<()> {
        self.conn.execute(
            r#"
            UPDATE admin_config SET
                gate_mode = ?1,
                cooldown_seconds = ?2,
                confirmation_window_seconds = ?3,
                admin_session_seconds = ?4,
                typing_length = ?5,
                typing_mode = ?6,
                typing_max_mistakes = ?7,
                allow_immediate_tighten = ?8,
                uninstall_locked = ?9,
                strict_whitelist_mode = ?10,
                adult_shield_enabled = ?11,
                whitelist_overrides_adult = ?12,
                safesearch_enabled = ?13,
                doh_block_enabled = ?14
            WHERE id = 1
            "#,
            params![
                cfg.gate_mode.as_str(),
                cfg.cooldown_seconds as i64,
                cfg.confirmation_window_seconds as i64,
                cfg.admin_session_seconds as i64,
                cfg.typing_length as i64,
                cfg.typing_mode.as_str(),
                cfg.typing_max_mistakes as i64,
                cfg.allow_immediate_tighten as i64,
                cfg.uninstall_locked as i64,
                cfg.strict_whitelist_mode as i64,
                cfg.adult_shield_enabled as i64,
                cfg.whitelist_overrides_adult as i64,
                cfg.safesearch_enabled as i64,
                cfg.doh_block_enabled as i64,
            ],
        )?;
        self.update_policy_seal()
    }

    // --- Site Rules ---

    pub fn upsert_site_rule(&self, rule: &SiteRule) -> Result<()> {
        self.conn.execute(
            r#"
            INSERT OR REPLACE INTO site_rules (id, pattern, match_type, list_type, category, enabled, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            "#,
            params![
                rule.id,
                rule.pattern.trim().to_ascii_lowercase(),
                rule.match_type.as_str(),
                rule.list_type.as_str(),
                rule.category,
                rule.enabled as i64,
                rule.created_at
            ],
        )?;
        self.update_policy_seal()
    }

    pub fn delete_site_rule(&self, id: &str) -> Result<bool> {
        let rows = self
            .conn
            .execute("DELETE FROM site_rules WHERE id = ?1", params![id])?;
        self.update_policy_seal()?;
        Ok(rows > 0)
    }

    pub fn list_site_rules(&self) -> Result<Vec<SiteRule>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, pattern, match_type, list_type, category, enabled, created_at FROM site_rules ORDER BY created_at DESC",
        )?;
        let iter = stmt.query_map([], |r| {
            let mt: String = r.get(2)?;
            let lt: String = r.get(3)?;
            Ok(SiteRule {
                id: r.get(0)?,
                pattern: r.get(1)?,
                match_type: SiteMatchType::parse(&mt).unwrap_or(SiteMatchType::Wildcard),
                list_type: ListType::parse(&lt).unwrap_or(ListType::Block),
                category: r.get(4)?,
                enabled: r.get::<_, i64>(5)? != 0,
                created_at: r.get(6)?,
            })
        })?;
        Ok(iter.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    // --- Keyword Rules ---

    pub fn upsert_keyword_rule(&self, rule: &KeywordRule) -> Result<()> {
        self.conn.execute(
            r#"
            INSERT OR REPLACE INTO keyword_rules (id, keyword, match_type, list_type, scope, enabled, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            "#,
            params![
                rule.id,
                rule.keyword.trim(),
                rule.match_type.as_str(),
                rule.list_type.as_str(),
                rule.scope.as_str(),
                rule.enabled as i64,
                rule.created_at
            ],
        )?;
        self.update_policy_seal()
    }

    pub fn delete_keyword_rule(&self, id: &str) -> Result<bool> {
        let rows = self
            .conn
            .execute("DELETE FROM keyword_rules WHERE id = ?1", params![id])?;
        self.update_policy_seal()?;
        Ok(rows > 0)
    }

    pub fn list_keyword_rules(&self) -> Result<Vec<KeywordRule>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, keyword, match_type, list_type, scope, enabled, created_at FROM keyword_rules ORDER BY created_at DESC",
        )?;
        let iter = stmt.query_map([], |r| {
            let mt: String = r.get(2)?;
            let lt: String = r.get(3)?;
            let sc: String = r.get(4)?;
            Ok(KeywordRule {
                id: r.get(0)?,
                keyword: r.get(1)?,
                match_type: KeywordMatchType::parse(&mt).unwrap_or(KeywordMatchType::Word),
                list_type: ListType::parse(&lt).unwrap_or(ListType::Block),
                scope: KeywordScope::parse(&sc).unwrap_or(KeywordScope::All),
                enabled: r.get::<_, i64>(5)? != 0,
                created_at: r.get(6)?,
            })
        })?;
        Ok(iter.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    // --- App Rules ---

    pub fn upsert_app_rule(&self, rule: &AppRule) -> Result<()> {
        self.conn.execute(
            r#"
            INSERT OR REPLACE INTO app_rules (id, platform, identifier, display_name, list_type, category, enabled, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            "#,
            params![
                rule.id,
                rule.platform.as_str(),
                rule.identifier.trim().to_ascii_lowercase(),
                rule.display_name,
                rule.list_type.as_str(),
                rule.category,
                rule.enabled as i64,
                rule.created_at
            ],
        )?;
        self.update_policy_seal()
    }

    pub fn delete_app_rule(&self, id: &str) -> Result<bool> {
        let rows = self
            .conn
            .execute("DELETE FROM app_rules WHERE id = ?1", params![id])?;
        self.update_policy_seal()?;
        Ok(rows > 0)
    }

    pub fn list_app_rules(&self) -> Result<Vec<AppRule>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, platform, identifier, display_name, list_type, category, enabled, created_at FROM app_rules ORDER BY created_at DESC",
        )?;
        let iter = stmt.query_map([], |r| {
            let pl: String = r.get(1)?;
            let lt: String = r.get(4)?;
            Ok(AppRule {
                id: r.get(0)?,
                platform: Platform::parse(&pl).unwrap_or(Platform::All),
                identifier: r.get(2)?,
                display_name: r.get(3)?,
                list_type: ListType::parse(&lt).unwrap_or(ListType::Block),
                category: r.get(5)?,
                enabled: r.get::<_, i64>(6)? != 0,
                created_at: r.get(7)?,
            })
        })?;
        Ok(iter.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    // --- Schedules ---

    pub fn upsert_schedule(&self, rule: &ScheduleRule) -> Result<()> {
        self.conn.execute(
            r#"
            INSERT OR REPLACE INTO schedules
                (id, name, days_mask, start_minute, end_minute, mode, target_type, target_identifier, enabled)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            "#,
            params![
                rule.id,
                rule.name,
                rule.days_mask as i64,
                rule.start_minute as i64,
                rule.end_minute as i64,
                rule.mode.as_str(),
                rule.target_type.as_str(),
                rule.target_identifier.trim().to_ascii_lowercase(),
                rule.enabled as i64,
            ],
        )?;
        self.update_policy_seal()
    }

    pub fn delete_schedule(&self, id: &str) -> Result<bool> {
        let rows = self
            .conn
            .execute("DELETE FROM schedules WHERE id = ?1", params![id])?;
        self.update_policy_seal()?;
        Ok(rows > 0)
    }

    pub fn list_schedules(&self) -> Result<Vec<ScheduleRule>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, days_mask, start_minute, end_minute, mode, target_type, target_identifier, enabled FROM schedules",
        )?;
        let iter = stmt.query_map([], |r| {
            let mode: String = r.get(5)?;
            let tt: String = r.get(6)?;
            Ok(ScheduleRule {
                id: r.get(0)?,
                name: r.get(1)?,
                days_mask: r.get::<_, i64>(2)? as u8,
                start_minute: r.get::<_, i64>(3)? as u16,
                end_minute: r.get::<_, i64>(4)? as u16,
                mode: ScheduleMode::parse(&mode).unwrap_or(ScheduleMode::BlockDuring),
                target_type: TargetType::parse(&tt).unwrap_or(TargetType::App),
                target_identifier: r.get(7)?,
                enabled: r.get::<_, i64>(8)? != 0,
            })
        })?;
        Ok(iter.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    // --- Quotas & Usage ---

    pub fn upsert_quota(&self, rule: &QuotaRule) -> Result<()> {
        self.conn.execute(
            r#"
            INSERT OR REPLACE INTO quotas (id, target_type, target_identifier, daily_limit_seconds, reset_hour, enabled)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            "#,
            params![
                rule.id,
                rule.target_type.as_str(),
                rule.target_identifier.trim().to_ascii_lowercase(),
                rule.daily_limit_seconds as i64,
                rule.reset_hour as i64,
                rule.enabled as i64,
            ],
        )?;
        self.update_policy_seal()
    }

    pub fn delete_quota(&self, id: &str) -> Result<bool> {
        let rows = self
            .conn
            .execute("DELETE FROM quotas WHERE id = ?1", params![id])?;
        self.update_policy_seal()?;
        Ok(rows > 0)
    }

    pub fn list_quotas(&self) -> Result<Vec<QuotaRule>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, target_type, target_identifier, daily_limit_seconds, reset_hour, enabled FROM quotas",
        )?;
        let iter = stmt.query_map([], |r| {
            let tt: String = r.get(1)?;
            Ok(QuotaRule {
                id: r.get(0)?,
                target_type: TargetType::parse(&tt).unwrap_or(TargetType::App),
                target_identifier: r.get(2)?,
                daily_limit_seconds: r.get::<_, i64>(3)? as u64,
                reset_hour: r.get::<_, i64>(4)? as u8,
                enabled: r.get::<_, i64>(5)? != 0,
            })
        })?;
        Ok(iter.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn add_usage_seconds(
        &self,
        date_key: &str,
        target_type: TargetType,
        target_identifier: &str,
        delta_seconds: u64,
        monotonic_ms: u64,
    ) -> Result<u64> {
        let norm = target_identifier.trim().to_ascii_lowercase();
        let current: Option<i64> = self
            .conn
            .query_row(
                "SELECT used_seconds FROM usage_ledger WHERE date_key = ?1 AND target_type = ?2 AND target_identifier = ?3",
                params![date_key, target_type.as_str(), norm],
                |r| r.get(0),
            )
            .optional()?;
        let next = (current.unwrap_or(0) as u64).saturating_add(delta_seconds);
        self.conn.execute(
            r#"
            INSERT OR REPLACE INTO usage_ledger (date_key, target_type, target_identifier, used_seconds, last_monotonic_ms)
            VALUES (?1, ?2, ?3, ?4, ?5)
            "#,
            params![date_key, target_type.as_str(), norm, next as i64, monotonic_ms as i64],
        )?;
        Ok(next)
    }

    pub fn list_usage_for_date(&self, date_key: &str) -> Result<Vec<UsageRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT date_key, target_type, target_identifier, used_seconds, last_monotonic_ms FROM usage_ledger WHERE date_key = ?1",
        )?;
        let iter = stmt.query_map(params![date_key], |r| {
            let tt: String = r.get(1)?;
            Ok(UsageRecord {
                date_key: r.get(0)?,
                target_type: TargetType::parse(&tt).unwrap_or(TargetType::App),
                target_identifier: r.get(2)?,
                used_seconds: r.get::<_, i64>(3)? as u64,
                last_monotonic_ms: r.get::<_, i64>(4)? as u64,
            })
        })?;
        Ok(iter.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    // --- Pending Changes (24h Cooldown) ---

    pub fn upsert_pending_change(&self, pending: &PendingChange) -> Result<()> {
        self.conn.execute(
            r#"
            INSERT OR REPLACE INTO pending_changes (
                id, action_summary, requested_wall_ts, requested_monotonic_ms,
                accumulated_elapsed_seconds, last_checked_wall_ts, last_checked_monotonic_ms,
                required_wait_seconds, confirmation_window_seconds, window_opened_wall_ts,
                status, requires_typing_after_wait
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            "#,
            params![
                pending.id,
                pending.action_summary,
                pending.requested_wall_ts,
                pending.requested_monotonic_ms as i64,
                pending.accumulated_elapsed_seconds as i64,
                pending.last_checked_wall_ts,
                pending.last_checked_monotonic_ms as i64,
                pending.required_wait_seconds as i64,
                pending.confirmation_window_seconds as i64,
                pending.window_opened_wall_ts,
                pending.status.as_str(),
                pending.requires_typing_after_wait as i64,
            ],
        )?;
        Ok(())
    }

    pub fn get_pending_change(&self, id: &str) -> Result<Option<PendingChange>> {
        self.conn
            .query_row(
                r#"
                SELECT id, action_summary, requested_wall_ts, requested_monotonic_ms,
                       accumulated_elapsed_seconds, last_checked_wall_ts, last_checked_monotonic_ms,
                       required_wait_seconds, confirmation_window_seconds, window_opened_wall_ts,
                       status, requires_typing_after_wait
                FROM pending_changes WHERE id = ?1
                "#,
                params![id],
                |r| {
                    let st: String = r.get(10)?;
                    Ok(PendingChange {
                        id: r.get(0)?,
                        action_summary: r.get(1)?,
                        requested_wall_ts: r.get(2)?,
                        requested_monotonic_ms: r.get::<_, i64>(3)? as u64,
                        accumulated_elapsed_seconds: r.get::<_, i64>(4)? as u64,
                        last_checked_wall_ts: r.get(5)?,
                        last_checked_monotonic_ms: r.get::<_, i64>(6)? as u64,
                        required_wait_seconds: r.get::<_, i64>(7)? as u64,
                        confirmation_window_seconds: r.get::<_, i64>(8)? as u64,
                        window_opened_wall_ts: r.get(9)?,
                        status: PendingChangeStatus::parse(&st)
                            .unwrap_or(PendingChangeStatus::Waiting),
                        requires_typing_after_wait: r.get::<_, i64>(11)? != 0,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn list_pending_changes(&self) -> Result<Vec<PendingChange>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT id, action_summary, requested_wall_ts, requested_monotonic_ms,
                   accumulated_elapsed_seconds, last_checked_wall_ts, last_checked_monotonic_ms,
                   required_wait_seconds, confirmation_window_seconds, window_opened_wall_ts,
                   status, requires_typing_after_wait
            FROM pending_changes ORDER BY requested_wall_ts DESC LIMIT 50
            "#,
        )?;
        let iter = stmt.query_map([], |r| {
            let st: String = r.get(10)?;
            Ok(PendingChange {
                id: r.get(0)?,
                action_summary: r.get(1)?,
                requested_wall_ts: r.get(2)?,
                requested_monotonic_ms: r.get::<_, i64>(3)? as u64,
                accumulated_elapsed_seconds: r.get::<_, i64>(4)? as u64,
                last_checked_wall_ts: r.get(5)?,
                last_checked_monotonic_ms: r.get::<_, i64>(6)? as u64,
                required_wait_seconds: r.get::<_, i64>(7)? as u64,
                confirmation_window_seconds: r.get::<_, i64>(8)? as u64,
                window_opened_wall_ts: r.get(9)?,
                status: PendingChangeStatus::parse(&st).unwrap_or(PendingChangeStatus::Waiting),
                requires_typing_after_wait: r.get::<_, i64>(11)? != 0,
            })
        })?;
        Ok(iter.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    // --- Typing Challenges ---

    pub fn save_typing_challenge(&self, ch: &TypingChallenge) -> Result<()> {
        self.conn.execute(
            r#"
            INSERT OR REPLACE INTO typing_challenges
                (id, nonce, expected_text, mode, max_mistakes, issued_wall_ts, expires_wall_ts, verified)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            "#,
            params![
                ch.id,
                ch.nonce,
                ch.expected_text,
                ch.mode.as_str(),
                ch.max_mistakes as i64,
                ch.issued_wall_ts,
                ch.expires_wall_ts,
                ch.verified as i64,
            ],
        )?;
        Ok(())
    }

    pub fn get_typing_challenge(&self, id: &str) -> Result<Option<TypingChallenge>> {
        self.conn
            .query_row(
                "SELECT id, nonce, expected_text, mode, max_mistakes, issued_wall_ts, expires_wall_ts, verified FROM typing_challenges WHERE id = ?1",
                params![id],
                |r| {
                    let mode: String = r.get(3)?;
                    Ok(TypingChallenge {
                        id: r.get(0)?,
                        nonce: r.get(1)?,
                        expected_text: r.get(2)?,
                        mode: TypingMode::parse(&mode).unwrap_or(TypingMode::Prose),
                        max_mistakes: r.get::<_, i64>(4)? as u32,
                        issued_wall_ts: r.get(5)?,
                        expires_wall_ts: r.get(6)?,
                        verified: r.get::<_, i64>(7)? != 0,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn mark_typing_challenge_verified(&self, id: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE typing_challenges SET verified = 1 WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    // --- Admin Sessions ---

    pub fn save_admin_session(&self, session: &AdminSession) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO admin_sessions (token, issued_wall_ts, expires_wall_ts, unlocked_via) VALUES (?1, ?2, ?3, ?4)",
            params![
                session.token,
                session.issued_wall_ts,
                session.expires_wall_ts,
                session.unlocked_via
            ],
        )?;
        Ok(())
    }

    pub fn get_admin_session(&self, token: &str) -> Result<Option<AdminSession>> {
        self.conn
            .query_row(
                "SELECT token, issued_wall_ts, expires_wall_ts, unlocked_via FROM admin_sessions WHERE token = ?1",
                params![token],
                |r| {
                    Ok(AdminSession {
                        token: r.get(0)?,
                        issued_wall_ts: r.get(1)?,
                        expires_wall_ts: r.get(2)?,
                        unlocked_via: r.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn revoke_admin_session(&self, token: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM admin_sessions WHERE token = ?1",
            params![token],
        )?;
        Ok(())
    }

    // --- Hash-Chained Audit Log ---

    pub fn append_audit(
        &self,
        timestamp: i64,
        category: &str,
        action: &str,
        details: &str,
    ) -> Result<AuditEntry> {
        let prev_hash: String = self
            .conn
            .query_row(
                "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "GENESIS".to_string());

        let mut hasher = Sha256::new();
        hasher.update(prev_hash.as_bytes());
        hasher.update(b"|");
        hasher.update(timestamp.to_string().as_bytes());
        hasher.update(b"|");
        hasher.update(category.as_bytes());
        hasher.update(b"|");
        hasher.update(action.as_bytes());
        hasher.update(b"|");
        hasher.update(details.as_bytes());
        let entry_hash = hex::encode(hasher.finalize());

        self.conn.execute(
            "INSERT INTO audit_log (timestamp, category, action, details, prev_hash, entry_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![timestamp, category, action, details, prev_hash, entry_hash],
        )?;
        let id = self.conn.last_insert_rowid();

        Ok(AuditEntry {
            id,
            timestamp,
            category: category.to_string(),
            action: action.to_string(),
            details: details.to_string(),
            prev_hash,
            entry_hash,
        })
    }

    pub fn list_audit_entries(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp, category, action, details, prev_hash, entry_hash FROM audit_log ORDER BY id DESC LIMIT ?1",
        )?;
        let iter = stmt.query_map(params![limit as i64], |r| {
            Ok(AuditEntry {
                id: r.get(0)?,
                timestamp: r.get(1)?,
                category: r.get(2)?,
                action: r.get(3)?,
                details: r.get(4)?,
                prev_hash: r.get(5)?,
                entry_hash: r.get(6)?,
            })
        })?;
        Ok(iter.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn verify_audit_chain(&self) -> Result<bool> {
        let mut stmt = self.conn.prepare(
            "SELECT timestamp, category, action, details, prev_hash, entry_hash FROM audit_log ORDER BY id ASC",
        )?;
        let mut expected_prev = "GENESIS".to_string();
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        })?;
        for row in rows {
            let (ts, cat, act, det, prev, hash) = row?;
            if prev != expected_prev {
                return Ok(false);
            }
            let mut hasher = Sha256::new();
            hasher.update(prev.as_bytes());
            hasher.update(b"|");
            hasher.update(ts.to_string().as_bytes());
            hasher.update(b"|");
            hasher.update(cat.as_bytes());
            hasher.update(b"|");
            hasher.update(act.as_bytes());
            hasher.update(b"|");
            hasher.update(det.as_bytes());
            if hex::encode(hasher.finalize()) != hash {
                return Ok(false);
            }
            expected_prev = hash;
        }
        Ok(true)
    }

    // --- HMAC-SHA256 Policy Sealing ---

    fn compute_policy_hmac(&self) -> Result<String> {
        let (cfg, pin_hash) = self.get_admin_config()?;
        let sites = self.list_site_rules()?;
        let keywords = self.list_keyword_rules()?;
        let apps = self.list_app_rules()?;
        let schedules = self.list_schedules()?;
        let quotas = self.list_quotas()?;

        let snapshot = serde_json::json!({
            "cfg": cfg,
            "pin_hash": pin_hash,
            "sites": sites,
            "keywords": keywords,
            "apps": apps,
            "schedules": schedules,
            "quotas": quotas,
        });
        let payload = serde_json::to_vec(&snapshot)?;

        let mut mac = HmacSha256::new_from_slice(&self.seal_key)
            .map_err(|e| RiskGuardError::Crypto(e.to_string()))?;
        mac.update(&payload);
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    pub fn update_policy_seal(&self) -> Result<()> {
        let seal = self.compute_policy_hmac()?;
        self.conn.execute(
            "INSERT OR REPLACE INTO policy_meta (key, value) VALUES ('policy_hmac', ?1)",
            params![seal],
        )?;
        Ok(())
    }

    pub fn verify_policy_seal(&self) -> Result<()> {
        let stored: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM policy_meta WHERE key = 'policy_hmac'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let computed = self.compute_policy_hmac()?;
        if stored.as_deref() != Some(computed.as_str()) {
            return Err(RiskGuardError::PolicyIntegrityFailed);
        }
        Ok(())
    }
}
