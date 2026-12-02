pub mod admin_gate;
pub mod blocklist;
pub mod error;
pub mod matcher;
pub mod models;
pub mod store;
pub mod time_control;

use std::path::Path;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::admin_gate::{
    create_pending_change, generate_typing_challenge, hash_pin, issue_admin_session,
    issue_uninstall_token, refresh_pending_change, verify_pin, verify_typing_submission,
    verify_uninstall_token,
};
use crate::blocklist::BundledLists;
use crate::error::{Result, RiskGuardError};
use crate::matcher::{evaluate_app, evaluate_keywords, evaluate_site};
use crate::models::{
    AdminConfig, AdminSession, AppRule, AuditEntry, ChangeStrength, EvaluationDecision, GateMode,
    KeywordMatchType, KeywordRule, KeywordScope, ListType, PendingChange, PendingChangeStatus,
    Platform, QuotaRule, ScheduleRule, SiteMatchType, SiteRule, TargetType, TypingChallenge,
    TypingSubmission, UninstallToken, UsageRecord,
};
use crate::store::PolicyStore;
use crate::time_control::{evaluate_quota, evaluate_schedules, quota_date_key, QuotaStatus};

/// Unified facade for RiskGuard's policy evaluation, time controls, and Admin Mode gates.
pub struct RiskGuardEngine {
    store: PolicyStore,
    bundled: BundledLists,
}

impl RiskGuardEngine {
    pub fn open(db_path: impl AsRef<Path>, seal_key: Vec<u8>) -> Result<Self> {
        let store = PolicyStore::open(db_path, seal_key)?;
        let bundled = BundledLists::load_default();
        Ok(Self { store, bundled })
    }

    pub fn open_in_memory(seal_key: Vec<u8>) -> Result<Self> {
        let store = PolicyStore::open_in_memory(seal_key)?;
        let bundled = BundledLists::load_default();
        Ok(Self { store, bundled })
    }

    pub fn bundled_lists(&self) -> &BundledLists {
        &self.bundled
    }

    pub fn verify_integrity(&self) -> Result<bool> {
        self.store.verify_policy_seal()?;
        self.store.verify_audit_chain()
    }

    // =========================================================================
    // Configuration & Admin Mode Authentication
    // =========================================================================

    pub fn get_config(&self) -> Result<AdminConfig> {
        Ok(self.store.get_admin_config()?.0)
    }

    /// Sets the initial Admin PIN (allowed without session if none configured yet).
    /// Changing an existing PIN requires a valid Admin Session.
    pub fn set_admin_pin(
        &self,
        new_pin: &str,
        admin_session_token: Option<&str>,
        now_wall_ts: i64,
    ) -> Result<()> {
        let (cfg, _) = self.store.get_admin_config()?;
        if cfg.pin_configured {
            self.require_admin_session(admin_session_token, now_wall_ts)?;
        }
        let hashed = hash_pin(new_pin)?;
        self.store.set_pin_hash(&hashed)?;
        self.store.append_audit(
            now_wall_ts,
            "admin",
            "pin_updated",
            "Admin PIN configured/updated",
        )?;
        Ok(())
    }

    pub fn verify_admin_pin(&self, pin: &str) -> Result<()> {
        let (_, pin_hash) = self.store.get_admin_config()?;
        let hash = pin_hash.ok_or(RiskGuardError::AdminNotConfigured)?;
        verify_pin(pin, &hash)
    }

    /// Starts a 24-hour (or configured cooldown) wait request after verifying the Admin PIN.
    pub fn start_cooldown_unlock(
        &self,
        pin: &str,
        action_summary: &str,
        now_wall_ts: i64,
        now_monotonic_ms: u64,
    ) -> Result<PendingChange> {
        self.verify_admin_pin(pin)?;
        let cfg = self.get_config()?;
        let pending =
            create_pending_change(action_summary, &cfg, now_wall_ts, now_monotonic_ms)?;
        self.store.upsert_pending_change(&pending)?;
        self.store.append_audit(
            now_wall_ts,
            "admin_gate",
            "cooldown_started",
            &format!(
                "id={} wait={}s summary={}",
                pending.id, pending.required_wait_seconds, pending.action_summary
            ),
        )?;
        Ok(pending)
    }

    /// Refreshes a pending cooldown change using anti-tamper monotonic time.
    pub fn refresh_cooldown(
        &self,
        pending_id: &str,
        now_wall_ts: i64,
        now_monotonic_ms: u64,
    ) -> Result<PendingChange> {
        let mut pending = self
            .store
            .get_pending_change(pending_id)?
            .ok_or_else(|| RiskGuardError::PendingChangeNotFound(pending_id.to_string()))?;

        match refresh_pending_change(&mut pending, now_wall_ts, now_monotonic_ms) {
            Ok(()) => {
                self.store.upsert_pending_change(&pending)?;
                Ok(pending)
            }
            Err(e @ RiskGuardError::ClockTamperDetected(_)) => {
                let _ = self.store.append_audit(
                    now_wall_ts,
                    "tamper",
                    "clock_tamper_detected",
                    &e.to_string(),
                );
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    /// Cancels a pending 24-hour cooldown request at any time (strengthening action).
    pub fn cancel_pending_change(&self, pending_id: &str, now_wall_ts: i64) -> Result<PendingChange> {
        let mut pending = self
            .store
            .get_pending_change(pending_id)?
            .ok_or_else(|| RiskGuardError::PendingChangeNotFound(pending_id.to_string()))?;
        pending.status = PendingChangeStatus::Cancelled;
        self.store.upsert_pending_change(&pending)?;
        self.store.append_audit(
            now_wall_ts,
            "admin_gate",
            "cooldown_cancelled",
            &format!("id={}", pending.id),
        )?;
        Ok(pending)
    }

    /// Claims an unlocked `AdminSession` once a pending cooldown enters `WindowOpen`.
    /// If `GateMode::Both` is enabled, `verified_typing_challenge_id` must also be supplied.
    pub fn claim_cooldown_session(
        &self,
        pin: &str,
        pending_id: &str,
        verified_typing_challenge_id: Option<&str>,
        now_wall_ts: i64,
        now_monotonic_ms: u64,
    ) -> Result<AdminSession> {
        self.verify_admin_pin(pin)?;
        let mut pending = self.refresh_cooldown(pending_id, now_wall_ts, now_monotonic_ms)?;

        match pending.status {
            PendingChangeStatus::Waiting => {
                return Err(RiskGuardError::CooldownNotElapsed {
                    remaining_seconds: pending.remaining_seconds() as i64,
                });
            }
            PendingChangeStatus::Expired => {
                return Err(RiskGuardError::ConfirmationWindowExpired);
            }
            PendingChangeStatus::Cancelled | PendingChangeStatus::Applied => {
                return Err(RiskGuardError::GateViolation(format!(
                    "Pending request is already {:?}",
                    pending.status
                )));
            }
            PendingChangeStatus::WindowOpen => {}
        }

        if pending.requires_typing_after_wait {
            let cid = verified_typing_challenge_id.ok_or_else(|| {
                RiskGuardError::GateViolation(
                    "Gate policy requires completing Long-Text Typing after 24h wait".to_string(),
                )
            })?;
            let ch = self
                .store
                .get_typing_challenge(cid)?
                .ok_or(RiskGuardError::TypingChallengeInvalid)?;
            if !ch.verified {
                return Err(RiskGuardError::GateViolation(
                    "Typing challenge has not been verified".to_string(),
                ));
            }
        }

        pending.status = PendingChangeStatus::Applied;
        self.store.upsert_pending_change(&pending)?;

        let cfg = self.get_config()?;
        let via = if pending.requires_typing_after_wait {
            "cooldown_and_typing"
        } else {
            "cooldown_24h"
        };
        let session = issue_admin_session(&cfg, now_wall_ts, via);
        self.store.save_admin_session(&session)?;
        self.store.append_audit(
            now_wall_ts,
            "admin_gate",
            "session_unlocked",
            &format!("via={via} pending_id={}", pending.id),
        )?;
        Ok(session)
    }

    pub fn list_pending_changes(&self) -> Result<Vec<PendingChange>> {
        self.store.list_pending_changes()
    }

    /// Generates a new anti-cheat Long-Text Typing Challenge after PIN verification.
    pub fn start_typing_challenge(&self, pin: &str, now_wall_ts: i64) -> Result<TypingChallenge> {
        self.verify_admin_pin(pin)?;
        let cfg = self.get_config()?;
        if cfg.gate_mode == GateMode::WaitOnly {
            return Err(RiskGuardError::GateViolation(
                "Current policy requires 24-Hour Wait (typing challenge disabled)".to_string(),
            ));
        }
        let challenge = generate_typing_challenge(
            cfg.typing_length,
            cfg.typing_mode,
            cfg.typing_max_mistakes,
            now_wall_ts,
        );
        self.store.save_typing_challenge(&challenge)?;
        self.store.append_audit(
            now_wall_ts,
            "admin_gate",
            "typing_challenge_started",
            &format!("id={} chars={}", challenge.id, challenge.expected_text.len()),
        )?;
        Ok(challenge)
    }

    /// Verifies a Long-Text Typing Challenge submission.
    /// In `Either` or `TypingOnly` modes, returns an unlocked `AdminSession`.
    /// In `Both` mode, marks the challenge verified so it can be combined with an open 24h cooldown window.
    pub fn submit_typing_challenge(
        &self,
        submission: &TypingSubmission,
        now_wall_ts: i64,
    ) -> Result<Option<AdminSession>> {
        let challenge = self
            .store
            .get_typing_challenge(&submission.challenge_id)?
            .ok_or(RiskGuardError::TypingChallengeInvalid)?;

        if let Err(e) = verify_typing_submission(&challenge, submission, now_wall_ts) {
            let _ = self.store.append_audit(
                now_wall_ts,
                "admin_gate",
                "typing_challenge_failed",
                &format!("id={} reason={e}", challenge.id),
            );
            return Err(e);
        }

        self.store.mark_typing_challenge_verified(&challenge.id)?;
        let cfg = self.get_config()?;

        if cfg.gate_mode == GateMode::Both {
            self.store.append_audit(
                now_wall_ts,
                "admin_gate",
                "typing_challenge_verified_awaiting_wait",
                &format!("id={}", challenge.id),
            )?;
            return Ok(None);
        }

        let session = issue_admin_session(&cfg, now_wall_ts, "long_text_typing");
        self.store.save_admin_session(&session)?;
        self.store.append_audit(
            now_wall_ts,
            "admin_gate",
            "session_unlocked",
            &format!("via=long_text_typing challenge_id={}", challenge.id),
        )?;
        Ok(Some(session))
    }

    pub fn require_admin_session(
        &self,
        session_token: Option<&str>,
        now_wall_ts: i64,
    ) -> Result<AdminSession> {
        let token = session_token.ok_or(RiskGuardError::AdminSessionRequired)?;
        let session = self
            .store
            .get_admin_session(token)?
            .ok_or(RiskGuardError::InvalidAdminSession)?;
        if now_wall_ts > session.expires_wall_ts {
            let _ = self.store.revoke_admin_session(token);
            return Err(RiskGuardError::InvalidAdminSession);
        }
        Ok(session)
    }

    pub fn lock_admin_session(&self, token: &str, now_wall_ts: i64) -> Result<()> {
        self.store.revoke_admin_session(token)?;
        self.store.append_audit(
            now_wall_ts,
            "admin_gate",
            "session_locked",
            "Admin session manually locked",
        )?;
        Ok(())
    }

    /// Updates AdminConfig. Any change that weakens protection requires an active Admin Session.
    pub fn update_admin_config(
        &self,
        next: AdminConfig,
        admin_session_token: Option<&str>,
        now_wall_ts: i64,
    ) -> Result<()> {
        let current = self.get_config()?;
        let strength = classify_config_change(&current, &next);
        self.enforce_change_permission(strength, &current, admin_session_token, now_wall_ts)?;

        self.store.save_admin_config(&next)?;
        self.store.append_audit(
            now_wall_ts,
            "admin",
            "config_updated",
            &format!(
                "gate={:?} cooldown={}s typing_len={} adult={} strict_whitelist={} uninstall_locked={}",
                next.gate_mode,
                next.cooldown_seconds,
                next.typing_length,
                next.adult_shield_enabled,
                next.strict_whitelist_mode,
                next.uninstall_locked
            ),
        )?;
        Ok(())
    }

    /// Issues a signed short-lived Uninstall Token (always requires an unlocked Admin Session).
    pub fn issue_uninstall_token(
        &self,
        admin_session_token: Option<&str>,
        now_wall_ts: i64,
    ) -> Result<UninstallToken> {
        self.require_admin_session(admin_session_token, now_wall_ts)?;
        let token = issue_uninstall_token(self.store.seal_key(), now_wall_ts)?;
        self.store.append_audit(
            now_wall_ts,
            "uninstall",
            "uninstall_token_issued",
            &format!("expires={}", token.expires_wall_ts),
        )?;
        Ok(token)
    }

    pub fn verify_uninstall_token(&self, token: &UninstallToken, now_wall_ts: i64) -> Result<()> {
        verify_uninstall_token(self.store.seal_key(), token, now_wall_ts)
    }

    fn enforce_change_permission(
        &self,
        strength: ChangeStrength,
        cfg: &AdminConfig,
        admin_session_token: Option<&str>,
        now_wall_ts: i64,
    ) -> Result<()> {
        if strength == ChangeStrength::Tightening && cfg.allow_immediate_tighten {
            return Ok(());
        }
        // First-time onboarding before PIN is configured allows initial setup.
        if !cfg.pin_configured {
            return Ok(());
        }
        self.require_admin_session(admin_session_token, now_wall_ts)?;
        Ok(())
    }

    // =========================================================================
    // Blocklist & Whitelist Management (Sites, Keywords, Apps)
    // =========================================================================

    pub fn add_site_rule(
        &self,
        pattern: &str,
        match_type: SiteMatchType,
        list_type: ListType,
        category: &str,
        admin_session_token: Option<&str>,
        now_wall_ts: i64,
    ) -> Result<SiteRule> {
        let cfg = self.get_config()?;
        let strength = match list_type {
            ListType::Block => ChangeStrength::Tightening,
            ListType::Whitelist => ChangeStrength::Weakening,
        };
        self.enforce_change_permission(strength, &cfg, admin_session_token, now_wall_ts)?;

        let rule = SiteRule {
            id: Uuid::new_v4().to_string(),
            pattern: pattern.trim().to_ascii_lowercase(),
            match_type,
            list_type,
            category: category.to_string(),
            enabled: true,
            created_at: now_wall_ts,
        };
        self.store.upsert_site_rule(&rule)?;
        self.store.append_audit(
            now_wall_ts,
            "policy",
            "site_rule_added",
            &format!("{:?} {:?} {}", rule.list_type, rule.match_type, rule.pattern),
        )?;
        Ok(rule)
    }

    pub fn remove_site_rule(
        &self,
        id: &str,
        admin_session_token: Option<&str>,
        now_wall_ts: i64,
    ) -> Result<bool> {
        let cfg = self.get_config()?;
        let existing = self
            .store
            .list_site_rules()?
            .into_iter()
            .find(|r| r.id == id);
        let strength = match existing.as_ref().map(|r| r.list_type) {
            Some(ListType::Whitelist) => ChangeStrength::Tightening,
            _ => ChangeStrength::Weakening,
        };
        self.enforce_change_permission(strength, &cfg, admin_session_token, now_wall_ts)?;
        let removed = self.store.delete_site_rule(id)?;
        if removed {
            self.store
                .append_audit(now_wall_ts, "policy", "site_rule_removed", id)?;
        }
        Ok(removed)
    }

    pub fn list_site_rules(&self) -> Result<Vec<SiteRule>> {
        self.store.list_site_rules()
    }

    pub fn add_keyword_rule(
        &self,
        keyword: &str,
        match_type: KeywordMatchType,
        list_type: ListType,
        scope: KeywordScope,
        admin_session_token: Option<&str>,
        now_wall_ts: i64,
    ) -> Result<KeywordRule> {
        let cfg = self.get_config()?;
        let strength = match list_type {
            ListType::Block => ChangeStrength::Tightening,
            ListType::Whitelist => ChangeStrength::Weakening,
        };
        self.enforce_change_permission(strength, &cfg, admin_session_token, now_wall_ts)?;

        let rule = KeywordRule {
            id: Uuid::new_v4().to_string(),
            keyword: keyword.trim().to_string(),
            match_type,
            list_type,
            scope,
            enabled: true,
            created_at: now_wall_ts,
        };
        self.store.upsert_keyword_rule(&rule)?;
        self.store.append_audit(
            now_wall_ts,
            "policy",
            "keyword_rule_added",
            &format!("{:?} {:?}", rule.list_type, rule.keyword),
        )?;
        Ok(rule)
    }

    pub fn remove_keyword_rule(
        &self,
        id: &str,
        admin_session_token: Option<&str>,
        now_wall_ts: i64,
    ) -> Result<bool> {
        let cfg = self.get_config()?;
        let existing = self
            .store
            .list_keyword_rules()?
            .into_iter()
            .find(|r| r.id == id);
        let strength = match existing.as_ref().map(|r| r.list_type) {
            Some(ListType::Whitelist) => ChangeStrength::Tightening,
            _ => ChangeStrength::Weakening,
        };
        self.enforce_change_permission(strength, &cfg, admin_session_token, now_wall_ts)?;
        let removed = self.store.delete_keyword_rule(id)?;
        if removed {
            self.store
                .append_audit(now_wall_ts, "policy", "keyword_rule_removed", id)?;
        }
        Ok(removed)
    }

    pub fn list_keyword_rules(&self) -> Result<Vec<KeywordRule>> {
        self.store.list_keyword_rules()
    }

    pub fn add_app_rule(
        &self,
        platform: Platform,
        identifier: &str,
        display_name: &str,
        list_type: ListType,
        category: &str,
        admin_session_token: Option<&str>,
        now_wall_ts: i64,
    ) -> Result<AppRule> {
        let cfg = self.get_config()?;
        let strength = match list_type {
            ListType::Block => ChangeStrength::Tightening,
            ListType::Whitelist => ChangeStrength::Weakening,
        };
        self.enforce_change_permission(strength, &cfg, admin_session_token, now_wall_ts)?;

        let rule = AppRule {
            id: Uuid::new_v4().to_string(),
            platform,
            identifier: identifier.trim().to_ascii_lowercase(),
            display_name: display_name.to_string(),
            list_type,
            category: category.to_string(),
            enabled: true,
            created_at: now_wall_ts,
        };
        self.store.upsert_app_rule(&rule)?;
        self.store.append_audit(
            now_wall_ts,
            "policy",
            "app_rule_added",
            &format!("{:?} {}", rule.list_type, rule.identifier),
        )?;
        Ok(rule)
    }

    pub fn remove_app_rule(
        &self,
        id: &str,
        admin_session_token: Option<&str>,
        now_wall_ts: i64,
    ) -> Result<bool> {
        let cfg = self.get_config()?;
        let existing = self
            .store
            .list_app_rules()?
            .into_iter()
            .find(|r| r.id == id);
        let strength = match existing.as_ref().map(|r| r.list_type) {
            Some(ListType::Whitelist) => ChangeStrength::Tightening,
            _ => ChangeStrength::Weakening,
        };
        self.enforce_change_permission(strength, &cfg, admin_session_token, now_wall_ts)?;
        let removed = self.store.delete_app_rule(id)?;
        if removed {
            self.store
                .append_audit(now_wall_ts, "policy", "app_rule_removed", id)?;
        }
        Ok(removed)
    }

    pub fn list_app_rules(&self) -> Result<Vec<AppRule>> {
        self.store.list_app_rules()
    }

    // =========================================================================
    // Schedules & Daily Quotas
    // =========================================================================

    pub fn add_schedule(
        &self,
        rule: ScheduleRule,
        admin_session_token: Option<&str>,
        now_wall_ts: i64,
    ) -> Result<ScheduleRule> {
        let cfg = self.get_config()?;
        // Adding a new schedule restricts usage (tightening).
        self.enforce_change_permission(
            ChangeStrength::Tightening,
            &cfg,
            admin_session_token,
            now_wall_ts,
        )?;
        self.store.upsert_schedule(&rule)?;
        self.store.append_audit(
            now_wall_ts,
            "schedule",
            "schedule_added",
            &format!("{} target={}", rule.name, rule.target_identifier),
        )?;
        Ok(rule)
    }

    pub fn remove_schedule(
        &self,
        id: &str,
        admin_session_token: Option<&str>,
        now_wall_ts: i64,
    ) -> Result<bool> {
        let cfg = self.get_config()?;
        self.enforce_change_permission(
            ChangeStrength::Weakening,
            &cfg,
            admin_session_token,
            now_wall_ts,
        )?;
        let removed = self.store.delete_schedule(id)?;
        if removed {
            self.store
                .append_audit(now_wall_ts, "schedule", "schedule_removed", id)?;
        }
        Ok(removed)
    }

    pub fn list_schedules(&self) -> Result<Vec<ScheduleRule>> {
        self.store.list_schedules()
    }

    pub fn add_or_tighten_quota(
        &self,
        rule: QuotaRule,
        admin_session_token: Option<&str>,
        now_wall_ts: i64,
    ) -> Result<QuotaRule> {
        let cfg = self.get_config()?;
        let existing = self.store.list_quotas()?.into_iter().find(|q| q.id == rule.id);
        let strength = match existing {
            Some(old) if rule.daily_limit_seconds > old.daily_limit_seconds || !rule.enabled => {
                ChangeStrength::Weakening
            }
            _ => ChangeStrength::Tightening,
        };
        self.enforce_change_permission(strength, &cfg, admin_session_token, now_wall_ts)?;
        self.store.upsert_quota(&rule)?;
        self.store.append_audit(
            now_wall_ts,
            "quota",
            "quota_saved",
            &format!("{} limit={}s", rule.target_identifier, rule.daily_limit_seconds),
        )?;
        Ok(rule)
    }

    pub fn remove_quota(
        &self,
        id: &str,
        admin_session_token: Option<&str>,
        now_wall_ts: i64,
    ) -> Result<bool> {
        let cfg = self.get_config()?;
        self.enforce_change_permission(
            ChangeStrength::Weakening,
            &cfg,
            admin_session_token,
            now_wall_ts,
        )?;
        let removed = self.store.delete_quota(id)?;
        if removed {
            self.store
                .append_audit(now_wall_ts, "quota", "quota_removed", id)?;
        }
        Ok(removed)
    }

    pub fn list_quotas(&self) -> Result<Vec<QuotaRule>> {
        self.store.list_quotas()
    }

    pub fn record_usage(
        &self,
        target_type: TargetType,
        target_identifier: &str,
        delta_seconds: u64,
        now: DateTime<Utc>,
        monotonic_ms: u64,
    ) -> Result<u64> {
        let quotas = self.store.list_quotas()?;
        let reset_hour = quotas
            .iter()
            .find(|q| {
                q.target_type == target_type
                    && q.target_identifier.eq_ignore_ascii_case(target_identifier)
            })
            .map(|q| q.reset_hour)
            .unwrap_or(0);
        let date_key = quota_date_key(now, reset_hour);
        self.store
            .add_usage_seconds(&date_key, target_type, target_identifier, delta_seconds, monotonic_ms)
    }

    pub fn list_today_usage(&self, now: DateTime<Utc>) -> Result<Vec<UsageRecord>> {
        let date_key = quota_date_key(now, 0);
        self.store.list_usage_for_date(&date_key)
    }

    // =========================================================================
    // Real-Time Policy Evaluation
    // =========================================================================

    pub fn check_site(&self, url_or_domain: &str, now: DateTime<Utc>) -> Result<EvaluationDecision> {
        let cfg = self.get_config()?;
        let site_rules = self.store.list_site_rules()?;
        let keyword_rules = self.store.list_keyword_rules()?;

        // 1. Evaluate domain/URL site rules + adult shield + SafeSearch + DoH
        let site_dec = evaluate_site(url_or_domain, &cfg, &self.bundled, &site_rules);
        if !site_dec.allowed {
            let _ = self.store.append_audit(
                now.timestamp(),
                "block",
                "site_blocked",
                &format!(
                    "target={} reason={:?} rule={:?}",
                    url_or_domain, site_dec.reason, site_dec.matched_rule
                ),
            );
            return Ok(site_dec);
        }

        // 2. Evaluate URL keywords
        let kw_dec = evaluate_keywords(
            url_or_domain,
            KeywordScope::Url,
            &cfg,
            &self.bundled,
            &keyword_rules,
        );
        if !kw_dec.allowed {
            let _ = self.store.append_audit(
                now.timestamp(),
                "block",
                "url_keyword_blocked",
                &format!("target={} rule={:?}", url_or_domain, kw_dec.matched_rule),
            );
            return Ok(kw_dec);
        }

        // 3. Evaluate site schedules & daily quotas
        let (host, _) = crate::blocklist::normalize_host_and_path(url_or_domain);
        let schedules = self.store.list_schedules()?;
        let sched_dec = evaluate_schedules(TargetType::Site, &host, &schedules, now);
        if !sched_dec.allowed {
            return Ok(sched_dec);
        }

        let quotas = self.store.list_quotas()?;
        let usage = self.store.list_usage_for_date(&quota_date_key(now, 0))?;
        let (quota_dec, _) = evaluate_quota(TargetType::Site, &host, &quotas, &usage, now);
        if !quota_dec.allowed {
            return Ok(quota_dec);
        }

        Ok(site_dec)
    }

    pub fn check_keywords(&self, text: &str, scope: KeywordScope) -> Result<EvaluationDecision> {
        let cfg = self.get_config()?;
        let keyword_rules = self.store.list_keyword_rules()?;
        Ok(evaluate_keywords(
            text,
            scope,
            &cfg,
            &self.bundled,
            &keyword_rules,
        ))
    }

    pub fn check_app(
        &self,
        app_identifier: &str,
        platform: Platform,
        now: DateTime<Utc>,
    ) -> Result<(EvaluationDecision, Option<QuotaStatus>)> {
        let cfg = self.get_config()?;
        let app_rules = self.store.list_app_rules()?;

        let app_dec = evaluate_app(app_identifier, platform, &cfg, &app_rules);
        if !app_dec.allowed {
            return Ok((app_dec, None));
        }

        let schedules = self.store.list_schedules()?;
        let sched_dec = evaluate_schedules(TargetType::App, app_identifier, &schedules, now);
        if !sched_dec.allowed {
            return Ok((sched_dec, None));
        }

        let quotas = self.store.list_quotas()?;
        let usage = self.store.list_usage_for_date(&quota_date_key(now, 0))?;
        let (quota_dec, status) =
            evaluate_quota(TargetType::App, app_identifier, &quotas, &usage, now);
        Ok((quota_dec, status))
    }

    pub fn list_audit_log(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        self.store.list_audit_entries(limit)
    }
}

fn classify_config_change(old: &AdminConfig, new: &AdminConfig) -> ChangeStrength {
    let gate_rank = |g: GateMode| match g {
        GateMode::Either => 1,
        GateMode::TypingOnly => 2,
        GateMode::WaitOnly => 3,
        GateMode::Both => 4,
    };

    let weakened = (old.adult_shield_enabled && !new.adult_shield_enabled)
        || (old.safesearch_enabled && !new.safesearch_enabled)
        || (old.doh_block_enabled && !new.doh_block_enabled)
        || (old.uninstall_locked && !new.uninstall_locked)
        || (old.strict_whitelist_mode && !new.strict_whitelist_mode)
        || (!old.whitelist_overrides_adult && new.whitelist_overrides_adult)
        || (new.cooldown_seconds < old.cooldown_seconds)
        || (new.typing_length < old.typing_length)
        || (new.typing_max_mistakes > old.typing_max_mistakes)
        || (gate_rank(new.gate_mode) < gate_rank(old.gate_mode))
        || (new.admin_session_seconds > old.admin_session_seconds)
        || (new.confirmation_window_seconds > old.confirmation_window_seconds);

    if weakened {
        ChangeStrength::Weakening
    } else {
        ChangeStrength::Tightening
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{BlockReason, KeystrokeEvent, ScheduleMode, TypingMode};
    use chrono::TimeZone;

    fn test_engine() -> RiskGuardEngine {
        RiskGuardEngine::open_in_memory(b"risk-technologies-test-seal-key-32b!".to_vec()).unwrap()
    }

    #[test]
    fn blocks_adult_domains_subdomains_doh_and_enforces_safesearch() {
        let engine = test_engine();
        let now = Utc.with_ymd_and_hms(2026, 12, 2, 14, 0, 0).unwrap();

        let dec = engine.check_site("https://www.pornhub.com/video/123", now).unwrap();
        assert!(!dec.allowed);
        assert_eq!(dec.reason, Some(BlockReason::AdultDomain));

        let doh = engine.check_site("cloudflare-dns.com", now).unwrap();
        assert!(!doh.allowed);
        assert_eq!(doh.reason, Some(BlockReason::DohBypassBlocked));

        // Opera Desktop / GX / Mobile built-in VPN & Opera Mini proxy bypass domains
        for opera_bypass in [
            "api.sec-tunnel.com",
            "eu0.opera-proxy.net",
            "global-turbo2.opera-mini.net",
        ] {
            let res = engine.check_site(opera_bypass, now).unwrap();
            assert!(!res.allowed, "expected {opera_bypass} to be blocked");
            assert_eq!(res.reason, Some(BlockReason::DohBypassBlocked));
        }

        let google = engine.check_site("www.google.com", now).unwrap();
        assert!(google.allowed);
        assert_eq!(
            google.safesearch_redirect.as_deref(),
            Some("forcesafesearch.google.com")
        );
    }

    #[test]
    fn blocklist_whitelist_and_strict_mode_precedence() {
        let engine = test_engine();
        let now = Utc.with_ymd_and_hms(2026, 12, 2, 14, 0, 0).unwrap();

        // Block reddit wildcard, allow docs.reddit.com via whitelist
        engine
            .add_site_rule(
                "*.reddit.com",
                SiteMatchType::Wildcard,
                ListType::Block,
                "social",
                None,
                now.timestamp(),
            )
            .unwrap();
        engine
            .add_site_rule(
                "docs.reddit.com",
                SiteMatchType::Exact,
                ListType::Whitelist,
                "work",
                None,
                now.timestamp(),
            )
            .unwrap();

        assert!(!engine.check_site("old.reddit.com", now).unwrap().allowed);
        assert!(engine.check_site("docs.reddit.com", now).unwrap().allowed);

        // Enable strict whitelist-only mode (tightening -> allowed without admin session)
        let mut cfg = engine.get_config().unwrap();
        cfg.strict_whitelist_mode = true;
        engine
            .update_admin_config(cfg, None, now.timestamp())
            .unwrap();

        let blocked_random = engine.check_site("wikipedia.org", now).unwrap();
        assert!(!blocked_random.allowed);
        assert_eq!(blocked_random.reason, Some(BlockReason::StrictWhitelistMode));
        assert!(engine.check_site("docs.reddit.com", now).unwrap().allowed);
    }

    #[test]
    fn keyword_matcher_respects_word_boundaries_and_whitelist_exceptions() {
        let engine = test_engine();
        let ts = 1_700_000_000;

        // Adult keyword caught
        let bad = engine
            .check_keywords("watch free hentai online", KeywordScope::Content)
            .unwrap();
        assert!(!bad.allowed);
        assert_eq!(bad.reason, Some(BlockReason::AdultKeyword));

        // Add custom keyword + whitelist exception
        engine
            .add_keyword_rule(
                "casino",
                KeywordMatchType::Word,
                ListType::Block,
                KeywordScope::All,
                None,
                ts,
            )
            .unwrap();
        engine
            .add_keyword_rule(
                "casino royale",
                KeywordMatchType::Substring,
                ListType::Whitelist,
                KeywordScope::All,
                None,
                ts,
            )
            .unwrap();

        assert!(!engine
            .check_keywords("best online casino bonus", KeywordScope::Content)
            .unwrap()
            .allowed);
        assert!(engine
            .check_keywords("watching Casino Royale movie review", KeywordScope::Content)
            .unwrap()
            .allowed);
    }

    #[test]
    fn cross_midnight_schedule_and_daily_app_quota_work() {
        let engine = test_engine();
        let ts = 1_700_000_000;

        // Cross-midnight bedtime block on Discord: 22:30 -> 06:30 every day
        engine
            .add_schedule(
                ScheduleRule {
                    id: "bedtime".into(),
                    name: "Bedtime Lock".into(),
                    days_mask: 0b111_1111,
                    start_minute: 22 * 60 + 30,
                    end_minute: 6 * 60 + 30,
                    mode: ScheduleMode::BlockDuring,
                    target_type: TargetType::App,
                    target_identifier: "discord".into(),
                    enabled: true,
                },
                None,
                ts,
            )
            .unwrap();

        // 23:15 -> blocked
        let night = Utc.with_ymd_and_hms(2026, 12, 2, 23, 15, 0).unwrap();
        let (dec_night, _) = engine.check_app("discord", Platform::Linux, night).unwrap();
        assert!(!dec_night.allowed);
        assert_eq!(dec_night.reason, Some(BlockReason::ScheduleBlocked));

        // 02:00 next morning -> still blocked
        let early = Utc.with_ymd_and_hms(2026, 12, 3, 2, 0, 0).unwrap();
        let (dec_early, _) = engine.check_app("discord", Platform::Linux, early).unwrap();
        assert!(!dec_early.allowed);

        // 14:00 -> allowed by schedule, now add 30-min daily quota
        let afternoon = Utc.with_ymd_and_hms(2026, 12, 2, 14, 0, 0).unwrap();
        engine
            .add_or_tighten_quota(
                QuotaRule {
                    id: "q1".into(),
                    target_type: TargetType::App,
                    target_identifier: "discord".into(),
                    daily_limit_seconds: 1_800,
                    reset_hour: 0,
                    enabled: true,
                },
                None,
                ts,
            )
            .unwrap();

        engine
            .record_usage(TargetType::App, "discord", 1_500, afternoon, 10_000)
            .unwrap();
        let (dec_ok, status_ok) = engine
            .check_app("discord", Platform::Linux, afternoon)
            .unwrap();
        assert!(dec_ok.allowed);
        assert_eq!(status_ok.unwrap().remaining_seconds, 300);

        engine
            .record_usage(TargetType::App, "discord", 400, afternoon, 410_000)
            .unwrap();
        let (dec_over, _) = engine
            .check_app("discord", Platform::Linux, afternoon)
            .unwrap();
        assert!(!dec_over.allowed);
        assert_eq!(dec_over.reason, Some(BlockReason::DailyQuotaExceeded));
    }

    #[test]
    fn cooldown_24h_blocks_clock_tampering_and_unlocks_after_real_24h() {
        let engine = test_engine();
        let t0 = 1_800_000_000i64;
        let m0 = 10_000u64;

        engine.set_admin_pin("RiskTech#2026", None, t0).unwrap();

        // Attempting to disable adult shield directly without session fails
        let mut weaker = engine.get_config().unwrap();
        weaker.adult_shield_enabled = false;
        assert!(matches!(
            engine.update_admin_config(weaker.clone(), None, t0),
            Err(RiskGuardError::AdminSessionRequired)
        ));

        // Start 24-hour cooldown
        let pending = engine
            .start_cooldown_unlock("RiskTech#2026", "Adjust adult shield", t0, m0)
            .unwrap();
        assert_eq!(pending.required_wait_seconds, 86_400);

        // Tamper attempt: fast-forward wall clock by 24h while monotonic clock only moved 10 seconds
        let tamper_res = engine.refresh_cooldown(&pending.id, t0 + 86_400, m0 + 10_000);
        assert!(matches!(
            tamper_res,
            Err(RiskGuardError::ClockTamperDetected(_))
        ));

        // Legitimate 12 hours elapsed -> still waiting
        let half = engine
            .refresh_cooldown(&pending.id, t0 + 43_200, m0 + 43_200_000)
            .unwrap();
        assert_eq!(half.status, PendingChangeStatus::Waiting);
        assert_eq!(half.remaining_seconds(), 43_200);

        // Legitimate full 24 hours elapsed -> WindowOpen
        let ready = engine
            .refresh_cooldown(&pending.id, t0 + 86_400, m0 + 86_400_000)
            .unwrap();
        assert_eq!(ready.status, PendingChangeStatus::WindowOpen);

        // Claim admin session & issue signed uninstall token
        let session = engine
            .claim_cooldown_session(
                "RiskTech#2026",
                &pending.id,
                None,
                t0 + 86_405,
                m0 + 86_405_000,
            )
            .unwrap();
        let uninstall_tok = engine
            .issue_uninstall_token(Some(&session.token), t0 + 86_410)
            .unwrap();
        engine
            .verify_uninstall_token(&uninstall_tok, t0 + 86_500)
            .unwrap();

        // Integrity & hash-chained audit log verified
        assert!(engine.verify_integrity().unwrap());
    }

    #[test]
    fn long_text_typing_challenge_rejects_paste_and_accepts_human_typing() {
        let engine = test_engine();
        let t0 = 1_800_000_000i64;
        engine.set_admin_pin("RiskTech#2026", None, t0).unwrap();

        let challenge = engine.start_typing_challenge("RiskTech#2026", t0).unwrap();
        assert!(challenge.expected_text.len() >= 1_000);

        // 1. Simulate paste cheat (single bulk event)
        let paste_sub = TypingSubmission {
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            typed_text: challenge.expected_text.clone(),
            keystrokes: vec![KeystrokeEvent {
                elapsed_ms: 500,
                inserted_len: challenge.expected_text.len(),
                is_backspace: false,
                ch: None,
            }],
            mistake_count: 0,
            focus_lost_count: 0,
        };
        assert!(matches!(
            engine.submit_typing_challenge(&paste_sub, t0 + 10),
            Err(RiskGuardError::TypingAntiCheatFailed(_))
        ));

        // 2. Simulate realistic human typing (~120 ms per character)
        let keystrokes: Vec<KeystrokeEvent> = challenge
            .expected_text
            .chars()
            .enumerate()
            .map(|(i, c)| KeystrokeEvent {
                elapsed_ms: (i as u64 + 1) * 120,
                inserted_len: 1,
                is_backspace: false,
                ch: Some(c),
            })
            .collect();

        let human_sub = TypingSubmission {
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            typed_text: challenge.expected_text.clone(),
            keystrokes,
            mistake_count: 2,
            focus_lost_count: 0,
        };
        let session = engine
            .submit_typing_challenge(&human_sub, t0 + 180)
            .unwrap()
            .expect("should unlock admin session in Either mode");
        assert_eq!(session.unlocked_via, "long_text_typing");

        // Replay of the same challenge must fail
        assert!(matches!(
            engine.submit_typing_challenge(&human_sub, t0 + 181),
            Err(RiskGuardError::TypingChallengeInvalid)
        ));

        // High-entropy mode check
        let mut cfg = engine.get_config().unwrap();
        cfg.typing_mode = TypingMode::HighEntropy;
        engine
            .update_admin_config(cfg, Some(&session.token), t0 + 185)
            .unwrap();
        let ent = engine
            .start_typing_challenge("RiskTech#2026", t0 + 190)
            .unwrap();
        assert!(ent.expected_text.len() >= 1_000);
    }
}
