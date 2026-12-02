use chrono::{DateTime, Datelike, Duration, Timelike, Utc, Weekday};

use crate::error::{Result, RiskGuardError};
use crate::models::{
    BlockReason, EvaluationDecision, QuotaRule, ScheduleMode, ScheduleRule, TargetType, UsageRecord,
};

/// Maximum tolerated divergence (in seconds) between wall-clock delta and monotonic-clock delta
/// before flagging potential system-clock tampering.
pub const MAX_CLOCK_DRIFT_SECONDS: i64 = 120;

/// Converts `chrono::Weekday` into our bitmask bit index (Mon = 0 .. Sun = 6).
pub fn weekday_bit(weekday: Weekday) -> u8 {
    match weekday {
        Weekday::Mon => 1 << 0,
        Weekday::Tue => 1 << 1,
        Weekday::Wed => 1 << 2,
        Weekday::Thu => 1 << 3,
        Weekday::Fri => 1 << 4,
        Weekday::Sat => 1 << 5,
        Weekday::Sun => 1 << 6,
    }
}

fn previous_weekday(weekday: Weekday) -> Weekday {
    match weekday {
        Weekday::Mon => Weekday::Sun,
        Weekday::Tue => Weekday::Mon,
        Weekday::Wed => Weekday::Tue,
        Weekday::Thu => Weekday::Wed,
        Weekday::Fri => Weekday::Thu,
        Weekday::Sat => Weekday::Fri,
        Weekday::Sun => Weekday::Sat,
    }
}

/// Checks whether a given timestamp falls inside `rule`'s active window,
/// properly handling cross-midnight ranges (e.g. 22:30 -> 06:30).
pub fn is_within_schedule_window(rule: &ScheduleRule, now: DateTime<Utc>) -> bool {
    if !rule.enabled || rule.days_mask == 0 {
        return false;
    }
    let minute_of_day = (now.hour() * 60 + now.minute()) as u16;
    let today_bit = weekday_bit(now.weekday());

    if rule.start_minute < rule.end_minute {
        // Normal same-day window [start, end)
        (rule.days_mask & today_bit) != 0
            && minute_of_day >= rule.start_minute
            && minute_of_day < rule.end_minute
    } else if rule.start_minute > rule.end_minute {
        // Cross-midnight window:
        // Either today >= start_minute (and today is active),
        // OR today < end_minute (and yesterday was active).
        let in_evening = (rule.days_mask & today_bit) != 0 && minute_of_day >= rule.start_minute;
        let prev_bit = weekday_bit(previous_weekday(now.weekday()));
        let in_morning = (rule.days_mask & prev_bit) != 0 && minute_of_day < rule.end_minute;
        in_evening || in_morning
    } else {
        // start_minute == end_minute means 24h active on masked days
        (rule.days_mask & today_bit) != 0
    }
}

/// Evaluates all schedules matching `(target_type, target_identifier)` or `TargetType::Global`.
pub fn evaluate_schedules(
    target_type: TargetType,
    target_identifier: &str,
    schedules: &[ScheduleRule],
    now: DateTime<Utc>,
) -> EvaluationDecision {
    let norm = target_identifier.trim().to_ascii_lowercase();

    let matching: Vec<&ScheduleRule> = schedules
        .iter()
        .filter(|s| {
            s.enabled
                && ((s.target_type == TargetType::Global)
                    || (s.target_type == target_type
                        && s.target_identifier.trim().to_ascii_lowercase() == norm))
        })
        .collect();

    if matching.is_empty() {
        return EvaluationDecision::allow();
    }

    // 1. Any active `BlockDuring` rule immediately blocks.
    for rule in matching
        .iter()
        .filter(|r| r.mode == ScheduleMode::BlockDuring)
    {
        if is_within_schedule_window(rule, now) {
            return EvaluationDecision::block(
                BlockReason::ScheduleBlocked,
                format!("schedule:{}", rule.name),
            );
        }
    }

    // 2. If there are `AllowOnlyDuring` rules, at least one must be active right now.
    let allow_only_rules: Vec<&&ScheduleRule> = matching
        .iter()
        .filter(|r| r.mode == ScheduleMode::AllowOnlyDuring)
        .collect();

    if !allow_only_rules.is_empty()
        && !allow_only_rules
            .iter()
            .any(|r| is_within_schedule_window(r, now))
    {
        let names: Vec<&str> = allow_only_rules.iter().map(|r| r.name.as_str()).collect();
        return EvaluationDecision::block(
            BlockReason::ScheduleBlocked,
            format!("outside_allowed_schedule:{}", names.join(",")),
        );
    }

    EvaluationDecision::allow()
}

/// Computes the quota date key (`YYYY-MM-DD`) adjusted for the rule's `reset_hour`.
pub fn quota_date_key(now: DateTime<Utc>, reset_hour: u8) -> String {
    let reset_h = (reset_hour % 24) as u32;
    let effective = if now.hour() < reset_h {
        now - Duration::days(1)
    } else {
        now
    };
    effective.format("%Y-%m-%d").to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaStatus {
    pub limit_seconds: u64,
    pub used_seconds: u64,
    pub remaining_seconds: u64,
    pub exceeded: bool,
    pub warning_level: QuotaWarning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaWarning {
    None,
    FiveMinutesLeft,
    OneMinuteLeft,
    Exceeded,
}

/// Evaluates whether a target has exceeded its daily usage quota.
pub fn evaluate_quota(
    target_type: TargetType,
    target_identifier: &str,
    quotas: &[QuotaRule],
    usage_records: &[UsageRecord],
    now: DateTime<Utc>,
) -> (EvaluationDecision, Option<QuotaStatus>) {
    let norm = target_identifier.trim().to_ascii_lowercase();
    let Some(rule) = quotas.iter().find(|q| {
        q.enabled
            && q.target_type == target_type
            && q.target_identifier.trim().to_ascii_lowercase() == norm
    }) else {
        return (EvaluationDecision::allow(), None);
    };

    let date_key = quota_date_key(now, rule.reset_hour);
    let used_seconds = usage_records
        .iter()
        .find(|u| {
            u.date_key == date_key
                && u.target_type == target_type
                && u.target_identifier.trim().to_ascii_lowercase() == norm
        })
        .map(|u| u.used_seconds)
        .unwrap_or(0);

    let remaining = rule.daily_limit_seconds.saturating_sub(used_seconds);
    let exceeded = used_seconds >= rule.daily_limit_seconds;
    let warning_level = if exceeded {
        QuotaWarning::Exceeded
    } else if remaining <= 60 {
        QuotaWarning::OneMinuteLeft
    } else if remaining <= 300 {
        QuotaWarning::FiveMinutesLeft
    } else {
        QuotaWarning::None
    };

    let status = QuotaStatus {
        limit_seconds: rule.daily_limit_seconds,
        used_seconds,
        remaining_seconds: remaining,
        exceeded,
        warning_level,
    };

    if exceeded {
        (
            EvaluationDecision::block(
                BlockReason::DailyQuotaExceeded,
                format!("quota:{}:{}s", rule.target_identifier, rule.daily_limit_seconds),
            ),
            Some(status),
        )
    } else {
        (EvaluationDecision::allow(), Some(status))
    }
}

/// Validates elapsed time between two observations using both wall-clock and monotonic-clock readings.
/// Returns the trusted elapsed seconds, or an error if deliberate clock tampering is detected.
pub fn compute_trusted_elapsed_seconds(
    prev_wall_ts: i64,
    prev_monotonic_ms: u64,
    now_wall_ts: i64,
    now_monotonic_ms: u64,
) -> Result<u64> {
    let wall_delta = now_wall_ts - prev_wall_ts;

    if wall_delta < -MAX_CLOCK_DRIFT_SECONDS {
        return Err(RiskGuardError::ClockTamperDetected(format!(
            "System clock rolled back by {} seconds",
            -wall_delta
        )));
    }

    if now_monotonic_ms >= prev_monotonic_ms {
        // Same boot session: monotonic clock is authoritative!
        let mono_delta_sec = ((now_monotonic_ms - prev_monotonic_ms) / 1000) as i64;
        let drift = (wall_delta - mono_delta_sec).abs();
        if drift > MAX_CLOCK_DRIFT_SECONDS {
            return Err(RiskGuardError::ClockTamperDetected(format!(
                "Wall-clock delta ({wall_delta}s) diverged from monotonic clock ({mono_delta_sec}s) by {drift}s"
            )));
        }
        Ok(mono_delta_sec.max(0) as u64)
    } else {
        // Device rebooted (monotonic counter reset).
        // Reject impossible negative jumps and huge single-reboot skips (> 30 days) without NTP.
        if wall_delta < 0 {
            return Err(RiskGuardError::ClockTamperDetected(
                "Negative wall-clock delta across reboot".to_string(),
            ));
        }
        // Cap single unverified offline reboot progression to 24h so a BIOS clock fast-forward
        // cannot instantaneously clear a multi-day lock; normal reboots accrue accurately.
        let bounded = (wall_delta as u64).min(86_400);
        Ok(bounded)
    }
}
