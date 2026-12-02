use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, seq::SliceRandom, Rng};
use sha2::Sha256;
use uuid::Uuid;

use crate::error::{Result, RiskGuardError};
use crate::models::{
    AdminConfig, AdminSession, GateMode, PendingChange, PendingChangeStatus, TypingChallenge,
    TypingMode, TypingSubmission, UninstallToken,
};
use crate::time_control::compute_trusted_elapsed_seconds;

type HmacSha256 = Hmac<Sha256>;

/// Minimum realistic average milliseconds per character for sustained manual typing (~240 WPM ceiling).
const MIN_AVG_MS_PER_CHAR: u64 = 45;

/// Maximum characters allowed per single keystroke event (guards against paste/autofill/drop).
const MAX_CHARS_PER_EVENT: usize = 2;

/// Curated mindful & security-commitment prose sentences for the Long-Text Typing Challenge.
const PROSE_SEGMENTS: &[&str] = &[
    "RiskGuard by Risk Technologies protects my focus, digital wellbeing, and long term discipline against impulsive decisions.",
    "Making a permanent or weakening change to content filters requires deliberate thought, patience, and clear accountability.",
    "Short term urges fade when met with calm reflection, structured habits, and intentional friction designed to protect my goals.",
    "Every healthy boundary I maintain strengthens my attention span, mental clarity, and control over how I spend my daily hours.",
    "Bypassing safeguards during a moment of fatigue or distraction undermines the commitments I set when my mind was steady and clear.",
    "Consistent routines for sleep, deep work, and screen limits create space for meaningful progress, creativity, and restful recovery.",
    "Before adjusting any blocklist, whitelist, schedule, or uninstall lock, I pause to verify that this change truly serves my best interests.",
    "Technology works best as a reliable tool under conscious direction rather than an automatic habit driven by algorithms or impulses.",
    "Accountability begins with honest reflection: if a change is genuinely needed, it will still make sense after calm deliberation.",
    "Protecting my environment from unwanted adult content and time draining apps preserves energy for family, learning, and craft.",
    "Risk Technologies engineered this verification challenge so that administrative overrides happen only with full conscious intent.",
    "Steady self governance grows each time I choose long term integrity over immediate convenience or momentary curiosity.",
    "Balanced digital schedules keep entertainment within healthy boundaries while reserving prime hours for focused achievement.",
    "Typing each sentence accurately confirms that I am acting deliberately, without haste, and accepting responsibility for this setting.",
    "Maintaining strict safeguards ensures that devices remain safe, productive, and aligned with the standards I intentionally chose.",
    "True freedom with technology comes from clear rules that remain firm even when willpower is temporarily low at the end of the day.",
];

pub fn hash_pin(pin: &str) -> Result<String> {
    if pin.trim().len() < 4 {
        return Err(RiskGuardError::Validation(
            "Admin PIN/passphrase must be at least 4 characters".to_string(),
        ));
    }
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(pin.as_bytes(), &salt)
        .map_err(|e| RiskGuardError::Crypto(e.to_string()))?;
    Ok(hash.to_string())
}

pub fn verify_pin(pin: &str, stored_hash: &str) -> Result<()> {
    let parsed =
        PasswordHash::new(stored_hash).map_err(|e| RiskGuardError::Crypto(e.to_string()))?;
    Argon2::default()
        .verify_password(pin.as_bytes(), &parsed)
        .map_err(|_| RiskGuardError::InvalidPin)
}

/// Generates a randomized, non-repeating typing challenge of at least `target_len` characters.
pub fn generate_typing_challenge(
    target_len: usize,
    mode: TypingMode,
    max_mistakes: u32,
    now_wall_ts: i64,
) -> TypingChallenge {
    let id = Uuid::new_v4().to_string();
    let nonce = generate_random_hex(16);
    let effective_len = target_len.max(60);

    let expected_text = match mode {
        TypingMode::Prose => generate_prose_text(effective_len, &nonce[..8]),
        TypingMode::HighEntropy => generate_high_entropy_text(effective_len),
    };

    TypingChallenge {
        id,
        nonce,
        expected_text,
        mode,
        max_mistakes,
        issued_wall_ts: now_wall_ts,
        expires_wall_ts: now_wall_ts + 3_600, // 1 hour to complete once generated
        verified: false,
    }
}

fn generate_prose_text(target_len: usize, nonce_tag: &str) -> String {
    let mut rng = OsRng;
    let mut indices: Vec<usize> = (0..PROSE_SEGMENTS.len()).collect();
    let mut out = String::with_capacity(target_len + 128);
    let mut round = 1usize;

    while out.len() < target_len {
        indices.shuffle(&mut rng);
        for &idx in &indices {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(PROSE_SEGMENTS[idx]);
            if out.len() >= target_len {
                break;
            }
        }
        if out.len() < target_len {
            out.push_str(&format!(" [Verify-{nonce_tag}-{round}]"));
            round += 1;
        }
    }

    // Append a unique nonce confirmation sentence so memorized/replayed transcripts never work.
    out.push_str(&format!(" Confirmation code: {}.", nonce_tag.to_uppercase()));
    out
}

fn generate_high_entropy_text(target_len: usize) -> String {
    // Ambiguous characters (0/O, 1/l/I) excluded for fair human legibility.
    const ALPHABET: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*?";
    let mut rng = OsRng;
    let mut out = String::with_capacity(target_len + target_len / 5);
    let mut chars_written = 0usize;

    while chars_written < target_len {
        if chars_written > 0 && chars_written % 6 == 0 {
            out.push(' ');
        }
        let idx = rng.gen_range(0..ALPHABET.len());
        out.push(ALPHABET[idx] as char);
        chars_written += 1;
    }
    out
}

/// Strictly verifies a completed typing challenge submission against anti-cheat rules.
pub fn verify_typing_submission(
    challenge: &TypingChallenge,
    submission: &TypingSubmission,
    now_wall_ts: i64,
) -> Result<()> {
    if challenge.verified {
        return Err(RiskGuardError::TypingChallengeInvalid);
    }
    if now_wall_ts > challenge.expires_wall_ts {
        return Err(RiskGuardError::TypingChallengeInvalid);
    }
    if submission.challenge_id != challenge.id || submission.nonce != challenge.nonce {
        return Err(RiskGuardError::TypingAntiCheatFailed(
            "Challenge ID or nonce mismatch".to_string(),
        ));
    }
    if submission.typed_text != challenge.expected_text {
        return Err(RiskGuardError::TypingAntiCheatFailed(
            "Submitted text does not exactly match the required challenge passage".to_string(),
        ));
    }
    if submission.mistake_count > challenge.max_mistakes {
        return Err(RiskGuardError::TypingAntiCheatFailed(format!(
            "Mistake count ({}) exceeded maximum allowed ({})",
            submission.mistake_count, challenge.max_mistakes
        )));
    }
    if submission.focus_lost_count > 3 {
        return Err(RiskGuardError::TypingAntiCheatFailed(
            "Window focus lost too many times during challenge".to_string(),
        ));
    }

    let expected_chars = challenge.expected_text.chars().count();
    let inserted_events: Vec<&crate::models::KeystrokeEvent> = submission
        .keystrokes
        .iter()
        .filter(|e| !e.is_backspace)
        .collect();

    if inserted_events.len() < expected_chars / 2 {
        return Err(RiskGuardError::TypingAntiCheatFailed(
            "Insufficient individual keystroke events recorded (possible paste/injection)"
                .to_string(),
        ));
    }

    let mut prev_elapsed = 0u64;
    let mut total_inserted_chars = 0usize;
    let mut zero_delta_streak = 0usize;

    for ev in &submission.keystrokes {
        if ev.inserted_len > MAX_CHARS_PER_EVENT {
            return Err(RiskGuardError::TypingAntiCheatFailed(format!(
                "Bulk insertion of {} characters detected (paste/autofill forbidden)",
                ev.inserted_len
            )));
        }
        if ev.elapsed_ms < prev_elapsed {
            return Err(RiskGuardError::TypingAntiCheatFailed(
                "Non-monotonic keystroke timestamps detected".to_string(),
            ));
        }
        if !ev.is_backspace && ev.elapsed_ms == prev_elapsed && total_inserted_chars > 0 {
            zero_delta_streak += 1;
            if zero_delta_streak >= 8 {
                return Err(RiskGuardError::TypingAntiCheatFailed(
                    "Instantaneous scripted keystroke burst detected".to_string(),
                ));
            }
        } else {
            zero_delta_streak = 0;
        }
        prev_elapsed = ev.elapsed_ms;
        if !ev.is_backspace {
            total_inserted_chars += ev.inserted_len.max(1);
        }
    }

    if total_inserted_chars < expected_chars {
        return Err(RiskGuardError::TypingAntiCheatFailed(
            "Keystroke transcript length does not cover expected text".to_string(),
        ));
    }

    let total_duration_ms = submission
        .keystrokes
        .last()
        .map(|k| k.elapsed_ms)
        .unwrap_or(0)
        .saturating_sub(
            submission
                .keystrokes
                .first()
                .map(|k| k.elapsed_ms)
                .unwrap_or(0),
        );

    let min_expected_ms = (expected_chars as u64).saturating_mul(MIN_AVG_MS_PER_CHAR);
    if total_duration_ms < min_expected_ms {
        return Err(RiskGuardError::TypingAntiCheatFailed(format!(
            "Completion time ({total_duration_ms}ms) below human minimum ({min_expected_ms}ms)"
        )));
    }

    Ok(())
}

/// Creates a new 24-hour (or configured cooldown) PendingChange request.
pub fn create_pending_change(
    action_summary: impl Into<String>,
    config: &AdminConfig,
    now_wall_ts: i64,
    now_monotonic_ms: u64,
) -> Result<PendingChange> {
    if config.gate_mode == GateMode::TypingOnly {
        return Err(RiskGuardError::GateViolation(
            "Current policy requires Long-Text Typing challenge (24h wait disabled)".to_string(),
        ));
    }
    Ok(PendingChange {
        id: Uuid::new_v4().to_string(),
        action_summary: action_summary.into(),
        requested_wall_ts: now_wall_ts,
        requested_monotonic_ms: now_monotonic_ms,
        accumulated_elapsed_seconds: 0,
        last_checked_wall_ts: now_wall_ts,
        last_checked_monotonic_ms: now_monotonic_ms,
        required_wait_seconds: config.cooldown_seconds,
        confirmation_window_seconds: config.confirmation_window_seconds,
        window_opened_wall_ts: None,
        status: PendingChangeStatus::Waiting,
        requires_typing_after_wait: config.gate_mode == GateMode::Both,
    })
}

/// Advances a `PendingChange` using anti-tamper monotonic elapsed time.
/// Transitions `Waiting -> WindowOpen` once the cooldown elapses, or `WindowOpen -> Expired`
/// once the confirmation window passes.
pub fn refresh_pending_change(
    pending: &mut PendingChange,
    now_wall_ts: i64,
    now_monotonic_ms: u64,
) -> Result<()> {
    match pending.status {
        PendingChangeStatus::Waiting => {
            let trusted_delta = compute_trusted_elapsed_seconds(
                pending.last_checked_wall_ts,
                pending.last_checked_monotonic_ms,
                now_wall_ts,
                now_monotonic_ms,
            )?;

            pending.accumulated_elapsed_seconds = pending
                .accumulated_elapsed_seconds
                .saturating_add(trusted_delta);
            pending.last_checked_wall_ts = now_wall_ts;
            pending.last_checked_monotonic_ms = now_monotonic_ms;

            if pending.accumulated_elapsed_seconds >= pending.required_wait_seconds {
                pending.status = PendingChangeStatus::WindowOpen;
                pending.window_opened_wall_ts = Some(now_wall_ts);
            }
        }
        PendingChangeStatus::WindowOpen => {
            if let Some(opened) = pending.window_opened_wall_ts {
                if now_wall_ts > opened + pending.confirmation_window_seconds as i64 {
                    pending.status = PendingChangeStatus::Expired;
                }
            }
        }
        PendingChangeStatus::Applied
        | PendingChangeStatus::Cancelled
        | PendingChangeStatus::Expired => {}
    }
    Ok(())
}

pub fn issue_admin_session(
    config: &AdminConfig,
    now_wall_ts: i64,
    unlocked_via: impl Into<String>,
) -> AdminSession {
    AdminSession {
        token: generate_random_hex(32),
        issued_wall_ts: now_wall_ts,
        expires_wall_ts: now_wall_ts + config.admin_session_seconds as i64,
        unlocked_via: unlocked_via.into(),
    }
}

/// Issues a signed short-lived (15 min) Uninstall Token verifiable by the OS uninstaller / CLI.
pub fn issue_uninstall_token(secret_key: &[u8], now_wall_ts: i64) -> Result<UninstallToken> {
    let token = generate_random_hex(24);
    let expires_wall_ts = now_wall_ts + 900; // 15 minutes
    let sig = sign_uninstall_payload(secret_key, &token, now_wall_ts, expires_wall_ts)?;
    Ok(UninstallToken {
        token,
        issued_wall_ts: now_wall_ts,
        expires_wall_ts,
        signature: sig,
    })
}

pub fn verify_uninstall_token(
    secret_key: &[u8],
    token: &UninstallToken,
    now_wall_ts: i64,
) -> Result<()> {
    if now_wall_ts > token.expires_wall_ts {
        return Err(RiskGuardError::InvalidUninstallToken(
            "Uninstall token has expired".to_string(),
        ));
    }
    let expected = sign_uninstall_payload(
        secret_key,
        &token.token,
        token.issued_wall_ts,
        token.expires_wall_ts,
    )?;
    if expected != token.signature {
        return Err(RiskGuardError::InvalidUninstallToken(
            "Uninstall token signature mismatch".to_string(),
        ));
    }
    Ok(())
}

fn sign_uninstall_payload(
    secret_key: &[u8],
    token: &str,
    issued_wall_ts: i64,
    expires_wall_ts: i64,
) -> Result<String> {
    let mut mac = HmacSha256::new_from_slice(secret_key)
        .map_err(|e| RiskGuardError::Crypto(e.to_string()))?;
    mac.update(b"riskguard-uninstall-v1:");
    mac.update(token.as_bytes());
    mac.update(b":");
    mac.update(issued_wall_ts.to_string().as_bytes());
    mac.update(b":");
    mac.update(expires_wall_ts.to_string().as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

pub fn generate_random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill(&mut buf[..]);
    hex::encode(buf)
}
