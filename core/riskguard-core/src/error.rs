use thiserror::Error;

#[derive(Debug, Error)]
pub enum RiskGuardError {
    #[error("Database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Invalid admin PIN or passphrase")]
    InvalidPin,

    #[error("Admin PIN has not been configured yet")]
    AdminNotConfigured,

    #[error("Admin session required to weaken protection or modify admin settings")]
    AdminSessionRequired,

    #[error("Admin session expired or invalid")]
    InvalidAdminSession,

    #[error("Gate policy violation: {0}")]
    GateViolation(String),

    #[error("Pending change not found: {0}")]
    PendingChangeNotFound(String),

    #[error("Pending change is still in cooldown ({remaining_seconds}s remaining)")]
    CooldownNotElapsed { remaining_seconds: i64 },

    #[error("Pending change confirmation window has expired")]
    ConfirmationWindowExpired,

    #[error("Typing challenge failed anti-cheat verification: {0}")]
    TypingAntiCheatFailed(String),

    #[error("Typing challenge not found or expired")]
    TypingChallengeInvalid,

    #[error("Clock tampering detected: {0}")]
    ClockTamperDetected(String),

    #[error("Policy integrity check failed (HMAC mismatch)")]
    PolicyIntegrityFailed,

    #[error("Invalid uninstall token: {0}")]
    InvalidUninstallToken(String),

    #[error("Validation error: {0}")]
    Validation(String),

    #[error("Cryptographic error: {0}")]
    Crypto(String),
}

pub type Result<T> = std::result::Result<T, RiskGuardError>;
