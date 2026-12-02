use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListType {
    Block,
    Whitelist,
}

impl ListType {
    pub fn as_str(&self) -> &'static str {
        match self {
            ListType::Block => "block",
            ListType::Whitelist => "whitelist",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "block" => Some(ListType::Block),
            "whitelist" => Some(ListType::Whitelist),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteMatchType {
    Exact,
    Wildcard,
    UrlPrefix,
}

impl SiteMatchType {
    pub fn as_str(&self) -> &'static str {
        match self {
            SiteMatchType::Exact => "exact",
            SiteMatchType::Wildcard => "wildcard",
            SiteMatchType::UrlPrefix => "url_prefix",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "exact" => Some(SiteMatchType::Exact),
            "wildcard" => Some(SiteMatchType::Wildcard),
            "url_prefix" => Some(SiteMatchType::UrlPrefix),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteRule {
    pub id: String,
    pub pattern: String,
    pub match_type: SiteMatchType,
    pub list_type: ListType,
    pub category: String,
    pub enabled: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeywordMatchType {
    Word,
    Substring,
    Regex,
}

impl KeywordMatchType {
    pub fn as_str(&self) -> &'static str {
        match self {
            KeywordMatchType::Word => "word",
            KeywordMatchType::Substring => "substring",
            KeywordMatchType::Regex => "regex",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "word" => Some(KeywordMatchType::Word),
            "substring" => Some(KeywordMatchType::Substring),
            "regex" => Some(KeywordMatchType::Regex),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeywordScope {
    All,
    Url,
    Content,
    WindowTitle,
}

impl KeywordScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            KeywordScope::All => "all",
            KeywordScope::Url => "url",
            KeywordScope::Content => "content",
            KeywordScope::WindowTitle => "window_title",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "all" => Some(KeywordScope::All),
            "url" => Some(KeywordScope::Url),
            "content" => Some(KeywordScope::Content),
            "window_title" => Some(KeywordScope::WindowTitle),
            _ => None,
        }
    }

    pub fn matches(&self, target: KeywordScope) -> bool {
        *self == KeywordScope::All || target == KeywordScope::All || *self == target
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeywordRule {
    pub id: String,
    pub keyword: String,
    pub match_type: KeywordMatchType,
    pub list_type: ListType,
    pub scope: KeywordScope,
    pub enabled: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    All,
    Windows,
    Macos,
    Linux,
    Android,
    Ios,
}

impl Platform {
    pub fn as_str(&self) -> &'static str {
        match self {
            Platform::All => "all",
            Platform::Windows => "windows",
            Platform::Macos => "macos",
            Platform::Linux => "linux",
            Platform::Android => "android",
            Platform::Ios => "ios",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "all" => Some(Platform::All),
            "windows" => Some(Platform::Windows),
            "macos" => Some(Platform::Macos),
            "linux" => Some(Platform::Linux),
            "android" => Some(Platform::Android),
            "ios" => Some(Platform::Ios),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRule {
    pub id: String,
    pub platform: Platform,
    pub identifier: String,
    pub display_name: String,
    pub list_type: ListType,
    pub category: String,
    pub enabled: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleMode {
    BlockDuring,
    AllowOnlyDuring,
}

impl ScheduleMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScheduleMode::BlockDuring => "block_during",
            ScheduleMode::AllowOnlyDuring => "allow_only_during",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "block_during" => Some(ScheduleMode::BlockDuring),
            "allow_only_during" => Some(ScheduleMode::AllowOnlyDuring),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetType {
    App,
    Site,
    Category,
    Global,
}

impl TargetType {
    pub fn as_str(&self) -> &'static str {
        match self {
            TargetType::App => "app",
            TargetType::Site => "site",
            TargetType::Category => "category",
            TargetType::Global => "global",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "app" => Some(TargetType::App),
            "site" => Some(TargetType::Site),
            "category" => Some(TargetType::Category),
            "global" => Some(TargetType::Global),
            _ => None,
        }
    }
}

/// Time-based schedule rule.
/// `days_mask` bits: bit 0 = Mon, bit 1 = Tue, ..., bit 6 = Sun (0b1111111 = every day).
/// `start_minute` and `end_minute` are minutes since midnight [0, 1440).
/// If `start_minute > end_minute`, the window crosses midnight (e.g. 22:30 -> 06:30).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleRule {
    pub id: String,
    pub name: String,
    pub days_mask: u8,
    pub start_minute: u16,
    pub end_minute: u16,
    pub mode: ScheduleMode,
    pub target_type: TargetType,
    pub target_identifier: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaRule {
    pub id: String,
    pub target_type: TargetType,
    pub target_identifier: String,
    pub daily_limit_seconds: u64,
    pub reset_hour: u8,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageRecord {
    pub date_key: String,
    pub target_type: TargetType,
    pub target_identifier: String,
    pub used_seconds: u64,
    pub last_monotonic_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateMode {
    Either,
    WaitOnly,
    TypingOnly,
    Both,
}

impl GateMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            GateMode::Either => "either",
            GateMode::WaitOnly => "wait_only",
            GateMode::TypingOnly => "typing_only",
            GateMode::Both => "both",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "either" => Some(GateMode::Either),
            "wait_only" => Some(GateMode::WaitOnly),
            "typing_only" => Some(GateMode::TypingOnly),
            "both" => Some(GateMode::Both),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypingMode {
    Prose,
    HighEntropy,
}

impl TypingMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            TypingMode::Prose => "prose",
            TypingMode::HighEntropy => "high_entropy",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "prose" => Some(TypingMode::Prose),
            "high_entropy" => Some(TypingMode::HighEntropy),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminConfig {
    pub pin_configured: bool,
    pub gate_mode: GateMode,
    /// Default 86400 seconds (24 hours).
    pub cooldown_seconds: u64,
    /// Confirmation window once cooldown finishes (default 1800s = 30 min).
    pub confirmation_window_seconds: u64,
    /// Admin session validity duration once unlocked (default 900s = 15 min).
    pub admin_session_seconds: u64,
    /// Required manual typing challenge length (default 1000 chars).
    pub typing_length: usize,
    pub typing_mode: TypingMode,
    /// Maximum allowed mistake count before typing challenge resets (default 15).
    pub typing_max_mistakes: u32,
    /// Whether adding new blocks / stricter limits is permitted without passing the Admin Gate.
    pub allow_immediate_tighten: bool,
    /// Whether uninstallation is locked behind a signed Uninstall Token.
    pub uninstall_locked: bool,
    /// Global strict whitelist-only mode.
    pub strict_whitelist_mode: bool,
    /// Built-in adult content shield enabled.
    pub adult_shield_enabled: bool,
    /// Whether explicit site whitelist entries can override the built-in adult shield.
    pub whitelist_overrides_adult: bool,
    /// SafeSearch & YouTube Restricted Mode enforcement.
    pub safesearch_enabled: bool,
    /// Block public DNS-over-HTTPS / DNS-over-TLS bypass endpoints.
    pub doh_block_enabled: bool,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            pin_configured: false,
            gate_mode: GateMode::Either,
            cooldown_seconds: 86_400, // 24 hours
            confirmation_window_seconds: 1_800, // 30 minutes
            admin_session_seconds: 900, // 15 minutes
            typing_length: 1_000,
            typing_mode: TypingMode::Prose,
            typing_max_mistakes: 15,
            allow_immediate_tighten: true,
            uninstall_locked: true,
            strict_whitelist_mode: false,
            adult_shield_enabled: true,
            whitelist_overrides_adult: false,
            safesearch_enabled: true,
            doh_block_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingChangeStatus {
    Waiting,
    WindowOpen,
    Applied,
    Cancelled,
    Expired,
}

impl PendingChangeStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            PendingChangeStatus::Waiting => "waiting",
            PendingChangeStatus::WindowOpen => "window_open",
            PendingChangeStatus::Applied => "applied",
            PendingChangeStatus::Cancelled => "cancelled",
            PendingChangeStatus::Expired => "expired",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "waiting" => Some(PendingChangeStatus::Waiting),
            "window_open" => Some(PendingChangeStatus::WindowOpen),
            "applied" => Some(PendingChangeStatus::Applied),
            "cancelled" => Some(PendingChangeStatus::Cancelled),
            "expired" => Some(PendingChangeStatus::Expired),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingChange {
    pub id: String,
    pub action_summary: String,
    pub requested_wall_ts: i64,
    pub requested_monotonic_ms: u64,
    pub accumulated_elapsed_seconds: u64,
    pub last_checked_wall_ts: i64,
    pub last_checked_monotonic_ms: u64,
    pub required_wait_seconds: u64,
    pub confirmation_window_seconds: u64,
    pub window_opened_wall_ts: Option<i64>,
    pub status: PendingChangeStatus,
    pub requires_typing_after_wait: bool,
}

impl PendingChange {
    pub fn remaining_seconds(&self) -> u64 {
        self.required_wait_seconds
            .saturating_sub(self.accumulated_elapsed_seconds)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypingChallenge {
    pub id: String,
    pub nonce: String,
    pub expected_text: String,
    pub mode: TypingMode,
    pub max_mistakes: u32,
    pub issued_wall_ts: i64,
    pub expires_wall_ts: i64,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeystrokeEvent {
    /// Timestamp in milliseconds relative to challenge start (monotonic).
    pub elapsed_ms: u64,
    /// Number of characters inserted in this single input event (must be <= 2; > 2 indicates paste/autofill).
    pub inserted_len: usize,
    /// Whether this event was a backspace/deletion.
    pub is_backspace: bool,
    /// Character typed (if single character insert).
    pub ch: Option<char>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypingSubmission {
    pub challenge_id: String,
    pub nonce: String,
    pub typed_text: String,
    pub keystrokes: Vec<KeystrokeEvent>,
    pub mistake_count: u32,
    pub focus_lost_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminSession {
    pub token: String,
    pub issued_wall_ts: i64,
    pub expires_wall_ts: i64,
    pub unlocked_via: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UninstallToken {
    pub token: String,
    pub issued_wall_ts: i64,
    pub expires_wall_ts: i64,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    pub timestamp: i64,
    pub category: String,
    pub action: String,
    pub details: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockReason {
    AdultDomain,
    AdultKeyword,
    DohBypassBlocked,
    CustomSiteBlocklist,
    CustomKeywordBlocklist,
    CustomAppBlocklist,
    StrictWhitelistMode,
    ScheduleBlocked,
    DailyQuotaExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationDecision {
    pub allowed: bool,
    pub reason: Option<BlockReason>,
    pub matched_rule: Option<String>,
    pub safesearch_redirect: Option<String>,
}

impl EvaluationDecision {
    pub fn allow() -> Self {
        Self {
            allowed: true,
            reason: None,
            matched_rule: None,
            safesearch_redirect: None,
        }
    }

    pub fn allow_with_safesearch(target: String) -> Self {
        Self {
            allowed: true,
            reason: None,
            matched_rule: None,
            safesearch_redirect: Some(target),
        }
    }

    pub fn block(reason: BlockReason, matched_rule: impl Into<String>) -> Self {
        Self {
            allowed: false,
            reason: Some(reason),
            matched_rule: Some(matched_rule.into()),
            safesearch_redirect: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeStrength {
    Tightening,
    Weakening,
}
