use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::Regex;

use crate::blocklist::{domain_matches_suffix, normalize_host_and_path, BundledLists};
use crate::models::{
    AdminConfig, AppRule, BlockReason, EvaluationDecision, KeywordMatchType, KeywordRule,
    KeywordScope, ListType, Platform, SiteMatchType, SiteRule,
};

/// Evaluates domains and URLs against bundled adult lists, DoH bypass lists,
/// custom blocklists/whitelists, strict whitelist mode, and SafeSearch rules.
pub fn evaluate_site(
    raw_url_or_domain: &str,
    config: &AdminConfig,
    bundled: &BundledLists,
    site_rules: &[SiteRule],
) -> EvaluationDecision {
    let (host, path) = normalize_host_and_path(raw_url_or_domain);
    if host.is_empty() {
        return EvaluationDecision::allow();
    }

    // 1. Check DoH bypass prevention first (never bypassed when enabled)
    if config.doh_block_enabled && domain_in_set(&host, &bundled.doh_resolvers) {
        return EvaluationDecision::block(BlockReason::DohBypassBlocked, host);
    }

    let whitelisted = find_matching_site_rule(&host, &path, site_rules, ListType::Whitelist);
    let custom_blocked = find_matching_site_rule(&host, &path, site_rules, ListType::Block);
    let is_adult_domain =
        config.adult_shield_enabled && domain_in_set(&host, &bundled.adult_domains);

    // 2. Adult shield check (if whitelist_overrides_adult is false, adult shield takes priority)
    if is_adult_domain && (!config.whitelist_overrides_adult || whitelisted.is_none()) {
        return EvaluationDecision::block(BlockReason::AdultDomain, host);
    }

    // 3. Explicit whitelist check
    if whitelisted.is_some() {
        if config.safesearch_enabled {
            if let Some(target) = bundled.safesearch_map.get(&host) {
                return EvaluationDecision::allow_with_safesearch(target.clone());
            }
        }
        return EvaluationDecision::allow();
    }

    // 4. Strict whitelist-only mode
    if config.strict_whitelist_mode {
        return EvaluationDecision::block(BlockReason::StrictWhitelistMode, host);
    }

    // 5. Custom blocklist check
    if let Some(rule) = custom_blocked {
        return EvaluationDecision::block(BlockReason::CustomSiteBlocklist, rule.pattern.clone());
    }

    // 6. SafeSearch redirect for allowed search engines
    if config.safesearch_enabled {
        if let Some(target) = bundled.safesearch_map.get(&host) {
            return EvaluationDecision::allow_with_safesearch(target.clone());
        }
    }

    EvaluationDecision::allow()
}

fn domain_in_set(host: &str, set: &std::collections::HashSet<String>) -> bool {
    if set.contains(host) {
        return true;
    }
    let mut remainder = host;
    while let Some(dot_idx) = remainder.find('.') {
        remainder = &remainder[dot_idx + 1..];
        if set.contains(remainder) {
            return true;
        }
    }
    false
}

fn find_matching_site_rule<'a>(
    host: &str,
    path: &str,
    rules: &'a [SiteRule],
    list_type: ListType,
) -> Option<&'a SiteRule> {
    let full = if path.is_empty() {
        host.to_string()
    } else {
        format!("{host}{path}")
    };

    for rule in rules
        .iter()
        .filter(|r| r.enabled && r.list_type == list_type)
    {
        let pat = rule.pattern.trim().to_ascii_lowercase();
        let matched = match rule.match_type {
            SiteMatchType::Exact => host == pat || host == pat.trim_end_matches('.'),
            SiteMatchType::Wildcard => domain_matches_suffix(host, &pat),
            SiteMatchType::UrlPrefix => {
                let (rule_host, rule_path) = normalize_host_and_path(&pat);
                let normalized_prefix = format!("{rule_host}{rule_path}");
                full.starts_with(normalized_prefix.trim_end_matches('*'))
            }
        };
        if matched {
            return Some(rule);
        }
    }
    None
}

/// Evaluates text (URL, search query, page content, or window title) for blocked keywords,
/// using Aho-Corasick for fast multi-pattern matching with word-boundary and whitelist support.
pub fn evaluate_keywords(
    text: &str,
    scope: KeywordScope,
    config: &AdminConfig,
    bundled: &BundledLists,
    keyword_rules: &[KeywordRule],
) -> EvaluationDecision {
    let lower = text.to_ascii_lowercase();
    if lower.trim().is_empty() {
        return EvaluationDecision::allow();
    }

    // 1. Collect active whitelist keyword rules for this scope.
    let whitelist_rules: Vec<&KeywordRule> = keyword_rules
        .iter()
        .filter(|r| r.enabled && r.list_type == ListType::Whitelist && r.scope.matches(scope))
        .collect();

    // Remove or mask whitelisted spans so safe phrases (e.g. medical/educational exceptions)
    // do not trigger false positives.
    let sanitized = mask_whitelisted_spans(&lower, &whitelist_rules);

    // 2. Check bundled adult keywords if Adult Shield is active.
    if config.adult_shield_enabled && !bundled.adult_keywords.is_empty() {
        if let Ok(ac) = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(&bundled.adult_keywords)
        {
            for mat in ac.find_iter(&sanitized) {
                if is_word_boundary(&sanitized, mat.start(), mat.end()) {
                    let kw = &bundled.adult_keywords[mat.pattern().as_usize()];
                    return EvaluationDecision::block(BlockReason::AdultKeyword, kw.clone());
                }
            }
        }
    }

    // 3. Check custom block keyword rules (Aho-Corasick for word/substring, regex for regex).
    let block_rules: Vec<&KeywordRule> = keyword_rules
        .iter()
        .filter(|r| r.enabled && r.list_type == ListType::Block && r.scope.matches(scope))
        .collect();

    let mut plain_patterns: Vec<(String, KeywordMatchType)> = Vec::new();
    for rule in &block_rules {
        match rule.match_type {
            KeywordMatchType::Word | KeywordMatchType::Substring => {
                plain_patterns.push((rule.keyword.to_ascii_lowercase(), rule.match_type));
            }
            KeywordMatchType::Regex => {
                if let Ok(re) = Regex::new(&rule.keyword) {
                    if re.is_match(&sanitized) {
                        return EvaluationDecision::block(
                            BlockReason::CustomKeywordBlocklist,
                            rule.keyword.clone(),
                        );
                    }
                }
            }
        }
    }

    if !plain_patterns.is_empty() {
        let pats: Vec<&str> = plain_patterns.iter().map(|(p, _)| p.as_str()).collect();
        if let Ok(ac) = AhoCorasick::new(pats) {
            for mat in ac.find_iter(&sanitized) {
                let (ref kw, mtype) = plain_patterns[mat.pattern().as_usize()];
                let matched = match mtype {
                    KeywordMatchType::Word => is_word_boundary(&sanitized, mat.start(), mat.end()),
                    KeywordMatchType::Substring => true,
                    KeywordMatchType::Regex => false,
                };
                if matched {
                    return EvaluationDecision::block(
                        BlockReason::CustomKeywordBlocklist,
                        kw.clone(),
                    );
                }
            }
        }
    }

    EvaluationDecision::allow()
}

fn mask_whitelisted_spans(lower_text: &str, whitelist_rules: &[&KeywordRule]) -> String {
    if whitelist_rules.is_empty() {
        return lower_text.to_string();
    }
    let mut masked = lower_text.to_string();
    for rule in whitelist_rules {
        let kw = rule.keyword.to_ascii_lowercase();
        if kw.is_empty() {
            continue;
        }
        match rule.match_type {
            KeywordMatchType::Substring | KeywordMatchType::Word => {
                let replacement = " ".repeat(kw.len());
                masked = masked.replace(&kw, &replacement);
            }
            KeywordMatchType::Regex => {
                if let Ok(re) = Regex::new(&rule.keyword) {
                    masked = re.replace_all(&masked, " ").into_owned();
                }
            }
        }
    }
    masked
}

fn is_word_boundary(text: &str, start: usize, end: usize) -> bool {
    let before_ok = if start == 0 {
        true
    } else {
        text[..start]
            .chars()
            .next_back()
            .map(|c| !c.is_alphanumeric())
            .unwrap_or(true)
    };
    let after_ok = if end >= text.len() {
        true
    } else {
        text[end..]
            .chars()
            .next()
            .map(|c| !c.is_alphanumeric())
            .unwrap_or(true)
    };
    before_ok && after_ok
}

/// Essential system processes/packages that RiskGuard must never terminate or block.
const PROTECTED_SYSTEM_APPS: &[&str] = &[
    "riskguard",
    "riskguard-daemon",
    "riskguard-ui",
    "com.risktechnologies.riskguard",
    "systemd",
    "init",
    "explorer.exe",
    "svchost.exe",
    "csrss.exe",
    "winlogon.exe",
    "lsass.exe",
    "finder",
    "loginwindow",
    "windowserver",
    "com.android.systemui",
    "com.android.phone",
    "com.android.dialer",
    "com.google.android.dialer",
];

pub fn evaluate_app(
    app_identifier: &str,
    platform: Platform,
    config: &AdminConfig,
    app_rules: &[AppRule],
) -> EvaluationDecision {
    let norm = app_identifier.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return EvaluationDecision::allow();
    }

    // Never block critical OS or RiskGuard apps.
    if PROTECTED_SYSTEM_APPS
        .iter()
        .any(|sys| norm == *sys || norm.ends_with(&format!("/{sys}")) || norm.ends_with(&format!("\\{sys}")))
    {
        return EvaluationDecision::allow();
    }

    let applicable: Vec<&AppRule> = app_rules
        .iter()
        .filter(|r| r.enabled && (r.platform == Platform::All || r.platform == platform))
        .collect();

    // 1. Explicit whitelist
    if applicable
        .iter()
        .any(|r| r.list_type == ListType::Whitelist && app_matches(&norm, &r.identifier))
    {
        return EvaluationDecision::allow();
    }

    // 2. Strict whitelist-only mode
    if config.strict_whitelist_mode {
        return EvaluationDecision::block(BlockReason::StrictWhitelistMode, norm);
    }

    // 3. Explicit blocklist
    if let Some(rule) = applicable
        .iter()
        .find(|r| r.list_type == ListType::Block && app_matches(&norm, &r.identifier))
    {
        return EvaluationDecision::block(BlockReason::CustomAppBlocklist, rule.identifier.clone());
    }

    EvaluationDecision::allow()
}

fn app_matches(candidate_lower: &str, rule_identifier: &str) -> bool {
    let rule = rule_identifier.trim().to_ascii_lowercase();
    if candidate_lower == rule {
        return true;
    }
    // Match executable basename against full path (e.g. "/usr/bin/steam" matches "steam").
    let candidate_base = candidate_lower
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(candidate_lower);
    let rule_base = rule.rsplit(['/', '\\']).next().unwrap_or(&rule);
    candidate_base == rule_base
        || candidate_base.strip_suffix(".exe") == Some(rule_base)
        || rule_base.strip_suffix(".exe") == Some(candidate_base)
}
