use std::collections::{HashMap, HashSet};

const BUNDLED_ADULT_DOMAINS: &str = include_str!("../../../blocklists/adult_domains.txt");
const BUNDLED_ADULT_KEYWORDS: &str = include_str!("../../../blocklists/adult_keywords.txt");
const BUNDLED_DOH_RESOLVERS: &str = include_str!("../../../blocklists/doh_resolvers.txt");

#[derive(Debug, Clone)]
pub struct BundledLists {
    pub adult_domains: HashSet<String>,
    pub adult_keywords: Vec<String>,
    pub doh_resolvers: HashSet<String>,
    pub safesearch_map: HashMap<String, String>,
}

impl BundledLists {
    pub fn load_default() -> Self {
        let adult_domains = parse_line_list(BUNDLED_ADULT_DOMAINS).into_iter().collect();
        let adult_keywords = parse_line_list(BUNDLED_ADULT_KEYWORDS);
        let doh_resolvers = parse_line_list(BUNDLED_DOH_RESOLVERS).into_iter().collect();
        let safesearch_map = default_safesearch_map();

        Self {
            adult_domains,
            adult_keywords,
            doh_resolvers,
            safesearch_map,
        }
    }
}

pub fn parse_line_list(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.to_ascii_lowercase())
        .collect()
}

/// Official SafeSearch / Restricted Mode CNAME targets for major search engines & YouTube.
fn default_safesearch_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    for google in [
        "google.com",
        "www.google.com",
        "google.co.uk",
        "www.google.co.uk",
        "google.ca",
        "www.google.ca",
        "google.de",
        "www.google.de",
        "google.fr",
        "www.google.fr",
        "google.com.au",
        "www.google.com.au",
    ] {
        map.insert(google.to_string(), "forcesafesearch.google.com".to_string());
    }
    for bing in ["bing.com", "www.bing.com"] {
        map.insert(bing.to_string(), "strict.bing.com".to_string());
    }
    for ddg in ["duckduckgo.com", "www.duckduckgo.com"] {
        map.insert(ddg.to_string(), "safe.duckduckgo.com".to_string());
    }
    for yt in [
        "youtube.com",
        "www.youtube.com",
        "m.youtube.com",
        "youtubei.googleapis.com",
        "youtube.googleapis.com",
    ] {
        map.insert(yt.to_string(), "restrict.youtube.com".to_string());
    }
    map.insert("pixabay.com".to_string(), "safesearch.pixabay.com".to_string());
    map.insert("www.pixabay.com".to_string(), "safesearch.pixabay.com".to_string());
    map
}

/// Normalize a domain or URL into `(host, path)` in lowercase.
pub fn normalize_host_and_path(input: &str) -> (String, String) {
    let trimmed = input.trim().to_ascii_lowercase();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed);

    let (host_port, path) = match without_scheme.find('/') {
        Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
        None => (without_scheme, ""),
    };

    let host = host_port
        .split(':')
        .next()
        .unwrap_or(host_port)
        .trim_end_matches('.')
        .to_string();

    (host, path.to_string())
}

/// Returns true if `domain` equals `rule_domain` or is a subdomain of `rule_domain`.
pub fn domain_matches_suffix(domain: &str, rule_domain: &str) -> bool {
    let d = domain.trim_end_matches('.');
    let r = rule_domain.trim_start_matches("*.").trim_end_matches('.');
    if d == r {
        return true;
    }
    d.len() > r.len() && d.ends_with(r) && d.as_bytes()[d.len() - r.len() - 1] == b'.'
}
