/**
 * RiskGuard Browser Filter Logic (Risk Technologies)
 * Shared by the MV3 service worker and unit test suite.
 */

export const DAEMON_IPC_BASE = "http://127.0.0.1:17420";

export const SAFESEARCH_QUERY_RULES = [
  { hostSuffix: "google.com", pathPrefix: "/search", param: "safe", value: "active" },
  { hostSuffix: "bing.com", pathPrefix: "/search", param: "adlt", value: "strict" },
  { hostSuffix: "duckduckgo.com", pathPrefix: "/", param: "kp", value: "1" }
];

/**
 * If SafeSearch is enabled and the URL is a supported search engine query without strict SafeSearch,
 * returns the rewritten SafeSearch URL; otherwise returns null.
 */
export function enforceSafeSearchUrl(rawUrl, safesearchEnabled = true) {
  if (!safesearchEnabled) return null;
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }

  const host = parsed.hostname.toLowerCase();
  for (const rule of SAFESEARCH_QUERY_RULES) {
    const matchesHost = host === rule.hostSuffix || host.endsWith("." + rule.hostSuffix);
    if (matchesHost && parsed.pathname.startsWith(rule.pathPrefix)) {
      if (parsed.searchParams.has("q") && parsed.searchParams.get(rule.param) !== rule.value) {
        parsed.searchParams.set(rule.param, rule.value);
        return parsed.toString();
      }
    }
  }
  return null;
}

/**
 * Extracts search query text from common search engine URLs for immediate keyword inspection.
 */
export function extractSearchQuery(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    for (const key of ["q", "query", "search_query", "p", "text"]) {
      const val = parsed.searchParams.get(key);
      if (val && val.trim().length > 0) {
        return val.trim();
      }
    }
  } catch {
    return "";
  }
  return "";
}

/**
 * Evaluates a URL against the local RiskGuard daemon.
 * Fails closed only on explicit block; falls back to offline fallback patterns if daemon is unreachable.
 */
export async function evaluateUrlWithDaemon(url, fetchImpl = fetch, ipcBase = DAEMON_IPC_BASE) {
  const res = await fetchImpl(`${ipcBase}/api/v1/evaluate/site`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target: url })
  });
  if (!res.ok) {
    throw new Error(`Daemon returned HTTP ${res.status}`);
  }
  return res.json();
}

export async function evaluateKeywordsWithDaemon(text, scope = "content", fetchImpl = fetch, ipcBase = DAEMON_IPC_BASE) {
  const res = await fetchImpl(`${ipcBase}/api/v1/evaluate/keywords`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text, scope })
  });
  if (!res.ok) {
    throw new Error(`Daemon returned HTTP ${res.status}`);
  }
  return res.json();
}

export function buildBlockedPageUrl(extensionOrigin, targetUrl, reason, matchedRule) {
  const params = new URLSearchParams({
    url: targetUrl || "",
    reason: reason || "policy_block",
    rule: matchedRule || ""
  });
  return `${extensionOrigin}/src/blocked.html?${params.toString()}`;
}
