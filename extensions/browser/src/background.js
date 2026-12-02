import {
  buildBlockedPageUrl,
  enforceSafeSearchUrl,
  evaluateKeywordsWithDaemon,
  evaluateUrlWithDaemon,
  extractSearchQuery
} from "./filter.js";

const EXTENSION_ORIGIN = chrome.runtime.getURL("").replace(/\/$/, "");

function isInternalUrl(url) {
  return (
    !url ||
    url.startsWith("chrome://") ||
    url.startsWith("edge://") ||
    url.startsWith("about:") ||
    url.startsWith("chrome-extension://") ||
    url.startsWith("moz-extension://")
  );
}

async function inspectNavigation(tabId, url) {
  if (isInternalUrl(url)) return;

  // 1. SafeSearch query enforcement
  const safeUrl = enforceSafeSearchUrl(url, true);
  if (safeUrl && safeUrl !== url) {
    chrome.tabs.update(tabId, { url: safeUrl });
    return;
  }

  try {
    // 2. Site & URL keyword evaluation via RiskGuard Daemon
    const decision = await evaluateUrlWithDaemon(url);
    if (!decision.allowed) {
      const blocked = buildBlockedPageUrl(
        EXTENSION_ORIGIN,
        url,
        decision.reason,
        decision.matched_rule
      );
      chrome.tabs.update(tabId, { url: blocked });
      return;
    }

    // 3. Inspect search query keywords explicitly
    const query = extractSearchQuery(url);
    if (query) {
      const kwDecision = await evaluateKeywordsWithDaemon(query, "url");
      if (!kwDecision.allowed) {
        const blocked = buildBlockedPageUrl(
          EXTENSION_ORIGIN,
          url,
          kwDecision.reason,
          kwDecision.matched_rule
        );
        chrome.tabs.update(tabId, { url: blocked });
      }
    }
  } catch (err) {
    console.warn("[RiskGuard] Daemon IPC check failed:", err);
  }
}

chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId === 0) {
    inspectNavigation(details.tabId, details.url);
  }
});

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (msg?.type === "RISKGUARD_DOM_INSPECT" && sender.tab?.id) {
    const snippet = `${msg.title || ""} ${msg.excerpt || ""}`.slice(0, 8000);
    evaluateKeywordsWithDaemon(snippet, "content")
      .then((decision) => {
        if (!decision.allowed) {
          const blocked = buildBlockedPageUrl(
            EXTENSION_ORIGIN,
            sender.tab.url || "",
            decision.reason,
            decision.matched_rule
          );
          chrome.tabs.update(sender.tab.id, { url: blocked });
        }
      })
      .catch(() => {});
  }
});
