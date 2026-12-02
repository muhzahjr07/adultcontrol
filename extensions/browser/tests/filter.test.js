import test from "node:test";
import assert from "node:assert/strict";
import {
  buildBlockedPageUrl,
  enforceSafeSearchUrl,
  evaluateKeywordsWithDaemon,
  evaluateUrlWithDaemon,
  extractSearchQuery
} from "../src/filter.js";

test("enforces SafeSearch query params for Google, Bing, and DuckDuckGo", () => {
  assert.equal(
    enforceSafeSearchUrl("https://www.google.com/search?q=astronomy"),
    "https://www.google.com/search?q=astronomy&safe=active"
  );
  assert.equal(
    enforceSafeSearchUrl("https://www.google.com/search?q=astronomy&safe=active"),
    null
  );
  assert.equal(
    enforceSafeSearchUrl("https://www.bing.com/search?q=news"),
    "https://www.bing.com/search?q=news&adlt=strict"
  );
  assert.equal(
    enforceSafeSearchUrl("https://duckduckgo.com/?q=privacy"),
    "https://duckduckgo.com/?q=privacy&kp=1"
  );
});

test("extracts search query terms from URLs", () => {
  assert.equal(extractSearchQuery("https://www.google.com/search?q=hello+world"), "hello world");
  assert.equal(extractSearchQuery("https://www.youtube.com/results?search_query=rust+tutorial"), "rust tutorial");
  assert.equal(extractSearchQuery("https://example.com/about"), "");
});

test("evaluates site and keywords via daemon IPC client and builds blocked interstitial URL", async () => {
  const mockFetch = async (url, init) => {
    const payload = JSON.parse(init.body);
    if (url.endsWith("/evaluate/site")) {
      return {
        ok: true,
        json: async () => ({
          allowed: !payload.target.includes("pornhub"),
          reason: "adult_domain",
          matched_rule: "pornhub.com"
        })
      };
    }
    return {
      ok: true,
      json: async () => ({
        allowed: !payload.text.includes("nsfw"),
        reason: "adult_keyword",
        matched_rule: "nsfw"
      })
    };
  };

  const siteRes = await evaluateUrlWithDaemon("https://pornhub.com", mockFetch);
  assert.equal(siteRes.allowed, false);
  assert.equal(siteRes.reason, "adult_domain");

  const kwRes = await evaluateKeywordsWithDaemon("free nsfw gallery", "content", mockFetch);
  assert.equal(kwRes.allowed, false);

  const blockedUrl = buildBlockedPageUrl(
    "chrome-extension://riskguard",
    "https://pornhub.com",
    siteRes.reason,
    siteRes.matched_rule
  );
  assert.match(blockedUrl, /blocked\.html\?url=https%3A%2F%2Fpornhub\.com&reason=adult_domain/);
});
