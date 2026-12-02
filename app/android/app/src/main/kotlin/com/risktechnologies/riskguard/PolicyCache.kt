package com.risktechnologies.riskguard

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.util.Calendar

/**
 * Shared on-device policy store for RiskGuard Android services
 * (VpnService, AccessibilityService, DeviceAdminReceiver, and MainActivity).
 */
class PolicyCache(context: Context) {
    private val prefs = context.getSharedPreferences("riskguard_policy", Context.MODE_PRIVATE)

    fun saveSnapshot(policyJson: String) {
        prefs.edit().putString("snapshot_json", policyJson).apply()
    }

    fun setUninstallLocked(locked: Boolean) {
        prefs.edit().putBoolean("uninstall_locked_override", locked).apply()
    }

    fun isUninstallLocked(): Boolean {
        if (prefs.contains("uninstall_locked_override")) {
            return prefs.getBoolean("uninstall_locked_override", true)
        }
        val cfg = getConfig()
        return cfg?.optBoolean("uninstall_locked", true) ?: true
    }

    private fun getSnapshot(): JSONObject? {
        val raw = prefs.getString("snapshot_json", null) ?: return null
        return try {
            JSONObject(raw)
        } catch (_: Exception) {
            null
        }
    }

    private fun getConfig(): JSONObject? = getSnapshot()?.optJSONObject("config")

    fun isDomainBlocked(rawDomain: String): Boolean {
        val domain = rawDomain.trim().lowercase().trimEnd('.')
        if (domain.isEmpty()) return false

        val snap = getSnapshot() ?: return DEFAULT_ADULT_DOMAINS.any { matchesSuffix(domain, it) } ||
            DEFAULT_BYPASS_DOMAINS.any { matchesSuffix(domain, it) }
        val cfg = snap.optJSONObject("config")
        val adultEnabled = cfg?.optBoolean("adult_shield_enabled", true) ?: true
        val dohBlockEnabled = cfg?.optBoolean("doh_block_enabled", true) ?: true
        val strictWhitelist = cfg?.optBoolean("strict_whitelist_mode", false) ?: false
        val whitelistOverridesAdult = cfg?.optBoolean("whitelist_overrides_adult", false) ?: false

        if (dohBlockEnabled && DEFAULT_BYPASS_DOMAINS.any { matchesSuffix(domain, it) }) {
            return true
        }

        val siteRules = snap.optJSONArray("site_rules") ?: JSONArray()
        var isWhitelisted = false
        var isCustomBlocked = false

        for (i in 0 until siteRules.length()) {
            val r = siteRules.optJSONObject(i) ?: continue
            if (!r.optBoolean("enabled", true)) continue
            val pat = r.optString("pattern").lowercase()
            if (matchesSuffix(domain, pat)) {
                if (r.optString("list_type") == "whitelist") isWhitelisted = true
                if (r.optString("list_type") == "block") isCustomBlocked = true
            }
        }

        val adultDomains = snap.optJSONArray("adult_domains")
        var isAdult = false
        if (adultEnabled) {
            if (adultDomains != null) {
                for (i in 0 until adultDomains.length()) {
                    if (matchesSuffix(domain, adultDomains.optString(i))) {
                        isAdult = true
                        break
                    }
                }
            } else {
                isAdult = DEFAULT_ADULT_DOMAINS.any { matchesSuffix(domain, it) }
            }
        }

        if (isAdult && (!whitelistOverridesAdult || !isWhitelisted)) return true
        if (isWhitelisted) return false
        if (strictWhitelist) return true
        if (isCustomBlocked) return true
        return false
    }

    fun containsBlockedKeyword(rawText: String): Boolean {
        val text = rawText.lowercase()
        if (text.isBlank()) return false
        val snap = getSnapshot()
        val cfg = snap?.optJSONObject("config")
        val adultEnabled = cfg?.optBoolean("adult_shield_enabled", true) ?: true

        var masked = text
        val kwRules = snap?.optJSONArray("keyword_rules") ?: JSONArray()
        for (i in 0 until kwRules.length()) {
            val r = kwRules.optJSONObject(i) ?: continue
            if (r.optBoolean("enabled", true) && r.optString("list_type") == "whitelist") {
                val kw = r.optString("keyword").lowercase()
                if (kw.isNotEmpty()) masked = masked.replace(kw, " ")
            }
        }

        if (adultEnabled) {
            val adultKws = snap?.optJSONArray("adult_keywords")
            if (adultKws != null) {
                for (i in 0 until adultKws.length()) {
                    val kw = adultKws.optString(i).lowercase()
                    if (kw.isNotEmpty() && containsWholeWord(masked, kw)) return true
                }
            } else if (DEFAULT_ADULT_KEYWORDS.any { containsWholeWord(masked, it) }) {
                return true
            }
        }

        for (i in 0 until kwRules.length()) {
            val r = kwRules.optJSONObject(i) ?: continue
            if (!r.optBoolean("enabled", true) || r.optString("list_type") != "block") continue
            val kw = r.optString("keyword").lowercase()
            if (kw.isEmpty()) continue
            val matchType = r.optString("match_type", "word")
            val hit = if (matchType == "substring") masked.contains(kw) else containsWholeWord(masked, kw)
            if (hit) return true
        }
        return false
    }

    fun isAppBlocked(packageName: String, usedSecondsToday: Long): Boolean {
        val pkg = packageName.lowercase()
        if (pkg == "com.risktechnologies.riskguard" || pkg == "com.android.systemui" || pkg.contains("dialer")) {
            return false
        }
        val snap = getSnapshot() ?: return false
        val cfg = snap.optJSONObject("config")
        val strictWhitelist = cfg?.optBoolean("strict_whitelist_mode", false) ?: false

        val appRules = snap.optJSONArray("app_rules") ?: JSONArray()
        var isWhitelisted = false
        var isBlocked = false
        for (i in 0 until appRules.length()) {
            val r = appRules.optJSONObject(i) ?: continue
            if (!r.optBoolean("enabled", true)) continue
            val id = r.optString("identifier").lowercase()
            if (id == pkg) {
                if (r.optString("list_type") == "whitelist") isWhitelisted = true
                if (r.optString("list_type") == "block") isBlocked = true
            }
        }
        if (isWhitelisted) return false
        if (strictWhitelist || isBlocked) return true

        // Check active time schedules
        val schedules = snap.optJSONArray("schedules") ?: JSONArray()
        val cal = Calendar.getInstance()
        val minuteOfDay = cal.get(Calendar.HOUR_OF_DAY) * 60 + cal.get(Calendar.MINUTE)
        val todayBit = calendarDayBit(cal.get(Calendar.DAY_OF_WEEK))
        for (i in 0 until schedules.length()) {
            val s = schedules.optJSONObject(i) ?: continue
            if (!s.optBoolean("enabled", true)) continue
            val targetType = s.optString("target_type")
            val targetId = s.optString("target_identifier").lowercase()
            if (targetType != "global" && !(targetType == "app" && targetId == pkg)) continue
            val daysMask = s.optInt("days_mask", 0x7F)
            val start = s.optInt("start_minute")
            val end = s.optInt("end_minute")
            val inWindow = if (start < end) {
                (daysMask and todayBit) != 0 && minuteOfDay in start until end
            } else {
                (daysMask and todayBit) != 0 && (minuteOfDay >= start || minuteOfDay < end)
            }
            val mode = s.optString("mode", "block_during")
            if (mode == "block_during" && inWindow) return true
            if (mode == "allow_only_during" && !inWindow) return true
        }

        // Check daily quota
        val quotas = snap.optJSONArray("quotas") ?: JSONArray()
        for (i in 0 until quotas.length()) {
            val q = quotas.optJSONObject(i) ?: continue
            if (!q.optBoolean("enabled", true)) continue
            if (q.optString("target_type") == "app" && q.optString("target_identifier").lowercase() == pkg) {
                val limit = q.optLong("daily_limit_seconds", Long.MAX_VALUE)
                if (usedSecondsToday >= limit) return true
            }
        }
        return false
    }

    private fun calendarDayBit(dayOfWeek: Int): Int = when (dayOfWeek) {
        Calendar.MONDAY -> 1 shl 0
        Calendar.TUESDAY -> 1 shl 1
        Calendar.WEDNESDAY -> 1 shl 2
        Calendar.THURSDAY -> 1 shl 3
        Calendar.FRIDAY -> 1 shl 4
        Calendar.SATURDAY -> 1 shl 5
        Calendar.SUNDAY -> 1 shl 6
        else -> 1
    }

    private fun matchesSuffix(domain: String, pattern: String): Boolean {
        val clean = pattern.removePrefix("*.").trimEnd('.')
        return domain == clean || domain.endsWith(".$clean")
    }

    private fun containsWholeWord(text: String, keyword: String): Boolean {
        val regex = Regex("(?<![a-z0-9])${Regex.escape(keyword)}(?![a-z0-9])")
        return regex.containsMatchIn(text)
    }

    companion object {
        private val DEFAULT_ADULT_DOMAINS = listOf(
            "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com",
            "redtube.com", "youporn.com", "onlyfans.com", "chaturbate.com",
            "stripchat.com", "rule34.xxx", "nhentai.net"
        )
        private val DEFAULT_ADULT_KEYWORDS = listOf(
            "porn", "porno", "pornhub", "xvideos", "xnxx", "hentai", "nsfw", "xxx"
        )
        private val DEFAULT_BYPASS_DOMAINS = listOf(
            "dns.google", "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
            "one.one.one.one", "dns.quad9.net", "dns.adguard.com",
            "mask.icloud.com", "mask-h2.icloud.com", "use-application-dns.net",
            // Opera Desktop / GX / Mobile built-in VPN & Opera Mini proxy bypasses
            "sec-tunnel.com", "opera-proxy.net", "surfeasy.com", "opera-mini.net"
        )
    }
}
