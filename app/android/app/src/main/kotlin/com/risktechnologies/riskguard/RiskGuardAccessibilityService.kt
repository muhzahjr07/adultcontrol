package com.risktechnologies.riskguard

import android.accessibilityservice.AccessibilityService
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import java.util.Calendar

/**
 * RiskGuard Android AccessibilityService providing:
 * 1. Foreground app blocking (blocklist, schedules, daily UsageStats quotas).
 * 2. Browser address bar & visible text keyword blocking.
 * 3. Uninstall / Settings tamper guard blocking App Info, Force Stop, Device Admin,
 *    and Accessibility deactivation screens while RiskGuard Uninstall Lock is active.
 */
class RiskGuardAccessibilityService : AccessibilityService() {

    private lateinit var policyCache: PolicyCache

    override fun onServiceConnected() {
        super.onServiceConnected()
        policyCache = PolicyCache(applicationContext)
        isServiceActive = true
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        val pkg = event.packageName?.toString() ?: return

        // 1. Uninstall & Settings Tamper Guard
        if (policyCache.isUninstallLocked() && SETTINGS_PACKAGES.contains(pkg)) {
            val text = collectScreenText(rootInActiveWindow)
            if (isProtectedSettingsScreen(text)) {
                redirectToRiskGuard("uninstall_guard")
                return
            }
        }

        // 2. App Blocklist, Schedule & Daily Quota Enforcement
        if (event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
            val usedToday = queryTodayUsageSeconds(pkg)
            if (policyCache.isAppBlocked(pkg, usedToday)) {
                redirectToRiskGuard("app_blocked:$pkg")
                return
            }
        }

        // 3. Browser URL, Domain & Keyword Filtering (Chrome, Firefox, Edge, Brave, Opera Mobile/GX/Mini/Touch)
        if (BROWSER_PACKAGES.contains(pkg)) {
            val root = rootInActiveWindow ?: return
            val urlOrText = collectScreenText(root)
            if (urlOrText.isNotEmpty() &&
                (policyCache.containsBlockedKeyword(urlOrText) || containsBlockedDomainToken(urlOrText))
            ) {
                performGlobalAction(GLOBAL_ACTION_BACK)
                redirectToRiskGuard("browser_content_blocked")
            }
        }
    }

    private fun containsBlockedDomainToken(lowerText: String): Boolean {
        val matches = DOMAIN_TOKEN_REGEX.findAll(lowerText)
        for (m in matches) {
            if (policyCache.isDomainBlocked(m.value)) return true
        }
        return false
    }

    override fun onInterrupt() {}

    override fun onDestroy() {
        isServiceActive = false
        super.onDestroy()
    }

    private fun isProtectedSettingsScreen(lowerText: String): Boolean {
        val mentionsApp = lowerText.contains("riskguard") || lowerText.contains("risk technologies")
        if (!mentionsApp) return false
        return lowerText.contains("uninstall") ||
            lowerText.contains("force stop") ||
            lowerText.contains("deactivate") ||
            lowerText.contains("device admin") ||
            lowerText.contains("accessibility")
    }

    private fun collectScreenText(node: AccessibilityNodeInfo?, depth: Int = 0): String {
        if (node == null || depth > 8) return ""
        val sb = StringBuilder()
        node.text?.let { sb.append(it).append(' ') }
        node.contentDescription?.let { sb.append(it).append(' ') }
        for (i in 0 until node.childCount.coerceAtMost(24)) {
            sb.append(collectScreenText(node.getChild(i), depth + 1))
        }
        return sb.toString().lowercase()
    }

    private fun queryTodayUsageSeconds(packageName: String): Long {
        return try {
            val usm = getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
            val cal = Calendar.getInstance().apply {
                set(Calendar.HOUR_OF_DAY, 0)
                set(Calendar.MINUTE, 0)
                set(Calendar.SECOND, 0)
                set(Calendar.MILLISECOND, 0)
            }
            val stats = usm.queryUsageStats(
                UsageStatsManager.INTERVAL_DAILY,
                cal.timeInMillis,
                System.currentTimeMillis()
            )
            val totalMs = stats
                ?.filter { it.packageName.equals(packageName, ignoreCase = true) }
                ?.sumOf { it.totalTimeInForeground } ?: 0L
            totalMs / 1000L
        } catch (_: Exception) {
            0L
        }
    }

    private fun redirectToRiskGuard(reason: String) {
        performGlobalAction(GLOBAL_ACTION_HOME)
        val intent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            putExtra("riskguard_block_reason", reason)
        }
        startActivity(intent)
    }

    companion object {
        @Volatile
        var isServiceActive: Boolean = false

        private val DOMAIN_TOKEN_REGEX =
            Regex("""[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{2,})+""")

        private val SETTINGS_PACKAGES = setOf(
            "com.android.settings",
            "com.android.packageinstaller",
            "com.google.android.packageinstaller"
        )

        private val BROWSER_PACKAGES = setOf(
            "com.android.chrome",
            "org.mozilla.firefox",
            "com.microsoft.emmx",
            "com.brave.browser",
            "com.sec.android.app.sbrowser",
            "com.opera.browser",
            "com.opera.browser.beta",
            "com.opera.gx",
            "com.opera.mini.native",
            "com.opera.mini.native.beta",
            "com.opera.touch"
        )
    }
}
