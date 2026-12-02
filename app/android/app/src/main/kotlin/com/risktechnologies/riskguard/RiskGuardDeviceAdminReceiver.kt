package com.risktechnologies.riskguard

import android.app.admin.DeviceAdminReceiver
import android.content.Context
import android.content.Intent

/**
 * Android Device Admin Receiver protecting RiskGuard from direct uninstallation
 * until unlocked via RiskGuard Admin Mode (24-Hour Wait or Long-Text Typing).
 */
class RiskGuardDeviceAdminReceiver : DeviceAdminReceiver() {
    override fun onDisableRequested(context: Context, intent: Intent): CharSequence {
        return "RiskGuard Uninstall Protection (Risk Technologies) is active. " +
            "Complete the Admin Mode 24-hour wait or long-text typing challenge inside RiskGuard first."
    }
}
