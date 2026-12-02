package com.risktechnologies.riskguard

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

/**
 * Restores RiskGuard VPN Shield automatically after device reboot when VPN permission is already granted.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action == Intent.ACTION_BOOT_COMPLETED || action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            if (VpnService.prepare(context) == null) {
                val vpnIntent = Intent(context, RiskGuardVpnService::class.java).apply {
                    this.action = RiskGuardVpnService.ACTION_START
                }
                context.startService(vpnIntent)
            }
        }
    }
}
