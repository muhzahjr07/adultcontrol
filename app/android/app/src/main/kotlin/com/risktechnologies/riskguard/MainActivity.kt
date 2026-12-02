package com.risktechnologies.riskguard

import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Process
import android.provider.Settings
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
    private val channelName = "com.risktechnologies.riskguard/protection"
    private val vpnRequestCode = 9001

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val policyCache = PolicyCache(applicationContext)

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, channelName)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "getStatus" -> {
                        val dpm = getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
                        val adminComponent = ComponentName(this, RiskGuardDeviceAdminReceiver::class.java)
                        result.success(
                            mapOf(
                                "vpnActive" to RiskGuardVpnService.isVpnRunning,
                                "accessibilityEnabled" to RiskGuardAccessibilityService.isServiceActive,
                                "usageStatsEnabled" to hasUsageStatsPermission(),
                                "deviceAdminEnabled" to dpm.isAdminActive(adminComponent),
                                "iosFamilyControlsAuthorized" to false
                            )
                        )
                    }
                    "startVpnShield" -> {
                        val prepareIntent = VpnService.prepare(this)
                        if (prepareIntent != null) {
                            startActivityForResult(prepareIntent, vpnRequestCode)
                            result.success(false)
                        } else {
                            startService(
                                Intent(this, RiskGuardVpnService::class.java).apply {
                                    action = RiskGuardVpnService.ACTION_START
                                }
                            )
                            result.success(true)
                        }
                    }
                    "openAccessibilitySettings" -> {
                        startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
                        result.success(true)
                    }
                    "openUsageStatsSettings" -> {
                        startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))
                        result.success(true)
                    }
                    "requestDeviceAdminLock" -> {
                        val adminComponent = ComponentName(this, RiskGuardDeviceAdminReceiver::class.java)
                        val intent = Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN).apply {
                            putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, adminComponent)
                            putExtra(
                                DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                                "RiskGuard (Risk Technologies) uses Device Admin to prevent unauthorized uninstallation."
                            )
                        }
                        startActivity(intent)
                        result.success(true)
                    }
                    "setUninstallLockState" -> {
                        val locked = call.argument<Boolean>("locked") ?: true
                        policyCache.setUninstallLocked(locked)
                        if (!locked) {
                            val dpm = getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
                            val adminComponent = ComponentName(this, RiskGuardDeviceAdminReceiver::class.java)
                            if (dpm.isAdminActive(adminComponent)) {
                                dpm.removeActiveAdmin(adminComponent)
                            }
                        }
                        result.success(true)
                    }
                    "syncPolicySnapshot" -> {
                        val json = call.argument<String>("policyJson")
                        if (json != null) {
                            policyCache.saveSnapshot(json)
                        }
                        result.success(true)
                    }
                    else -> result.notImplemented()
                }
            }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == vpnRequestCode && resultCode == RESULT_OK) {
            startService(
                Intent(this, RiskGuardVpnService::class.java).apply {
                    action = RiskGuardVpnService.ACTION_START
                }
            )
        }
    }

    private fun hasUsageStatsPermission(): Boolean {
        val appOps = getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val mode = appOps.unsafeCheckOpNoThrow(
            AppOpsManager.OPSTR_GET_USAGE_STATS,
            Process.myUid(),
            packageName
        )
        return mode == AppOpsManager.MODE_ALLOWED
    }
}
