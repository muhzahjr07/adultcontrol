import 'dart:convert';
import 'package:flutter/services.dart';
import '../models/riskguard_models.dart';

/// Platform MethodChannel bridge connecting Flutter UI to:
/// - Android Kotlin native services (VpnService, AccessibilityService, UsageStats, DeviceAdminReceiver)
/// - iOS Swift Screen Time frameworks (FamilyControls, ManagedSettings, DeviceActivity, NetworkExtension)
class NativeProtectionBridge {
  static const MethodChannel _channel =
      MethodChannel('com.risktechnologies.riskguard/protection');

  Future<NativeProtectionStatus> getStatus() async {
    try {
      final res = await _channel.invokeMethod<Map<dynamic, dynamic>>('getStatus');
      if (res != null) {
        return NativeProtectionStatus.fromMap(res);
      }
    } on MissingPluginException {
      // Running on desktop or in widget tests without mobile plugin
    } on PlatformException {
      // Ignore gracefully
    }
    return const NativeProtectionStatus();
  }

  Future<bool> startVpnShield() async {
    return _invokeBool('startVpnShield');
  }

  Future<bool> openAccessibilitySettings() async {
    return _invokeBool('openAccessibilitySettings');
  }

  Future<bool> openUsageStatsSettings() async {
    return _invokeBool('openUsageStatsSettings');
  }

  Future<bool> requestDeviceAdminLock() async {
    return _invokeBool('requestDeviceAdminLock');
  }

  Future<bool> setUninstallLockState({
    required bool locked,
    String? uninstallTokenJson,
  }) async {
    try {
      final res = await _channel.invokeMethod<bool>('setUninstallLockState', {
        'locked': locked,
        'uninstallTokenJson': uninstallTokenJson,
      });
      return res ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  Future<bool> syncPolicySnapshot(Map<String, dynamic> snapshot) async {
    try {
      final res = await _channel.invokeMethod<bool>('syncPolicySnapshot', {
        'policyJson': jsonEncode(snapshot),
      });
      return res ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  Future<bool> _invokeBool(String method) async {
    try {
      final res = await _channel.invokeMethod<bool>(method);
      return res ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }
}
