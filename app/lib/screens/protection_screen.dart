import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../services/riskguard_controller.dart';
import '../theme/risk_theme.dart';

class ProtectionScreen extends StatelessWidget {
  final RiskGuardController controller;
  final VoidCallback onOpenAdminGate;

  const ProtectionScreen({
    super.key,
    required this.controller,
    required this.onOpenAdminGate,
  });

  @override
  Widget build(BuildContext context) {
    final c = controller;
    final isAndroid = !kIsWeb && Platform.isAndroid;
    final isIos = !kIsWeb && Platform.isIOS;

    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        // Uninstall Protection Lock Card
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Icon(
                      c.config.uninstallLocked
                          ? Icons.lock_rounded
                          : Icons.lock_open_rounded,
                      color: c.config.uninstallLocked
                          ? RiskColors.emerald
                          : RiskColors.crimson,
                      size: 28,
                    ),
                    const SizedBox(width: 12),
                    const Expanded(
                      child: Text(
                        'Uninstall Protection & Tamper Defense',
                        style: TextStyle(
                            fontSize: 18, fontWeight: FontWeight.bold),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                const Text(
                  'Uninstalling RiskGuard or stopping its background enforcement service requires a signed 15-minute Uninstall Token issued only after completing Admin Mode verification (24-Hour Wait or Long-Text Typing).',
                  style:
                      TextStyle(color: RiskColors.textSecondary, fontSize: 13),
                ),
                const SizedBox(height: 14),
                Wrap(
                  spacing: 12,
                  runSpacing: 10,
                  children: [
                    ElevatedButton.icon(
                      icon: const Icon(Icons.vpn_key_rounded),
                      label: const Text('Issue Signed Uninstall Token'),
                      onPressed: () async {
                        final err = await c.issueUninstallToken();
                        if (context.mounted) {
                          ScaffoldMessenger.of(context).showSnackBar(
                            SnackBar(
                              content: Text(err ??
                                  '15-minute signed Uninstall Token issued.'),
                              backgroundColor: err != null
                                  ? RiskColors.crimson
                                  : RiskColors.emerald,
                              action: err != null
                                  ? SnackBarAction(
                                      label: 'Admin Gate',
                                      textColor: Colors.white,
                                      onPressed: onOpenAdminGate,
                                    )
                                  : null,
                            ),
                          );
                        }
                      },
                    ),
                    OutlinedButton.icon(
                      icon: const Icon(Icons.refresh_rounded),
                      label: const Text('Refresh Native Shield Status'),
                      onPressed: c.refreshNativeStatus,
                    ),
                  ],
                ),
                if (c.latestUninstallToken != null) ...[
                  const SizedBox(height: 14),
                  Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: RiskColors.bgDark,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(color: RiskColors.amber),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text(
                          'Active 15-Minute Uninstall Token (use with riskguard-cli / OS uninstaller):',
                          style: TextStyle(
                              color: RiskColors.amber,
                              fontWeight: FontWeight.bold,
                              fontSize: 12),
                        ),
                        const SizedBox(height: 6),
                        SelectableText(
                          jsonEncode(c.latestUninstallToken!.toJson()),
                          style: const TextStyle(
                              fontFamily: 'monospace', fontSize: 11),
                        ),
                        Align(
                          alignment: Alignment.centerRight,
                          child: TextButton.icon(
                            icon: const Icon(Icons.copy, size: 16),
                            label: const Text('Copy Token JSON'),
                            onPressed: () {
                              Clipboard.setData(ClipboardData(
                                text: jsonEncode(
                                    c.latestUninstallToken!.toJson()),
                              ));
                            },
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),

        const SizedBox(height: 16),

        // Platform Enforcement Setup Checklist
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  isAndroid
                      ? 'Android Native Enforcement & Uninstall Guard'
                      : isIos
                          ? 'iOS Screen Time & NetworkExtension Setup'
                          : 'Desktop Privileged Service & Browser Lock',
                  style: const TextStyle(
                      fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 12),
                if (isAndroid) ...[
                  _CheckRow(
                    title: 'Local VPN DNS/SNI Content Shield',
                    subtitle: 'Blocks adult sites & enforces SafeSearch system-wide',
                    enabled: c.nativeStatus.vpnActive,
                    actionLabel: 'Enable VPN',
                    onAction: () async {
                      await c.nativeBridge.startVpnShield();
                      await c.refreshNativeStatus();
                    },
                  ),
                  _CheckRow(
                    title: 'Accessibility App, Keyword & Settings Guard',
                    subtitle:
                        'Blocks scheduled apps, browser keywords, and Settings → Uninstall',
                    enabled: c.nativeStatus.accessibilityEnabled,
                    actionLabel: 'Configure',
                    onAction: c.nativeBridge.openAccessibilitySettings,
                  ),
                  _CheckRow(
                    title: 'Usage Access (Daily App Quotas)',
                    subtitle: 'Measures accurate foreground app minutes per day',
                    enabled: c.nativeStatus.usageStatsEnabled,
                    actionLabel: 'Grant',
                    onAction: c.nativeBridge.openUsageStatsSettings,
                  ),
                  _CheckRow(
                    title: 'Device Admin Uninstall Lock',
                    subtitle: 'Prevents direct uninstallation without Admin Unlock',
                    enabled: c.nativeStatus.deviceAdminEnabled,
                    actionLabel: 'Activate',
                    onAction: c.nativeBridge.requestDeviceAdminLock,
                  ),
                ] else if (isIos) ...[
                  _CheckRow(
                    title: 'Apple FamilyControls & ManagedSettings',
                    subtitle:
                        'Shields apps/web domains and locks app removal (requires Apple FamilyControls entitlement)',
                    enabled: c.nativeStatus.iosFamilyControlsAuthorized,
                    actionLabel: 'Authorize',
                    onAction: c.nativeBridge.requestDeviceAdminLock,
                  ),
                ] else ...[
                  _CheckRow(
                    title: 'RiskGuard Privileged Daemon (riskguard-daemon)',
                    subtitle:
                        'Runs as systemd / Windows Service / macOS LaunchDaemon with DNS filter & process guard',
                    enabled: c.daemonConnected,
                    actionLabel: 'Reconnect',
                    onAction: c.initialize,
                  ),
                  _CheckRow(
                    title: 'HMAC-SHA256 Policy Seal & Hash-Chained Audit Log',
                    subtitle: 'Detects offline tampering with rules or logs',
                    enabled: c.integrityOk,
                    actionLabel: 'Verified',
                    onAction: c.initialize,
                  ),
                ],
              ],
            ),
          ),
        ),

        const SizedBox(height: 16),

        // Hash-Chained Audit Trail
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Tamper & Enforcement Audit Trail',
                    style:
                        TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
                const SizedBox(height: 10),
                if (c.auditLog.isEmpty)
                  const Text('No audit entries yet.',
                      style: TextStyle(color: RiskColors.textSecondary))
                else
                  ...c.auditLog.take(25).map(
                        (e) => ListTile(
                          dense: true,
                          contentPadding: EdgeInsets.zero,
                          leading: Icon(
                            e.category == 'tamper' || e.category == 'block'
                                ? Icons.warning_amber_rounded
                                : Icons.fact_check_rounded,
                            color: e.category == 'tamper'
                                ? RiskColors.crimson
                                : e.category == 'block'
                                    ? RiskColors.amber
                                    : RiskColors.primaryLight,
                            size: 20,
                          ),
                          title: Text('[${e.category.toUpperCase()}] ${e.action}',
                              style: const TextStyle(
                                  fontWeight: FontWeight.w600, fontSize: 13)),
                          subtitle: Text(e.details,
                              style: const TextStyle(fontSize: 12)),
                        ),
                      ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class _CheckRow extends StatelessWidget {
  final String title;
  final String subtitle;
  final bool enabled;
  final String actionLabel;
  final Future<void> Function() onAction;

  const _CheckRow({
    required this.title,
    required this.subtitle,
    required this.enabled,
    required this.actionLabel,
    required this.onAction,
  });

  @override
  Widget build(BuildContext context) {
    return ListTile(
      contentPadding: EdgeInsets.zero,
      leading: Icon(
        enabled ? Icons.check_circle_rounded : Icons.radio_button_unchecked,
        color: enabled ? RiskColors.emerald : RiskColors.amber,
      ),
      title: Text(title, style: const TextStyle(fontWeight: FontWeight.w600)),
      subtitle: Text(subtitle, style: const TextStyle(fontSize: 12)),
      trailing: OutlinedButton(
        onPressed: onAction,
        child: Text(actionLabel),
      ),
    );
  }
}
