import 'package:material_ui/material_ui.dart';

import '../models/riskguard_models.dart';
import '../services/riskguard_controller.dart';
import '../theme/risk_theme.dart';
import '../widgets/anti_cheat_typing_widget.dart';

class AdminGateScreen extends StatefulWidget {
  final RiskGuardController controller;

  const AdminGateScreen({super.key, required this.controller});

  @override
  State<AdminGateScreen> createState() => _AdminGateScreenState();
}

class _AdminGateScreenState extends State<AdminGateScreen> {
  final _pinController = TextEditingController();
  final _reasonController =
      TextEditingController(text: 'Modify RiskGuard admin policy');

  @override
  void dispose() {
    _pinController.dispose();
    _reasonController.dispose();
    super.dispose();
  }

  void _snack(String? err, String ok) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(err ?? ok),
        backgroundColor: err != null ? RiskColors.crimson : RiskColors.emerald,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final c = widget.controller;
    final cfg = c.config;

    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        // Admin Session Banner
        Card(
          color: c.isAdminUnlocked
              ? RiskColors.amber.withValues(alpha: 0.14)
              : RiskColors.cardDark,
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Row(
              children: [
                Icon(
                  c.isAdminUnlocked
                      ? Icons.lock_open_rounded
                      : Icons.admin_panel_settings_rounded,
                  color: c.isAdminUnlocked
                      ? RiskColors.amber
                      : RiskColors.primaryLight,
                  size: 32,
                ),
                const SizedBox(width: 14),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        c.isAdminUnlocked
                            ? 'Admin Mode UNLOCKED (${_fmtSeconds(c.activeSession!.remainingSeconds)} remaining)'
                            : cfg.pinConfigured
                                ? 'Admin Mode LOCKED'
                                : 'Admin PIN Setup Required',
                        style: const TextStyle(
                            fontSize: 18, fontWeight: FontWeight.bold),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        c.isAdminUnlocked
                            ? 'Unlocked via ${c.activeSession!.unlockedVia}. You may now modify whitelists, remove blocks, or issue an Uninstall Token.'
                            : 'Weakening any protection requires verifying your Admin PIN and completing either the 24-Hour Wait or Long-Text Typing challenge.',
                        style: const TextStyle(
                            color: RiskColors.textSecondary, fontSize: 13),
                      ),
                    ],
                  ),
                ),
                if (c.isAdminUnlocked)
                  ElevatedButton.icon(
                    style: ElevatedButton.styleFrom(
                        backgroundColor: RiskColors.crimson),
                    onPressed: () async {
                      await c.lockAdminSession();
                      _snack(null, 'Admin Mode locked immediately.');
                    },
                    icon: const Icon(Icons.lock_rounded),
                    label: const Text('Lock Now'),
                  ),
              ],
            ),
          ),
        ),

        const SizedBox(height: 16),

        // First-Run PIN Setup
        if (!cfg.pinConfigured)
          Card(
            child: Padding(
              padding: const EdgeInsets.all(18),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text('Step 1: Create RiskGuard Admin PIN / Passphrase',
                      style:
                          TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
                  const SizedBox(height: 10),
                  TextField(
                    key: const Key('admin_pin_input'),
                    controller: _pinController,
                    obscureText: true,
                    decoration: const InputDecoration(
                      labelText: 'Admin PIN / Passphrase (min 4 chars)',
                    ),
                  ),
                  const SizedBox(height: 12),
                  ElevatedButton.icon(
                    key: const Key('save_admin_pin_btn'),
                    icon: const Icon(Icons.key_rounded),
                    label: const Text('Save Admin PIN & Activate Lock'),
                    onPressed: () async {
                      final err = await c.setAdminPin(_pinController.text);
                      if (err == null) _pinController.clear();
                      _snack(err, 'Admin PIN saved. Admin Mode is now locked.');
                    },
                  ),
                ],
              ),
            ),
          ),

        // Active Typing Challenge UI (if started)
        if (c.activeTypingChallenge != null) ...[
          const SizedBox(height: 16),
          AntiCheatTypingChallengeWidget(
            challenge: c.activeTypingChallenge!,
            onCancel: c.cancelTypingChallenge,
            onSubmit: ({
              required typedText,
              required keystrokes,
              required mistakeCount,
              required focusLostCount,
            }) async {
              final err = await c.submitTypingChallenge(
                typedText: typedText,
                keystrokes: keystrokes,
                mistakeCount: mistakeCount,
                focusLostCount: focusLostCount,
              );
              if (err == null) {
                _snack(null, 'Manual typing verified! Admin Mode unlocked.');
              }
              return err;
            },
          ),
        ],

        // Unlock Gate Options (when PIN configured and locked)
        if (cfg.pinConfigured &&
            !c.isAdminUnlocked &&
            c.activeTypingChallenge == null) ...[
          const SizedBox(height: 16),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(18),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text('Unlock Admin Mode',
                      style:
                          TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
                  const SizedBox(height: 10),
                  TextField(
                    key: const Key('unlock_pin_input'),
                    controller: _pinController,
                    obscureText: true,
                    decoration: const InputDecoration(
                      labelText: 'Enter Admin PIN / Passphrase',
                    ),
                  ),
                  const SizedBox(height: 10),
                  TextField(
                    controller: _reasonController,
                    decoration: const InputDecoration(
                      labelText: 'Reason for Admin Change (logged in Audit Trail)',
                    ),
                  ),
                  const SizedBox(height: 16),
                  Wrap(
                    spacing: 12,
                    runSpacing: 12,
                    children: [
                      if (cfg.gateMode != GateMode.typingOnly)
                        ElevatedButton.icon(
                          key: const Key('start_24h_wait_btn'),
                          style: ElevatedButton.styleFrom(
                              backgroundColor: RiskColors.amber,
                              foregroundColor: Colors.black),
                          icon: const Icon(Icons.hourglass_top_rounded),
                          label: Text(
                            'Start ${cfg.cooldownSeconds ~/ 3600}-Hour Wait',
                          ),
                          onPressed: () async {
                            final err = await c.startCooldownUnlock(
                              _pinController.text,
                              _reasonController.text,
                            );
                            _snack(err,
                                'Cooldown started. Anti-clock-tamper timer running.');
                          },
                        ),
                      if (cfg.gateMode != GateMode.waitOnly)
                        ElevatedButton.icon(
                          key: const Key('start_typing_challenge_btn'),
                          icon: const Icon(Icons.keyboard_alt_rounded),
                          label: Text(
                            'Start Long-Text Typing (${cfg.typingLength} chars)',
                          ),
                          onPressed: () async {
                            final err = await c
                                .startTypingChallenge(_pinController.text);
                            if (err != null) _snack(err, '');
                          },
                        ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        ],

        // Active / Recent 24-Hour Cooldown Requests
        if (c.pendingChanges.isNotEmpty) ...[
          const SizedBox(height: 20),
          const Text('24-Hour Cooldown Requests',
              style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
          const SizedBox(height: 8),
          ...c.pendingChanges.map((p) {
            final isWaiting = p.status == PendingChangeStatus.waiting;
            final isOpen = p.status == PendingChangeStatus.windowOpen;
            return Card(
              child: ListTile(
                leading: Icon(
                  isOpen
                      ? Icons.check_circle_rounded
                      : isWaiting
                          ? Icons.hourglass_bottom_rounded
                          : Icons.history_rounded,
                  color: isOpen
                      ? RiskColors.emerald
                      : isWaiting
                          ? RiskColors.amber
                          : RiskColors.textSecondary,
                ),
                title: Text(p.actionSummary,
                    style: const TextStyle(fontWeight: FontWeight.w600)),
                subtitle: Text(
                  isWaiting
                      ? 'WAITING • ${_fmtSeconds(p.remainingSeconds)} remaining'
                      : 'STATUS: ${p.status.name.toUpperCase()}',
                ),
                trailing: Wrap(
                  spacing: 8,
                  children: [
                    if (isWaiting)
                      TextButton(
                        onPressed: () async {
                          final err = await c.cancelPendingChange(p.id);
                          _snack(err, 'Request cancelled — staying protected.');
                        },
                        child: const Text('Cancel'),
                      ),
                    if (isOpen)
                      ElevatedButton(
                        onPressed: () async {
                          final err = await c.claimCooldownSession(
                              _pinController.text, p.id);
                          _snack(err, 'Admin session unlocked!');
                        },
                        child: const Text('Claim Session'),
                      ),
                  ],
                ),
              ),
            );
          }),
        ],

        const SizedBox(height: 20),

        // Gate Policy Settings
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Admin Gate Friction Policy',
                    style:
                        TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
                const SizedBox(height: 6),
                const Text(
                  'Configure whether weakening changes require a 24-hour wait, long-text typing, either, or both.',
                  style:
                      TextStyle(color: RiskColors.textSecondary, fontSize: 12),
                ),
                const SizedBox(height: 14),
                DropdownButtonFormField<GateMode>(
                  initialValue: cfg.gateMode,
                  decoration:
                      const InputDecoration(labelText: 'Required Admin Gate'),
                  items: const [
                    DropdownMenuItem(
                        value: GateMode.either,
                        child: Text('Either: 24-Hour Wait OR Long-Text Typing')),
                    DropdownMenuItem(
                        value: GateMode.waitOnly,
                        child: Text('Strict: 24-Hour Wait ONLY')),
                    DropdownMenuItem(
                        value: GateMode.typingOnly,
                        child: Text('Long-Text Typing ONLY')),
                    DropdownMenuItem(
                        value: GateMode.both,
                        child: Text('Maximum Lock: 24-Hour Wait AND Typing')),
                  ],
                  onChanged: (v) async {
                    if (v != null) {
                      final err =
                          await c.updateConfig(cfg.copyWith(gateMode: v));
                      _snack(err, 'Gate policy updated.');
                    }
                  },
                ),
                const SizedBox(height: 12),
                DropdownButtonFormField<int>(
                  initialValue: cfg.cooldownSeconds,
                  decoration: const InputDecoration(
                      labelText: 'Cooldown Wait Duration'),
                  items: const [
                    DropdownMenuItem(value: 3600, child: Text('1 Hour')),
                    DropdownMenuItem(value: 21600, child: Text('6 Hours')),
                    DropdownMenuItem(value: 43200, child: Text('12 Hours')),
                    DropdownMenuItem(
                        value: 86400, child: Text('24 Hours (Recommended)')),
                    DropdownMenuItem(value: 172800, child: Text('48 Hours')),
                    DropdownMenuItem(value: 604800, child: Text('7 Days')),
                  ],
                  onChanged: (v) async {
                    if (v != null) {
                      final err = await c
                          .updateConfig(cfg.copyWith(cooldownSeconds: v));
                      _snack(err, 'Cooldown duration updated.');
                    }
                  },
                ),
                const SizedBox(height: 12),
                DropdownButtonFormField<int>(
                  initialValue: cfg.typingLength,
                  decoration: const InputDecoration(
                      labelText: 'Long-Text Typing Length'),
                  items: const [
                    DropdownMenuItem(value: 500, child: Text('500 characters')),
                    DropdownMenuItem(
                        value: 1000,
                        child: Text('1,000 characters (Recommended)')),
                    DropdownMenuItem(
                        value: 1500, child: Text('1,500 characters')),
                    DropdownMenuItem(
                        value: 2500, child: Text('2,500 characters (Extreme)')),
                  ],
                  onChanged: (v) async {
                    if (v != null) {
                      final err =
                          await c.updateConfig(cfg.copyWith(typingLength: v));
                      _snack(err, 'Typing length updated.');
                    }
                  },
                ),
                const SizedBox(height: 12),
                DropdownButtonFormField<TypingMode>(
                  initialValue: cfg.typingMode,
                  decoration:
                      const InputDecoration(labelText: 'Typing Challenge Style'),
                  items: const [
                    DropdownMenuItem(
                        value: TypingMode.prose,
                        child: Text('Mindful Prose Paragraphs + Nonce')),
                    DropdownMenuItem(
                        value: TypingMode.highEntropy,
                        child: Text('High-Entropy Mixed Case & Symbols')),
                  ],
                  onChanged: (v) async {
                    if (v != null) {
                      final err =
                          await c.updateConfig(cfg.copyWith(typingMode: v));
                      _snack(err, 'Typing challenge style updated.');
                    }
                  },
                ),
                const SizedBox(height: 8),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text('Allow Immediate Tightening'),
                  subtitle: const Text(
                      'Let users add new blocks or stricter limits without waiting'),
                  value: cfg.allowImmediateTighten,
                  onChanged: (v) async {
                    final err = await c
                        .updateConfig(cfg.copyWith(allowImmediateTighten: v));
                    _snack(err, 'Tightening policy updated.');
                  },
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  String _fmtSeconds(int total) {
    final h = total ~/ 3600;
    final m = (total % 3600) ~/ 60;
    final s = total % 60;
    return '${h}h ${m}m ${s}s';
  }
}
