import 'package:material_ui/material_ui.dart';

import '../models/riskguard_models.dart';
import '../services/riskguard_controller.dart';
import '../theme/risk_theme.dart';

class DashboardScreen extends StatefulWidget {
  final RiskGuardController controller;
  final VoidCallback onOpenAdminGate;

  const DashboardScreen({
    super.key,
    required this.controller,
    required this.onOpenAdminGate,
  });

  @override
  State<DashboardScreen> createState() => _DashboardScreenState();
}

class _DashboardScreenState extends State<DashboardScreen> {
  final TextEditingController _testInput = TextEditingController();
  EvaluationResult? _testResult;

  @override
  void dispose() {
    _testInput.dispose();
    super.dispose();
  }

  Future<void> _toggleConfig(AdminConfig next) async {
    final err = await widget.controller.updateConfig(next);
    if (err != null && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(err),
          backgroundColor: RiskColors.crimson,
          action: SnackBarAction(
            label: 'Admin Gate',
            textColor: Colors.white,
            onPressed: widget.onOpenAdminGate,
          ),
        ),
      );
    }
  }

  Future<void> _runTest() async {
    if (_testInput.text.trim().isEmpty) return;
    final res = await widget.controller.testSite(_testInput.text.trim());
    setState(() => _testResult = res);
  }

  @override
  Widget build(BuildContext context) {
    final c = widget.controller;
    final cfg = c.config;
    final activeCooldowns = c.pendingChanges
        .where((p) =>
            p.status == PendingChangeStatus.waiting ||
            p.status == PendingChangeStatus.windowOpen)
        .toList();

    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        // Hero Shield Banner
        Container(
          padding: const EdgeInsets.all(22),
          decoration: BoxDecoration(
            gradient: const LinearGradient(
              colors: [Color(0xFF0E2A47), Color(0xFF12385E)],
              begin: Alignment.topLeft,
              end: Alignment.bottomRight,
            ),
            borderRadius: BorderRadius.circular(16),
            border: Border.all(
              color: cfg.adultShieldEnabled
                  ? RiskColors.emerald.withValues(alpha: 0.6)
                  : RiskColors.amber,
            ),
          ),
          child: Row(
            children: [
              Container(
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: (cfg.adultShieldEnabled
                          ? RiskColors.emerald
                          : RiskColors.amber)
                      .withValues(alpha: 0.18),
                  shape: BoxShape.circle,
                ),
                child: Icon(
                  cfg.adultShieldEnabled
                      ? Icons.verified_user_rounded
                      : Icons.shield_outlined,
                  color: cfg.adultShieldEnabled
                      ? RiskColors.emerald
                      : RiskColors.amber,
                  size: 36,
                ),
              ),
              const SizedBox(width: 18),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(
                      'RISK TECHNOLOGIES • RISKGUARD',
                      style: TextStyle(
                        fontSize: 11,
                        letterSpacing: 1.4,
                        fontWeight: FontWeight.w700,
                        color: RiskColors.primaryLight,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      cfg.adultShieldEnabled
                          ? 'Full Adult Content & Usage Shield Active'
                          : 'Adult Shield Paused (Admin Override)',
                      style: const TextStyle(
                        fontSize: 20,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                    const SizedBox(height: 6),
                    Wrap(
                      spacing: 12,
                      runSpacing: 6,
                      children: [
                        _StatusChip(
                          label: c.daemonConnected
                              ? 'Desktop Daemon Connected'
                              : 'Embedded / Mobile Engine',
                          color: c.daemonConnected
                              ? RiskColors.emerald
                              : RiskColors.primaryLight,
                        ),
                        _StatusChip(
                          label: c.isAdminUnlocked
                              ? 'Admin Unlocked (${c.activeSession!.remainingSeconds ~/ 60}m left)'
                              : 'Admin Locked',
                          color: c.isAdminUnlocked
                              ? RiskColors.amber
                              : RiskColors.emerald,
                        ),
                        _StatusChip(
                          label: cfg.uninstallLocked
                              ? 'Uninstall Protected'
                              : 'Uninstall Unlocked',
                          color: cfg.uninstallLocked
                              ? RiskColors.emerald
                              : RiskColors.crimson,
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),

        if (activeCooldowns.isNotEmpty) ...[
          const SizedBox(height: 16),
          Card(
            color: RiskColors.amber.withValues(alpha: 0.12),
            child: ListTile(
              leading: const Icon(Icons.hourglass_top_rounded,
                  color: RiskColors.amber),
              title: Text(
                activeCooldowns.first.status == PendingChangeStatus.windowOpen
                    ? '24-Hour Wait Complete — Confirmation Window Open'
                    : '24-Hour Admin Cooldown Active: ${_fmtSeconds(activeCooldowns.first.remainingSeconds)} left',
                style: const TextStyle(fontWeight: FontWeight.w600),
              ),
              subtitle: Text(activeCooldowns.first.actionSummary),
              trailing: TextButton(
                onPressed: widget.onOpenAdminGate,
                child: const Text('Manage'),
              ),
            ),
          ),
        ],

        const SizedBox(height: 20),

        // Metric Summary Row
        Wrap(
          spacing: 12,
          runSpacing: 12,
          children: [
            _MetricCard(
              title: 'Adult Shield Pack',
              value: '${c.bundledAdultDomainCount}+ sites / ${c.bundledAdultKeywordCount}+ keywords',
              icon: Icons.security_rounded,
              color: RiskColors.emerald,
            ),
            _MetricCard(
              title: 'Custom Lists',
              value: '${c.siteRules.length} Sites • ${c.keywordRules.length} Keywords • ${c.appRules.length} Apps',
              icon: Icons.rule_folder_rounded,
              color: RiskColors.primaryLight,
            ),
            _MetricCard(
              title: 'Time Controls',
              value: '${c.schedules.length} Schedules • ${c.quotas.length} Daily Quotas',
              icon: Icons.schedule_rounded,
              color: RiskColors.amber,
            ),
          ],
        ),

        const SizedBox(height: 20),

        // Core Protection Switches
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Adult Content & Filtering Controls',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 4),
                const Text(
                  'Enabling stricter protection applies immediately. Disabling requires Admin Mode (24h wait or long-text typing).',
                  style: TextStyle(color: RiskColors.textSecondary, fontSize: 12),
                ),
                const Divider(height: 24),
                SwitchListTile(
                  title: const Text('Adult Content Shield'),
                  subtitle: const Text(
                      'Blocks curated adult domains, subdomains, and explicit keywords'),
                  value: cfg.adultShieldEnabled,
                  onChanged: (v) =>
                      _toggleConfig(cfg.copyWith(adultShieldEnabled: v)),
                ),
                SwitchListTile(
                  title: const Text('Enforce SafeSearch & YouTube Restricted Mode'),
                  subtitle: const Text(
                      'Redirects Google, Bing, DuckDuckGo, and YouTube to strict SafeSearch'),
                  value: cfg.safesearchEnabled,
                  onChanged: (v) =>
                      _toggleConfig(cfg.copyWith(safesearchEnabled: v)),
                ),
                SwitchListTile(
                  title: const Text('Block Public DoH / DoT Bypass Resolvers'),
                  subtitle: const Text(
                      'Prevents browsers from bypassing RiskGuard DNS filtering'),
                  value: cfg.dohBlockEnabled,
                  onChanged: (v) =>
                      _toggleConfig(cfg.copyWith(dohBlockEnabled: v)),
                ),
                SwitchListTile(
                  title: const Text('Strict Whitelist-Only Mode'),
                  subtitle: const Text(
                      'Block ALL sites and apps except explicitly whitelisted entries'),
                  value: cfg.strictWhitelistMode,
                  onChanged: (v) =>
                      _toggleConfig(cfg.copyWith(strictWhitelistMode: v)),
                ),
              ],
            ),
          ),
        ),

        const SizedBox(height: 20),

        // Quick Live Policy Tester
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Live Policy Tester',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        key: const Key('policy_tester_input'),
                        controller: _testInput,
                        decoration: const InputDecoration(
                          hintText:
                              'Enter a domain, URL, or search phrase (e.g., pornhub.com, wikipedia.org)',
                        ),
                        onSubmitted: (_) => _runTest(),
                      ),
                    ),
                    const SizedBox(width: 10),
                    ElevatedButton(
                      key: const Key('policy_tester_btn'),
                      onPressed: _runTest,
                      child: const Text('Test'),
                    ),
                  ],
                ),
                if (_testResult != null) ...[
                  const SizedBox(height: 12),
                  Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: (_testResult!.allowed
                              ? RiskColors.emerald
                              : RiskColors.crimson)
                          .withValues(alpha: 0.15),
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(
                        color: _testResult!.allowed
                            ? RiskColors.emerald
                            : RiskColors.crimson,
                      ),
                    ),
                    child: Row(
                      children: [
                        Icon(
                          _testResult!.allowed
                              ? Icons.check_circle_rounded
                              : Icons.block_rounded,
                          color: _testResult!.allowed
                              ? RiskColors.emerald
                              : RiskColors.crimson,
                        ),
                        const SizedBox(width: 10),
                        Expanded(
                          child: Text(
                            _testResult!.allowed
                                ? 'ALLOWED${_testResult!.safesearchRedirect != null ? ' (SafeSearch → ${_testResult!.safesearchRedirect})' : ''}'
                                : 'BLOCKED — Reason: ${_testResult!.reason} (${_testResult!.matchedRule ?? ''})',
                            style: const TextStyle(fontWeight: FontWeight.w600),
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

class _StatusChip extends StatelessWidget {
  final String label;
  final Color color;
  const _StatusChip({required this.label, required this.color});

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.18),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: color.withValues(alpha: 0.5)),
      ),
      child: Text(
        label,
        style: TextStyle(
            color: color, fontSize: 12, fontWeight: FontWeight.w600),
      ),
    );
  }
}

class _MetricCard extends StatelessWidget {
  final String title;
  final String value;
  final IconData icon;
  final Color color;
  const _MetricCard({
    required this.title,
    required this.value,
    required this.icon,
    required this.color,
  });

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      width: 280,
      child: Card(
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Row(
            children: [
              Icon(icon, color: color, size: 28),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(title,
                        style: const TextStyle(
                            color: RiskColors.textSecondary, fontSize: 12)),
                    const SizedBox(height: 4),
                    Text(value,
                        style: const TextStyle(
                            fontWeight: FontWeight.bold, fontSize: 14)),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
