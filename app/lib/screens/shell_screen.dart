import 'package:material_ui/material_ui.dart';

import '../services/riskguard_controller.dart';
import '../theme/risk_theme.dart';
import 'admin_gate_screen.dart';
import 'dashboard_screen.dart';
import 'lists_screen.dart';
import 'protection_screen.dart';
import 'time_control_screen.dart';

class ShellScreen extends StatefulWidget {
  final RiskGuardController controller;

  const ShellScreen({super.key, required this.controller});

  @override
  State<ShellScreen> createState() => _ShellScreenState();
}

class _ShellScreenState extends State<ShellScreen> {
  int _index = 0;

  @override
  void initState() {
    super.initState();
    widget.controller.addListener(_onUpdate);
    widget.controller.initialize();
  }

  @override
  void dispose() {
    widget.controller.removeListener(_onUpdate);
    super.dispose();
  }

  void _onUpdate() {
    if (mounted) setState(() {});
  }

  void _jumpToAdminGate() => setState(() => _index = 3);

  @override
  Widget build(BuildContext context) {
    final c = widget.controller;
    final screens = [
      DashboardScreen(controller: c, onOpenAdminGate: _jumpToAdminGate),
      ListsScreen(controller: c, onOpenAdminGate: _jumpToAdminGate),
      TimeControlScreen(controller: c, onOpenAdminGate: _jumpToAdminGate),
      AdminGateScreen(controller: c),
      ProtectionScreen(controller: c, onOpenAdminGate: _jumpToAdminGate),
    ];

    final isDesktop = MediaQuery.of(context).size.width >= 840;

    return Scaffold(
      appBar: AppBar(
        title: Row(
          children: [
            const Icon(Icons.shield_rounded, color: RiskColors.primaryLight),
            const SizedBox(width: 10),
            const Text(
              'RiskGuard',
              style: TextStyle(fontWeight: FontWeight.bold),
            ),
            const SizedBox(width: 8),
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
              decoration: BoxDecoration(
                color: RiskColors.primary.withValues(alpha: 0.16),
                borderRadius: BorderRadius.circular(6),
              ),
              child: const Text(
                'RISK TECHNOLOGIES',
                style: TextStyle(
                  fontSize: 10,
                  letterSpacing: 1.1,
                  fontWeight: FontWeight.w700,
                  color: RiskColors.primaryLight,
                ),
              ),
            ),
          ],
        ),
        actions: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12),
            child: ActionChip(
              avatar: Icon(
                c.isAdminUnlocked ? Icons.lock_open_rounded : Icons.lock_rounded,
                size: 16,
                color: c.isAdminUnlocked ? RiskColors.amber : RiskColors.emerald,
              ),
              label: Text(
                c.isAdminUnlocked ? 'Admin Unlocked' : 'Admin Locked',
                style: const TextStyle(fontSize: 12),
              ),
              onPressed: _jumpToAdminGate,
            ),
          ),
        ],
      ),
      body: isDesktop
          ? Row(
              children: [
                NavigationRail(
                  selectedIndex: _index,
                  onDestinationSelected: (i) => setState(() => _index = i),
                  labelType: NavigationRailLabelType.all,
                  destinations: const [
                    NavigationRailDestination(
                      icon: Icon(Icons.dashboard_rounded),
                      label: Text('Dashboard'),
                    ),
                    NavigationRailDestination(
                      icon: Icon(Icons.rule_folder_rounded),
                      label: Text('Block & Allow'),
                    ),
                    NavigationRailDestination(
                      icon: Icon(Icons.schedule_rounded),
                      label: Text('Time Limits'),
                    ),
                    NavigationRailDestination(
                      icon: Icon(Icons.admin_panel_settings_rounded),
                      label: Text('Admin Gate'),
                    ),
                    NavigationRailDestination(
                      icon: Icon(Icons.verified_user_rounded),
                      label: Text('Protection'),
                    ),
                  ],
                ),
                const VerticalDivider(width: 1, color: RiskColors.borderDark),
                Expanded(child: screens[_index]),
              ],
            )
          : screens[_index],
      bottomNavigationBar: isDesktop
          ? null
          : NavigationBar(
              selectedIndex: _index,
              onDestinationSelected: (i) => setState(() => _index = i),
              destinations: const [
                NavigationDestination(
                    icon: Icon(Icons.dashboard_rounded), label: 'Home'),
                NavigationDestination(
                    icon: Icon(Icons.rule_folder_rounded), label: 'Lists'),
                NavigationDestination(
                    icon: Icon(Icons.schedule_rounded), label: 'Time'),
                NavigationDestination(
                    icon: Icon(Icons.admin_panel_settings_rounded),
                    label: 'Admin'),
                NavigationDestination(
                    icon: Icon(Icons.verified_user_rounded), label: 'Guard'),
              ],
            ),
    );
  }
}
