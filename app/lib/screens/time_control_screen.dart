import 'dart:math';

import 'package:material_ui/material_ui.dart';

import '../models/riskguard_models.dart';
import '../services/riskguard_controller.dart';
import '../theme/risk_theme.dart';

class TimeControlScreen extends StatefulWidget {
  final RiskGuardController controller;
  final VoidCallback onOpenAdminGate;

  const TimeControlScreen({
    super.key,
    required this.controller,
    required this.onOpenAdminGate,
  });

  @override
  State<TimeControlScreen> createState() => _TimeControlScreenState();
}

class _TimeControlScreenState extends State<TimeControlScreen> {
  // Schedule form
  final _schedName = TextEditingController(text: 'Bedtime Lockdown');
  final _schedTarget = TextEditingController(text: 'discord');
  TargetType _schedTargetType = TargetType.app;
  ScheduleMode _schedMode = ScheduleMode.blockDuring;
  int _daysMask = 0x7F; // Mon-Sun
  TimeOfDay _startTime = const TimeOfDay(hour: 22, minute: 30);
  TimeOfDay _endTime = const TimeOfDay(hour: 6, minute: 30);

  // Quota form
  final _quotaTarget = TextEditingController(text: 'youtube.com');
  TargetType _quotaTargetType = TargetType.site;
  int _quotaMinutes = 30;

  static const _dayLabels = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

  @override
  void dispose() {
    _schedName.dispose();
    _schedTarget.dispose();
    _quotaTarget.dispose();
    super.dispose();
  }

  void _showResult(String? err, String ok) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(err ?? ok),
        backgroundColor: err != null ? RiskColors.crimson : RiskColors.emerald,
        action: err != null
            ? SnackBarAction(
                label: 'Admin Gate',
                textColor: Colors.white,
                onPressed: widget.onOpenAdminGate,
              )
            : null,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final c = widget.controller;
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        // Weekly Schedule Builder
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Create Time-Based Schedule',
                    style:
                        TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
                const SizedBox(height: 6),
                const Text(
                  'Block or allow apps and sites during specific hours (supports overnight/cross-midnight ranges).',
                  style:
                      TextStyle(color: RiskColors.textSecondary, fontSize: 12),
                ),
                const SizedBox(height: 12),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _schedName,
                        decoration:
                            const InputDecoration(labelText: 'Schedule Name'),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: TextField(
                        controller: _schedTarget,
                        decoration: const InputDecoration(
                          labelText: 'Target App / Site / * (Global)',
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: List.generate(7, (idx) {
                    final bit = 1 << idx;
                    final selected = (_daysMask & bit) != 0;
                    return FilterChip(
                      label: Text(_dayLabels[idx]),
                      selected: selected,
                      onSelected: (v) {
                        setState(() {
                          if (v) {
                            _daysMask |= bit;
                          } else {
                            _daysMask &= ~bit;
                          }
                        });
                      },
                    );
                  }),
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 12,
                  runSpacing: 12,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    DropdownButton<TargetType>(
                      value: _schedTargetType,
                      items: TargetType.values
                          .map((t) => DropdownMenuItem(
                              value: t, child: Text(t.name.toUpperCase())))
                          .toList(),
                      onChanged: (v) {
                        if (v != null) setState(() => _schedTargetType = v);
                      },
                    ),
                    SegmentedButton<ScheduleMode>(
                      segments: const [
                        ButtonSegment(
                            value: ScheduleMode.blockDuring,
                            label: Text('Block During')),
                        ButtonSegment(
                            value: ScheduleMode.allowOnlyDuring,
                            label: Text('Allow Only During')),
                      ],
                      selected: {_schedMode},
                      onSelectionChanged: (s) =>
                          setState(() => _schedMode = s.first),
                    ),
                    OutlinedButton.icon(
                      icon: const Icon(Icons.access_time),
                      label: Text('Start: ${_startTime.format(context)}'),
                      onPressed: () async {
                        final picked = await showTimePicker(
                            context: context, initialTime: _startTime);
                        if (picked != null) setState(() => _startTime = picked);
                      },
                    ),
                    OutlinedButton.icon(
                      icon: const Icon(Icons.access_time_filled),
                      label: Text('End: ${_endTime.format(context)}'),
                      onPressed: () async {
                        final picked = await showTimePicker(
                            context: context, initialTime: _endTime);
                        if (picked != null) setState(() => _endTime = picked);
                      },
                    ),
                    ElevatedButton.icon(
                      icon: const Icon(Icons.add_alarm_rounded),
                      label: const Text('Add Schedule'),
                      onPressed: () async {
                        final rule = ScheduleRule(
                          id: 'sched_${Random().nextInt(999999)}',
                          name: _schedName.text.trim().isEmpty
                              ? 'Schedule'
                              : _schedName.text.trim(),
                          daysMask: _daysMask == 0 ? 0x7F : _daysMask,
                          startMinute: _startTime.hour * 60 + _startTime.minute,
                          endMinute: _endTime.hour * 60 + _endTime.minute,
                          mode: _schedMode,
                          targetType: _schedTargetType,
                          targetIdentifier: _schedTarget.text.trim(),
                        );
                        final err = await c.addSchedule(rule);
                        _showResult(err, 'Schedule added.');
                      },
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        ...c.schedules.map(
          (s) => Card(
            child: ListTile(
              leading: const Icon(Icons.schedule_rounded,
                  color: RiskColors.primaryLight),
              title: Text('${s.name} • ${s.formattedWindow}',
                  style: const TextStyle(fontWeight: FontWeight.w600)),
              subtitle: Text(
                '${s.mode == ScheduleMode.blockDuring ? 'BLOCK DURING' : 'ALLOW ONLY DURING'} • ${s.targetType.name}: ${s.targetIdentifier}',
              ),
              trailing: IconButton(
                icon: const Icon(Icons.delete_outline),
                onPressed: () async {
                  final err = await c.removeSchedule(s.id);
                  _showResult(err, 'Schedule removed.');
                },
              ),
            ),
          ),
        ),

        const SizedBox(height: 24),

        // Daily Usage Quotas
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Create Daily Usage Time Limit (Quota)',
                    style:
                        TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
                const SizedBox(height: 12),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _quotaTarget,
                        decoration: const InputDecoration(
                          labelText: 'App or Site Identifier',
                          hintText: 'e.g., com.instagram.android, youtube.com',
                        ),
                      ),
                    ),
                    const SizedBox(width: 12),
                    DropdownButton<TargetType>(
                      value: _quotaTargetType,
                      items: const [
                        DropdownMenuItem(
                            value: TargetType.app, child: Text('APP')),
                        DropdownMenuItem(
                            value: TargetType.site, child: Text('SITE')),
                      ],
                      onChanged: (v) {
                        if (v != null) setState(() => _quotaTargetType = v);
                      },
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Row(
                  children: [
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text('Daily Budget: $_quotaMinutes minutes/day',
                              style:
                                  const TextStyle(fontWeight: FontWeight.w600)),
                          Slider(
                            min: 5,
                            max: 240,
                            divisions: 47,
                            value: _quotaMinutes.toDouble(),
                            onChanged: (v) =>
                                setState(() => _quotaMinutes = v.round()),
                          ),
                        ],
                      ),
                    ),
                    ElevatedButton.icon(
                      icon: const Icon(Icons.timer_rounded),
                      label: const Text('Set Limit'),
                      onPressed: () async {
                        final rule = QuotaRule(
                          id: 'quota_${Random().nextInt(999999)}',
                          targetType: _quotaTargetType,
                          targetIdentifier: _quotaTarget.text.trim(),
                          dailyLimitSeconds: _quotaMinutes * 60,
                        );
                        final err = await c.addQuota(rule);
                        _showResult(err, 'Daily usage limit saved.');
                      },
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        ...c.quotas.map(
          (q) => Card(
            child: ListTile(
              leading:
                  const Icon(Icons.hourglass_bottom_rounded, color: RiskColors.amber),
              title: Text(q.targetIdentifier,
                  style: const TextStyle(fontWeight: FontWeight.w600)),
              subtitle: Text(
                  '${q.targetType.name.toUpperCase()} • Max ${q.dailyLimitSeconds ~/ 60} min/day (resets at ${q.resetHour}:00)'),
              trailing: IconButton(
                icon: const Icon(Icons.delete_outline),
                onPressed: () async {
                  final err = await c.removeQuota(q.id);
                  _showResult(err, 'Daily limit removed.');
                },
              ),
            ),
          ),
        ),
      ],
    );
  }
}
