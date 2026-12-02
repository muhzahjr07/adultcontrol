import 'package:material_ui/material_ui.dart';

import '../models/riskguard_models.dart';
import '../services/riskguard_controller.dart';
import '../theme/risk_theme.dart';

class ListsScreen extends StatefulWidget {
  final RiskGuardController controller;
  final VoidCallback onOpenAdminGate;

  const ListsScreen({
    super.key,
    required this.controller,
    required this.onOpenAdminGate,
  });

  @override
  State<ListsScreen> createState() => _ListsScreenState();
}

class _ListsScreenState extends State<ListsScreen>
    with SingleTickerProviderStateMixin {
  late final TabController _tabController;

  // Site form
  final _siteInput = TextEditingController();
  SiteMatchType _siteMatch = SiteMatchType.wildcard;
  ListType _siteList = ListType.block;

  // Keyword form
  final _kwInput = TextEditingController();
  KeywordMatchType _kwMatch = KeywordMatchType.word;
  KeywordScope _kwScope = KeywordScope.all;
  ListType _kwList = ListType.block;

  // App form
  final _appIdInput = TextEditingController();
  final _appNameInput = TextEditingController();
  AppPlatform _appPlatform = AppPlatform.all;
  ListType _appList = ListType.block;

  @override
  void initState() {
    super.initState();
    _tabController = TabController(length: 3, vsync: this);
  }

  @override
  void dispose() {
    _tabController.dispose();
    _siteInput.dispose();
    _kwInput.dispose();
    _appIdInput.dispose();
    _appNameInput.dispose();
    super.dispose();
  }

  void _showResult(String? error, String successMsg) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(error ?? successMsg),
        backgroundColor: error != null ? RiskColors.crimson : RiskColors.emerald,
        action: error != null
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
    return Column(
      children: [
        Container(
          color: RiskColors.surfaceDark,
          child: TabBar(
            controller: _tabController,
            indicatorColor: RiskColors.primaryLight,
            tabs: [
              Tab(text: 'Sites (${c.siteRules.length})'),
              Tab(text: 'Keywords (${c.keywordRules.length})'),
              Tab(text: 'Apps (${c.appRules.length})'),
            ],
          ),
        ),
        Expanded(
          child: TabBarView(
            controller: _tabController,
            children: [
              _buildSitesTab(c),
              _buildKeywordsTab(c),
              _buildAppsTab(c),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildSitesTab(RiskGuardController c) {
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Add Site Rule (Blocklist or Whitelist)',
                    style:
                        TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
                const SizedBox(height: 12),
                TextField(
                  controller: _siteInput,
                  decoration: const InputDecoration(
                    labelText: 'Domain or URL Pattern',
                    hintText: 'e.g., *.reddit.com, tiktok.com, youtube.com/shorts/*',
                  ),
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 12,
                  runSpacing: 12,
                  children: [
                    SegmentedButton<ListType>(
                      segments: const [
                        ButtonSegment(
                            value: ListType.block, label: Text('Blocklist')),
                        ButtonSegment(
                            value: ListType.whitelist,
                            label: Text('Whitelist')),
                      ],
                      selected: {_siteList},
                      onSelectionChanged: (s) =>
                          setState(() => _siteList = s.first),
                    ),
                    DropdownButton<SiteMatchType>(
                      value: _siteMatch,
                      items: const [
                        DropdownMenuItem(
                            value: SiteMatchType.wildcard,
                            child: Text('Wildcard (*.domain)')),
                        DropdownMenuItem(
                            value: SiteMatchType.exact,
                            child: Text('Exact Host')),
                        DropdownMenuItem(
                            value: SiteMatchType.urlPrefix,
                            child: Text('URL Path Prefix')),
                      ],
                      onChanged: (v) {
                        if (v != null) setState(() => _siteMatch = v);
                      },
                    ),
                    ElevatedButton.icon(
                      onPressed: () async {
                        final err = await c.addSiteRule(
                          pattern: _siteInput.text,
                          matchType: _siteMatch,
                          listType: _siteList,
                        );
                        if (err == null) _siteInput.clear();
                        _showResult(err, 'Site rule added.');
                      },
                      icon: const Icon(Icons.add),
                      label: const Text('Add Site Rule'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        if (c.siteRules.isEmpty)
          const _EmptyHint(
              'No custom site rules yet. Bundled Adult Shield domains remain active automatically.')
        else
          ...c.siteRules.map(
            (r) => Card(
              child: ListTile(
                leading: Icon(
                  r.listType == ListType.block
                      ? Icons.block_rounded
                      : Icons.check_circle_rounded,
                  color: r.listType == ListType.block
                      ? RiskColors.crimson
                      : RiskColors.emerald,
                ),
                title: Text(r.pattern,
                    style: const TextStyle(fontWeight: FontWeight.w600)),
                subtitle: Text(
                    '${r.listType.name.toUpperCase()} • ${r.matchType.name} • ${r.category}'),
                trailing: IconButton(
                  icon: const Icon(Icons.delete_outline),
                  onPressed: () async {
                    final err = await c.removeSiteRule(r.id);
                    _showResult(err, 'Site rule removed.');
                  },
                ),
              ),
            ),
          ),
      ],
    );
  }

  Widget _buildKeywordsTab(RiskGuardController c) {
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Add Keyword Rule (Blocklist or Whitelist Exception)',
                    style:
                        TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
                const SizedBox(height: 12),
                TextField(
                  controller: _kwInput,
                  decoration: const InputDecoration(
                    labelText: 'Keyword, Phrase, or Regex',
                    hintText: 'e.g., gambling, casino, or whitelist exception',
                  ),
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 12,
                  runSpacing: 12,
                  children: [
                    SegmentedButton<ListType>(
                      segments: const [
                        ButtonSegment(
                            value: ListType.block, label: Text('Blocklist')),
                        ButtonSegment(
                            value: ListType.whitelist,
                            label: Text('Whitelist')),
                      ],
                      selected: {_kwList},
                      onSelectionChanged: (s) =>
                          setState(() => _kwList = s.first),
                    ),
                    DropdownButton<KeywordMatchType>(
                      value: _kwMatch,
                      items: const [
                        DropdownMenuItem(
                            value: KeywordMatchType.word,
                            child: Text('Whole Word')),
                        DropdownMenuItem(
                            value: KeywordMatchType.substring,
                            child: Text('Substring / Phrase')),
                        DropdownMenuItem(
                            value: KeywordMatchType.regex,
                            child: Text('Regex')),
                      ],
                      onChanged: (v) {
                        if (v != null) setState(() => _kwMatch = v);
                      },
                    ),
                    DropdownButton<KeywordScope>(
                      value: _kwScope,
                      items: const [
                        DropdownMenuItem(
                            value: KeywordScope.all, child: Text('All Scopes')),
                        DropdownMenuItem(
                            value: KeywordScope.url,
                            child: Text('URLs & Searches')),
                        DropdownMenuItem(
                            value: KeywordScope.content,
                            child: Text('Web Content')),
                        DropdownMenuItem(
                            value: KeywordScope.windowTitle,
                            child: Text('Window Titles')),
                      ],
                      onChanged: (v) {
                        if (v != null) setState(() => _kwScope = v);
                      },
                    ),
                    ElevatedButton.icon(
                      onPressed: () async {
                        final err = await c.addKeywordRule(
                          keyword: _kwInput.text,
                          matchType: _kwMatch,
                          listType: _kwList,
                          scope: _kwScope,
                        );
                        if (err == null) _kwInput.clear();
                        _showResult(err, 'Keyword rule added.');
                      },
                      icon: const Icon(Icons.add),
                      label: const Text('Add Keyword'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        if (c.keywordRules.isEmpty)
          const _EmptyHint(
              'No custom keyword rules yet. Built-in adult keywords are active via Aho-Corasick matching.')
        else
          ...c.keywordRules.map(
            (r) => Card(
              child: ListTile(
                leading: Icon(
                  r.listType == ListType.block
                      ? Icons.text_fields_rounded
                      : Icons.verified_rounded,
                  color: r.listType == ListType.block
                      ? RiskColors.crimson
                      : RiskColors.emerald,
                ),
                title: Text(r.keyword,
                    style: const TextStyle(fontWeight: FontWeight.w600)),
                subtitle: Text(
                    '${r.listType.name.toUpperCase()} • ${r.matchType.name} • scope: ${r.scope.name}'),
                trailing: IconButton(
                  icon: const Icon(Icons.delete_outline),
                  onPressed: () async {
                    final err = await c.removeKeywordRule(r.id);
                    _showResult(err, 'Keyword rule removed.');
                  },
                ),
              ),
            ),
          ),
      ],
    );
  }

  Widget _buildAppsTab(RiskGuardController c) {
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Add Application Rule (Desktop & Mobile)',
                    style:
                        TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
                const SizedBox(height: 12),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _appIdInput,
                        decoration: const InputDecoration(
                          labelText: 'Executable / Package / Bundle ID',
                          hintText:
                              'e.g., com.zhiliaoapp.musically, discord.exe, steam',
                        ),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: TextField(
                        controller: _appNameInput,
                        decoration: const InputDecoration(
                          labelText: 'Display Name',
                          hintText: 'e.g., TikTok, Discord, Steam',
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 12,
                  runSpacing: 12,
                  children: [
                    SegmentedButton<ListType>(
                      segments: const [
                        ButtonSegment(
                            value: ListType.block, label: Text('Blocklist')),
                        ButtonSegment(
                            value: ListType.whitelist,
                            label: Text('Whitelist')),
                      ],
                      selected: {_appList},
                      onSelectionChanged: (s) =>
                          setState(() => _appList = s.first),
                    ),
                    DropdownButton<AppPlatform>(
                      value: _appPlatform,
                      items: AppPlatform.values
                          .map((p) => DropdownMenuItem(
                              value: p, child: Text(p.name.toUpperCase())))
                          .toList(),
                      onChanged: (v) {
                        if (v != null) setState(() => _appPlatform = v);
                      },
                    ),
                    ElevatedButton.icon(
                      onPressed: () async {
                        final err = await c.addAppRule(
                          platform: _appPlatform,
                          identifier: _appIdInput.text,
                          displayName: _appNameInput.text,
                          listType: _appList,
                        );
                        if (err == null) {
                          _appIdInput.clear();
                          _appNameInput.clear();
                        }
                        _showResult(err, 'Application rule added.');
                      },
                      icon: const Icon(Icons.add),
                      label: const Text('Add App Rule'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        if (c.appRules.isEmpty)
          const _EmptyHint(
              'No application rules added yet. Add desktop executables or Android/iOS package IDs.')
        else
          ...c.appRules.map(
            (r) => Card(
              child: ListTile(
                leading: Icon(
                  Icons.apps_rounded,
                  color: r.listType == ListType.block
                      ? RiskColors.crimson
                      : RiskColors.emerald,
                ),
                title: Text(r.displayName,
                    style: const TextStyle(fontWeight: FontWeight.w600)),
                subtitle: Text(
                    '${r.identifier} • ${r.listType.name.toUpperCase()} • ${r.platform.name}'),
                trailing: IconButton(
                  icon: const Icon(Icons.delete_outline),
                  onPressed: () async {
                    final err = await c.removeAppRule(r.id);
                    _showResult(err, 'Application rule removed.');
                  },
                ),
              ),
            ),
          ),
      ],
    );
  }
}

class _EmptyHint extends StatelessWidget {
  final String text;
  const _EmptyHint(this.text);

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 24),
      child: Center(
        child: Text(
          text,
          textAlign: TextAlign.center,
          style: const TextStyle(color: RiskColors.textSecondary),
        ),
      ),
    );
  }
}
