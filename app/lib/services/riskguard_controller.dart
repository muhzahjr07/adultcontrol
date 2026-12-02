import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter/foundation.dart';

import '../models/riskguard_models.dart';
import '../platform/native_bridge.dart';

/// Unified state controller for RiskGuard (Risk Technologies).
///
/// - On Desktop: automatically talks to `riskguard-daemon` over localhost HTTP IPC
///   (`http://127.0.0.1:17420`) when available.
/// - On Mobile or Standalone Mode: runs an embedded local policy & admin-gate engine
///   and syncs rules directly to Android/iOS native enforcement via [NativeProtectionBridge].
class RiskGuardController extends ChangeNotifier {
  final String daemonBaseUrl;
  final NativeProtectionBridge nativeBridge;
  final bool enableDaemonProbe;

  bool daemonConnected = false;
  bool integrityOk = true;
  AdminConfig config = const AdminConfig();
  NativeProtectionStatus nativeStatus = const NativeProtectionStatus();

  List<SiteRule> siteRules = [];
  List<KeywordRule> keywordRules = [];
  List<AppRule> appRules = [];
  List<ScheduleRule> schedules = [];
  List<QuotaRule> quotas = [];
  Map<String, int> todayUsageSeconds = {};
  List<PendingChange> pendingChanges = [];
  List<AuditEntry> auditLog = [];

  AdminSession? activeSession;
  TypingChallenge? activeTypingChallenge;
  UninstallToken? latestUninstallToken;
  String? lastError;

  // Embedded local-mode state (used on mobile / offline standalone mode)
  String? _localPin;
  final Stopwatch _monotonic = Stopwatch()..start();
  final Map<String, _LocalPendingAnchor> _pendingAnchors = {};
  Timer? _ticker;

  static const Set<String> _bundledAdultDomains = {
    'pornhub.com',
    'xvideos.com',
    'xnxx.com',
    'xhamster.com',
    'redtube.com',
    'youporn.com',
    'onlyfans.com',
    'chaturbate.com',
    'stripchat.com',
    'brazzers.com',
    'rule34.xxx',
    'nhentai.net',
    'hanime.tv',
    'sex.com',
    'porn.com',
    'xxx.com',
  };

  static const List<String> _bundledAdultKeywords = [
    'porn',
    'porno',
    'pornography',
    'pornhub',
    'xvideos',
    'xnxx',
    'xhamster',
    'hentai',
    'nsfw',
    'xxx',
    'erotica',
    'camgirl',
    'livecams',
    'onlyfans',
    'chaturbate',
    'stripchat',
    'rule34',
    'bdsm',
  ];

  static const Set<String> _bundledDohResolvers = {
    'dns.google',
    'cloudflare-dns.com',
    'mozilla.cloudflare-dns.com',
    'one.one.one.one',
    'dns.quad9.net',
    'dns.adguard.com',
    'sec-tunnel.com',
    'opera-proxy.net',
    'surfeasy.com',
    'opera-mini.net',
  };

  static const List<String> _proseSegments = [
    'RiskGuard by Risk Technologies protects my focus, digital wellbeing, and long term discipline against impulsive decisions.',
    'Making a permanent or weakening change to content filters requires deliberate thought, patience, and clear accountability.',
    'Short term urges fade when met with calm reflection, structured habits, and intentional friction designed to protect my goals.',
    'Every healthy boundary I maintain strengthens my attention span, mental clarity, and control over how I spend my daily hours.',
    'Bypassing safeguards during a moment of fatigue or distraction undermines the commitments I set when my mind was steady and clear.',
    'Consistent routines for sleep, deep work, and screen limits create space for meaningful progress, creativity, and restful recovery.',
    'Before adjusting any blocklist, whitelist, schedule, or uninstall lock, I pause to verify that this change truly serves my best interests.',
    'Technology works best as a reliable tool under conscious direction rather than an automatic habit driven by algorithms or impulses.',
    'Accountability begins with honest reflection: if a change is genuinely needed, it will still make sense after calm deliberation.',
    'Protecting my environment from unwanted adult content and time draining apps preserves energy for family, learning, and craft.',
    'Risk Technologies engineered this verification challenge so that administrative overrides happen only with full conscious intent.',
    'Steady self governance grows each time I choose long term integrity over immediate convenience or momentary curiosity.',
  ];

  RiskGuardController({
    this.daemonBaseUrl = 'http://127.0.0.1:17420',
    NativeProtectionBridge? nativeBridge,
    this.enableDaemonProbe = true,
  }) : nativeBridge = nativeBridge ?? NativeProtectionBridge() {
    _seedInitialDemoRulesIfLocal();
    _ticker = Timer.periodic(const Duration(seconds: 1), (_) => _onTick());
  }

  @override
  void dispose() {
    _ticker?.cancel();
    super.dispose();
  }

  bool get isAdminUnlocked =>
      activeSession != null && !(activeSession!.isExpired);

  int get bundledAdultDomainCount => _bundledAdultDomains.length;
  int get bundledAdultKeywordCount => _bundledAdultKeywords.length;

  void _seedInitialDemoRulesIfLocal() {
    final nowTs = _nowSec();
    auditLog = [
      AuditEntry(
        timestamp: nowTs,
        category: 'system',
        action: 'shield_initialized',
        details: 'RiskGuard Protection Engine initialized (Risk Technologies)',
      ),
    ];
  }

  Future<void> initialize() async {
    nativeStatus = await nativeBridge.getStatus();
    if (enableDaemonProbe && !kIsWeb && (Platform.isLinux || Platform.isMacOS || Platform.isWindows)) {
      await _probeAndSyncFromDaemon();
    }
    notifyListeners();
  }

  Future<void> refreshNativeStatus() async {
    nativeStatus = await nativeBridge.getStatus();
    notifyListeners();
  }

  Future<void> _probeAndSyncFromDaemon() async {
    try {
      final health = await _ipcRequest('GET', '/health');
      if (health['status'] == 'running') {
        daemonConnected = true;
        await reloadFromDaemon();
      }
    } catch (_) {
      daemonConnected = false;
    }
  }

  Future<void> reloadFromDaemon() async {
    if (!daemonConnected) return;
    try {
      final status = await _ipcRequest('GET', '/api/v1/status');
      integrityOk = (status['integrity_ok'] as bool?) ?? true;
      config = AdminConfig.fromJson(status['config'] as Map<String, dynamic>);

      final sites = await _ipcRequest('GET', '/api/v1/rules/sites');
      siteRules = (sites as List)
          .map((e) => SiteRule.fromJson(e as Map<String, dynamic>))
          .toList();

      final kws = await _ipcRequest('GET', '/api/v1/rules/keywords');
      keywordRules = (kws as List)
          .map((e) => KeywordRule.fromJson(e as Map<String, dynamic>))
          .toList();

      final apps = await _ipcRequest('GET', '/api/v1/rules/apps');
      appRules = (apps as List)
          .map((e) => AppRule.fromJson(e as Map<String, dynamic>))
          .toList();

      final scheds = await _ipcRequest('GET', '/api/v1/schedules');
      schedules = (scheds as List)
          .map((e) => ScheduleRule.fromJson(e as Map<String, dynamic>))
          .toList();

      final qts = await _ipcRequest('GET', '/api/v1/quotas');
      quotas = (qts as List)
          .map((e) => QuotaRule.fromJson(e as Map<String, dynamic>))
          .toList();

      final pend = await _ipcRequest('GET', '/api/v1/admin/cooldowns');
      pendingChanges = (pend as List)
          .map((e) => PendingChange.fromJson(e as Map<String, dynamic>))
          .toList();

      final logs = await _ipcRequest('GET', '/api/v1/audit');
      auditLog = (logs as List)
          .map((e) => AuditEntry.fromJson(e as Map<String, dynamic>))
          .toList();

      notifyListeners();
    } catch (e) {
      lastError = e.toString();
      notifyListeners();
    }
  }

  void _onTick() {
    bool changed = false;
    if (activeSession != null && activeSession!.isExpired) {
      activeSession = null;
      changed = true;
    }
    if (!daemonConnected && pendingChanges.isNotEmpty) {
      final nowSec = _nowSec();
      final monoMs = _monotonic.elapsedMilliseconds;
      for (int i = 0; i < pendingChanges.length; i++) {
        final p = pendingChanges[i];
        if (p.status == PendingChangeStatus.waiting) {
          final anchor = _pendingAnchors[p.id];
          if (anchor != null) {
            final elapsedMonoSec = (monoMs - anchor.lastMonoMs) ~/ 1000;
            if (elapsedMonoSec > 0) {
              final nextAccum = p.accumulatedElapsedSeconds + elapsedMonoSec;
              anchor.lastMonoMs = monoMs;
              anchor.lastWallTs = nowSec;
              final isOpen = nextAccum >= p.requiredWaitSeconds;
              pendingChanges[i] = PendingChange(
                id: p.id,
                actionSummary: p.actionSummary,
                requestedWallTs: p.requestedWallTs,
                accumulatedElapsedSeconds: nextAccum,
                requiredWaitSeconds: p.requiredWaitSeconds,
                confirmationWindowSeconds: p.confirmationWindowSeconds,
                windowOpenedWallTs: isOpen ? nowSec : null,
                status: isOpen
                    ? PendingChangeStatus.windowOpen
                    : PendingChangeStatus.waiting,
                requiresTypingAfterWait: p.requiresTypingAfterWait,
              );
              changed = true;
            }
          }
        } else if (p.status == PendingChangeStatus.windowOpen &&
            p.windowOpenedWallTs != null &&
            nowSec > p.windowOpenedWallTs! + p.confirmationWindowSeconds) {
          pendingChanges[i] = PendingChange(
            id: p.id,
            actionSummary: p.actionSummary,
            requestedWallTs: p.requestedWallTs,
            accumulatedElapsedSeconds: p.accumulatedElapsedSeconds,
            requiredWaitSeconds: p.requiredWaitSeconds,
            confirmationWindowSeconds: p.confirmationWindowSeconds,
            windowOpenedWallTs: p.windowOpenedWallTs,
            status: PendingChangeStatus.expired,
            requiresTypingAfterWait: p.requiresTypingAfterWait,
          );
          changed = true;
        }
      }
    }
    if (changed || isAdminUnlocked || pendingChanges.any((p) => p.status == PendingChangeStatus.waiting)) {
      notifyListeners();
    }
  }

  // ===========================================================================
  // Admin PIN, 24-Hour Cooldown, Long-Text Typing Challenge & Uninstall Token
  // ===========================================================================

  Future<String?> setAdminPin(String newPin) async {
    if (newPin.trim().length < 4) {
      return 'Admin PIN/passphrase must be at least 4 characters.';
    }
    if (daemonConnected) {
      try {
        await _ipcRequest('POST', '/api/v1/admin/pin', body: {'pin': newPin});
        await reloadFromDaemon();
        return null;
      } catch (e) {
        return e.toString();
      }
    }
    if (config.pinConfigured && !isAdminUnlocked) {
      return 'Admin session required to change an existing PIN.';
    }
    _localPin = newPin;
    config = config.copyWith(pinConfigured: true);
    _addLocalAudit('admin', 'pin_updated', 'Admin PIN configured');
    await _syncToNative();
    notifyListeners();
    return null;
  }

  Future<String?> startCooldownUnlock(String pin, String actionSummary) async {
    if (daemonConnected) {
      try {
        await _ipcRequest('POST', '/api/v1/admin/cooldown/start', body: {
          'pin': pin,
          'action_summary': actionSummary,
        });
        await reloadFromDaemon();
        return null;
      } catch (e) {
        return e.toString();
      }
    }
    final pinErr = _verifyLocalPin(pin);
    if (pinErr != null) return pinErr;
    if (config.gateMode == GateMode.typingOnly) {
      return 'Policy requires Long-Text Typing challenge (24h wait disabled).';
    }
    final id = _randomHex(12);
    final nowSec = _nowSec();
    final monoMs = _monotonic.elapsedMilliseconds;
    final pending = PendingChange(
      id: id,
      actionSummary: actionSummary,
      requestedWallTs: nowSec,
      accumulatedElapsedSeconds: 0,
      requiredWaitSeconds: config.cooldownSeconds,
      confirmationWindowSeconds: config.confirmationWindowSeconds,
      status: PendingChangeStatus.waiting,
      requiresTypingAfterWait: config.gateMode == GateMode.both,
    );
    _pendingAnchors[id] = _LocalPendingAnchor(lastWallTs: nowSec, lastMonoMs: monoMs);
    pendingChanges = [pending, ...pendingChanges];
    _addLocalAudit(
      'admin_gate',
      'cooldown_started',
      'Wait ${config.cooldownSeconds}s for "$actionSummary"',
    );
    notifyListeners();
    return null;
  }

  Future<String?> cancelPendingChange(String pendingId) async {
    if (daemonConnected) {
      try {
        await _ipcRequest('POST', '/api/v1/admin/cooldown/$pendingId/cancel');
        await reloadFromDaemon();
        return null;
      } catch (e) {
        return e.toString();
      }
    }
    pendingChanges = pendingChanges.map((p) {
      if (p.id != pendingId) return p;
      return PendingChange(
        id: p.id,
        actionSummary: p.actionSummary,
        requestedWallTs: p.requestedWallTs,
        accumulatedElapsedSeconds: p.accumulatedElapsedSeconds,
        requiredWaitSeconds: p.requiredWaitSeconds,
        confirmationWindowSeconds: p.confirmationWindowSeconds,
        windowOpenedWallTs: p.windowOpenedWallTs,
        status: PendingChangeStatus.cancelled,
        requiresTypingAfterWait: p.requiresTypingAfterWait,
      );
    }).toList();
    _addLocalAudit('admin_gate', 'cooldown_cancelled', 'Cancelled $pendingId');
    notifyListeners();
    return null;
  }

  Future<String?> claimCooldownSession(String pin, String pendingId) async {
    if (daemonConnected) {
      try {
        final res = await _ipcRequest(
          'POST',
          '/api/v1/admin/cooldown/$pendingId/claim',
          body: {'pin': pin},
        );
        activeSession = AdminSession.fromJson(res as Map<String, dynamic>);
        await reloadFromDaemon();
        return null;
      } catch (e) {
        return e.toString();
      }
    }
    final pinErr = _verifyLocalPin(pin);
    if (pinErr != null) return pinErr;
    final idx = pendingChanges.indexWhere((p) => p.id == pendingId);
    if (idx == -1) return 'Pending request not found.';
    final p = pendingChanges[idx];
    if (p.status == PendingChangeStatus.waiting) {
      return 'Cooldown not elapsed (${p.remainingSeconds}s remaining).';
    }
    if (p.status != PendingChangeStatus.windowOpen) {
      return 'Pending request is not open for confirmation.';
    }
    pendingChanges[idx] = PendingChange(
      id: p.id,
      actionSummary: p.actionSummary,
      requestedWallTs: p.requestedWallTs,
      accumulatedElapsedSeconds: p.accumulatedElapsedSeconds,
      requiredWaitSeconds: p.requiredWaitSeconds,
      confirmationWindowSeconds: p.confirmationWindowSeconds,
      windowOpenedWallTs: p.windowOpenedWallTs,
      status: PendingChangeStatus.applied,
      requiresTypingAfterWait: p.requiresTypingAfterWait,
    );
    final nowSec = _nowSec();
    activeSession = AdminSession(
      token: _randomHex(24),
      issuedWallTs: nowSec,
      expiresWallTs: nowSec + config.adminSessionSeconds,
      unlockedVia: 'cooldown_24h',
    );
    _addLocalAudit('admin_gate', 'session_unlocked', 'Unlocked via 24h cooldown');
    notifyListeners();
    return null;
  }

  Future<String?> startTypingChallenge(String pin) async {
    if (daemonConnected) {
      try {
        final res = await _ipcRequest('POST', '/api/v1/admin/typing/start',
            body: {'pin': pin});
        activeTypingChallenge =
            TypingChallenge.fromJson(res as Map<String, dynamic>);
        notifyListeners();
        return null;
      } catch (e) {
        return e.toString();
      }
    }
    final pinErr = _verifyLocalPin(pin);
    if (pinErr != null) return pinErr;
    if (config.gateMode == GateMode.waitOnly) {
      return 'Policy requires 24-Hour Wait (typing challenge disabled).';
    }
    final nonce = _randomHex(8);
    final text = _generateLocalChallengeText(
      config.typingLength,
      config.typingMode,
      nonce,
    );
    activeTypingChallenge = TypingChallenge(
      id: _randomHex(12),
      nonce: nonce,
      expectedText: text,
      mode: config.typingMode,
      maxMistakes: config.typingMaxMistakes,
    );
    _addLocalAudit(
      'admin_gate',
      'typing_challenge_started',
      'Issued ${text.length}-character challenge',
    );
    notifyListeners();
    return null;
  }

  Future<String?> submitTypingChallenge({
    required String typedText,
    required List<KeystrokeEvent> keystrokes,
    required int mistakeCount,
    required int focusLostCount,
  }) async {
    final ch = activeTypingChallenge;
    if (ch == null) return 'No active typing challenge.';

    if (daemonConnected) {
      try {
        final res = await _ipcRequest('POST', '/api/v1/admin/typing/submit', body: {
          'challenge_id': ch.id,
          'nonce': ch.nonce,
          'typed_text': typedText,
          'keystrokes': keystrokes.map((k) => k.toJson()).toList(),
          'mistake_count': mistakeCount,
          'focus_lost_count': focusLostCount,
        });
        if (res is Map<String, dynamic> && res.containsKey('token')) {
          activeSession = AdminSession.fromJson(res);
        }
        activeTypingChallenge = null;
        await reloadFromDaemon();
        return null;
      } catch (e) {
        return e.toString();
      }
    }

    // Local anti-cheat verification mirroring riskguard-core
    if (typedText != ch.expectedText) {
      return 'Typed text does not match the required passage exactly.';
    }
    if (mistakeCount > ch.maxMistakes) {
      return 'Mistakes ($mistakeCount) exceeded limit (${ch.maxMistakes}).';
    }
    for (final k in keystrokes) {
      if (k.insertedLen > 2) {
        return 'Anti-cheat violation: bulk paste/autofill detected.';
      }
    }
    if (keystrokes.length < ch.expectedText.length ~/ 2) {
      return 'Anti-cheat violation: insufficient individual keystrokes recorded.';
    }
    final nowSec = _nowSec();
    activeSession = AdminSession(
      token: _randomHex(24),
      issuedWallTs: nowSec,
      expiresWallTs: nowSec + config.adminSessionSeconds,
      unlockedVia: 'long_text_typing',
    );
    activeTypingChallenge = null;
    _addLocalAudit(
      'admin_gate',
      'session_unlocked',
      'Unlocked via verified ${ch.expectedText.length}-char manual typing',
    );
    notifyListeners();
    return null;
  }

  void cancelTypingChallenge() {
    activeTypingChallenge = null;
    notifyListeners();
  }

  Future<void> lockAdminSession() async {
    if (daemonConnected && activeSession != null) {
      try {
        await _ipcRequest('POST', '/api/v1/admin/session/lock');
      } catch (_) {}
    }
    activeSession = null;
    latestUninstallToken = null;
    _addLocalAudit('admin_gate', 'session_locked', 'Admin session locked');
    notifyListeners();
  }

  Future<String?> issueUninstallToken() async {
    if (!isAdminUnlocked) {
      return 'Pass Admin Mode (24h Wait or Long-Text Typing) before unlocking uninstall.';
    }
    if (daemonConnected) {
      try {
        final res = await _ipcRequest('POST', '/api/v1/admin/uninstall-token');
        latestUninstallToken =
            UninstallToken.fromJson(res as Map<String, dynamic>);
        notifyListeners();
        return null;
      } catch (e) {
        return e.toString();
      }
    }
    final nowSec = _nowSec();
    latestUninstallToken = UninstallToken(
      token: _randomHex(24),
      issuedWallTs: nowSec,
      expiresWallTs: nowSec + 900,
      signature: _randomHex(32),
    );
    await nativeBridge.setUninstallLockState(
      locked: false,
      uninstallTokenJson: jsonEncode(latestUninstallToken!.toJson()),
    );
    _addLocalAudit(
      'uninstall',
      'uninstall_token_issued',
      'Issued 15-minute signed uninstall unlock token',
    );
    notifyListeners();
    return null;
  }

  // ===========================================================================
  // Policy CRUD (Enforces Tightening vs. Weakening Asymmetry)
  // ===========================================================================

  Future<String?> updateConfig(AdminConfig next) async {
    if (daemonConnected) {
      try {
        await _ipcRequest('PUT', '/api/v1/admin/config', body: next.toJson());
        await reloadFromDaemon();
        return null;
      } catch (e) {
        return e.toString();
      }
    }
    final weakened = _isConfigWeakened(config, next);
    if (weakened && config.pinConfigured && !isAdminUnlocked) {
      return 'Weakening protection requires unlocking Admin Mode (24h wait or long-text typing).';
    }
    config = next;
    _addLocalAudit('admin', 'config_updated', 'Updated protection settings');
    await _syncToNative();
    notifyListeners();
    return null;
  }

  Future<String?> addSiteRule({
    required String pattern,
    required SiteMatchType matchType,
    required ListType listType,
    String category = 'custom',
  }) async {
    final cleaned = pattern.trim().toLowerCase();
    if (cleaned.isEmpty) return 'Enter a domain or URL pattern.';

    if (daemonConnected) {
      try {
        await _ipcRequest('POST', '/api/v1/rules/sites', body: {
          'pattern': cleaned,
          'match_type': switch (matchType) {
            SiteMatchType.exact => 'exact',
            SiteMatchType.wildcard => 'wildcard',
            SiteMatchType.urlPrefix => 'url_prefix',
          },
          'list_type': listType == ListType.block ? 'block' : 'whitelist',
          'category': category,
        });
        await reloadFromDaemon();
        return null;
      } catch (e) {
        return e.toString();
      }
    }

    if (listType == ListType.whitelist &&
        config.pinConfigured &&
        !isAdminUnlocked) {
      return 'Adding to Whitelist weakens protection — unlock Admin Mode first.';
    }
    siteRules = [
      SiteRule(
        id: _randomHex(10),
        pattern: cleaned,
        matchType: matchType,
        listType: listType,
        category: category,
      ),
      ...siteRules,
    ];
    _addLocalAudit('policy', 'site_rule_added', '${listType.name} $cleaned');
    await _syncToNative();
    notifyListeners();
    return null;
  }

  Future<String?> removeSiteRule(String id) async {
    if (daemonConnected) {
      try {
        await _ipcRequest('DELETE', '/api/v1/rules/sites/$id');
        await reloadFromDaemon();
        return null;
      } catch (e) {
        return e.toString();
      }
    }
    final rule = siteRules.where((r) => r.id == id).firstOrNull;
    if (rule != null &&
        rule.listType == ListType.block &&
        config.pinConfigured &&
        !isAdminUnlocked) {
      return 'Removing a blocked site requires unlocking Admin Mode.';
    }
    siteRules = siteRules.where((r) => r.id != id).toList();
    _addLocalAudit('policy', 'site_rule_removed', 'Removed $id');
    await _syncToNative();
    notifyListeners();
    return null;
  }

  Future<String?> addKeywordRule({
    required String keyword,
    required KeywordMatchType matchType,
    required ListType listType,
    required KeywordScope scope,
  }) async {
    final cleaned = keyword.trim();
    if (cleaned.isEmpty) return 'Enter a keyword or phrase.';

    if (daemonConnected) {
      try {
        await _ipcRequest('POST', '/api/v1/rules/keywords', body: {
          'keyword': cleaned,
          'match_type': matchType.name,
          'list_type': listType == ListType.block ? 'block' : 'whitelist',
          'scope': switch (scope) {
            KeywordScope.all => 'all',
            KeywordScope.url => 'url',
            KeywordScope.content => 'content',
            KeywordScope.windowTitle => 'window_title',
          },
        });
        await reloadFromDaemon();
        return null;
      } catch (e) {
        return e.toString();
      }
    }

    if (listType == ListType.whitelist &&
        config.pinConfigured &&
        !isAdminUnlocked) {
      return 'Adding a keyword whitelist exception requires Admin Mode.';
    }
    keywordRules = [
      KeywordRule(
        id: _randomHex(10),
        keyword: cleaned,
        matchType: matchType,
        listType: listType,
        scope: scope,
      ),
      ...keywordRules,
    ];
    _addLocalAudit('policy', 'keyword_rule_added', '${listType.name} "$cleaned"');
    await _syncToNative();
    notifyListeners();
    return null;
  }

  Future<String?> removeKeywordRule(String id) async {
    if (daemonConnected) {
      try {
        await _ipcRequest('DELETE', '/api/v1/rules/keywords/$id');
        await reloadFromDaemon();
        return null;
      } catch (e) {
        return e.toString();
      }
    }
    final rule = keywordRules.where((r) => r.id == id).firstOrNull;
    if (rule != null &&
        rule.listType == ListType.block &&
        config.pinConfigured &&
        !isAdminUnlocked) {
      return 'Removing a blocked keyword requires Admin Mode.';
    }
    keywordRules = keywordRules.where((r) => r.id != id).toList();
    await _syncToNative();
    notifyListeners();
    return null;
  }

  Future<String?> addAppRule({
    required AppPlatform platform,
    required String identifier,
    required String displayName,
    required ListType listType,
    String category = 'general',
  }) async {
    final cleaned = identifier.trim().toLowerCase();
    if (cleaned.isEmpty) return 'Enter an app executable or package name.';

    if (daemonConnected) {
      try {
        await _ipcRequest('POST', '/api/v1/rules/apps', body: {
          'platform': platform.name,
          'identifier': cleaned,
          'display_name': displayName.trim().isEmpty ? cleaned : displayName.trim(),
          'list_type': listType == ListType.block ? 'block' : 'whitelist',
          'category': category,
        });
        await reloadFromDaemon();
        return null;
      } catch (e) {
        return e.toString();
      }
    }

    if (listType == ListType.whitelist &&
        config.pinConfigured &&
        !isAdminUnlocked) {
      return 'Whitelisting an app requires Admin Mode.';
    }
    appRules = [
      AppRule(
        id: _randomHex(10),
        platform: platform,
        identifier: cleaned,
        displayName: displayName.trim().isEmpty ? cleaned : displayName.trim(),
        listType: listType,
        category: category,
      ),
      ...appRules,
    ];
    _addLocalAudit('policy', 'app_rule_added', '${listType.name} $cleaned');
    await _syncToNative();
    notifyListeners();
    return null;
  }

  Future<String?> removeAppRule(String id) async {
    if (daemonConnected) {
      try {
        await _ipcRequest('DELETE', '/api/v1/rules/apps/$id');
        await reloadFromDaemon();
        return null;
      } catch (e) {
        return e.toString();
      }
    }
    final rule = appRules.where((r) => r.id == id).firstOrNull;
    if (rule != null &&
        rule.listType == ListType.block &&
        config.pinConfigured &&
        !isAdminUnlocked) {
      return 'Removing a blocked app requires Admin Mode.';
    }
    appRules = appRules.where((r) => r.id != id).toList();
    await _syncToNative();
    notifyListeners();
    return null;
  }

  Future<String?> addSchedule(ScheduleRule rule) async {
    if (daemonConnected) {
      try {
        await _ipcRequest('POST', '/api/v1/schedules', body: rule.toJson());
        await reloadFromDaemon();
        return null;
      } catch (e) {
        return e.toString();
      }
    }
    schedules = [rule, ...schedules];
    _addLocalAudit(
      'schedule',
      'schedule_added',
      '${rule.name} (${rule.formattedWindow}) for ${rule.targetIdentifier}',
    );
    await _syncToNative();
    notifyListeners();
    return null;
  }

  Future<String?> removeSchedule(String id) async {
    if (daemonConnected) {
      try {
        await _ipcRequest('DELETE', '/api/v1/schedules/$id');
        await reloadFromDaemon();
        return null;
      } catch (e) {
        return e.toString();
      }
    }
    if (config.pinConfigured && !isAdminUnlocked) {
      return 'Removing a schedule requires Admin Mode.';
    }
    schedules = schedules.where((s) => s.id != id).toList();
    await _syncToNative();
    notifyListeners();
    return null;
  }

  Future<String?> addQuota(QuotaRule rule) async {
    if (daemonConnected) {
      try {
        await _ipcRequest('POST', '/api/v1/quotas', body: rule.toJson());
        await reloadFromDaemon();
        return null;
      } catch (e) {
        return e.toString();
      }
    }
    quotas = [rule, ...quotas];
    _addLocalAudit(
      'quota',
      'quota_saved',
      '${rule.targetIdentifier} limit ${rule.dailyLimitSeconds ~/ 60}m/day',
    );
    await _syncToNative();
    notifyListeners();
    return null;
  }

  Future<String?> removeQuota(String id) async {
    if (daemonConnected) {
      try {
        await _ipcRequest('DELETE', '/api/v1/quotas/$id');
        await reloadFromDaemon();
        return null;
      } catch (e) {
        return e.toString();
      }
    }
    if (config.pinConfigured && !isAdminUnlocked) {
      return 'Removing a daily time limit requires Admin Mode.';
    }
    quotas = quotas.where((q) => q.id != id).toList();
    await _syncToNative();
    notifyListeners();
    return null;
  }

  // ===========================================================================
  // Live Policy Tester (URL / Keyword / App)
  // ===========================================================================

  Future<EvaluationResult> testSite(String input) async {
    if (daemonConnected) {
      try {
        final res = await _ipcRequest('POST', '/api/v1/evaluate/site',
            body: {'target': input});
        return EvaluationResult.fromJson(res as Map<String, dynamic>);
      } catch (_) {}
    }
    final cleaned = input
        .trim()
        .toLowerCase()
        .replaceFirst(RegExp(r'^https?://'), '')
        .split('/')
        .first
        .split(':')
        .first;
    if (config.dohBlockEnabled &&
        _bundledDohResolvers
            .any((d) => cleaned == d || cleaned.endsWith('.$d'))) {
      return EvaluationResult(
          allowed: false, reason: 'doh_bypass_blocked', matchedRule: cleaned);
    }
    final isAdult = config.adultShieldEnabled &&
        _bundledAdultDomains.any((d) => cleaned == d || cleaned.endsWith('.$d'));
    final isWhitelisted = siteRules.any((r) =>
        r.enabled &&
        r.listType == ListType.whitelist &&
        (cleaned == r.pattern.replaceFirst('*.', '') ||
            cleaned.endsWith('.${r.pattern.replaceFirst('*.', '')}')));

    if (isAdult && (!config.whitelistOverridesAdult || !isWhitelisted)) {
      return EvaluationResult(
          allowed: false, reason: 'adult_domain', matchedRule: cleaned);
    }
    if (isWhitelisted) {
      return const EvaluationResult(allowed: true);
    }
    if (config.strictWhitelistMode) {
      return EvaluationResult(
          allowed: false, reason: 'strict_whitelist_mode', matchedRule: cleaned);
    }
    for (final r in siteRules.where((r) => r.enabled && r.listType == ListType.block)) {
      final base = r.pattern.replaceFirst('*.', '');
      if (cleaned == base || cleaned.endsWith('.$base')) {
        return EvaluationResult(
            allowed: false, reason: 'custom_site_blocklist', matchedRule: r.pattern);
      }
    }
    if (config.adultShieldEnabled) {
      for (final kw in _bundledAdultKeywords) {
        if (input.toLowerCase().contains(kw)) {
          return EvaluationResult(
              allowed: false, reason: 'adult_keyword', matchedRule: kw);
        }
      }
    }
    for (final r in keywordRules.where((r) => r.enabled && r.listType == ListType.block)) {
      if (input.toLowerCase().contains(r.keyword.toLowerCase())) {
        return EvaluationResult(
            allowed: false, reason: 'custom_keyword_blocklist', matchedRule: r.keyword);
      }
    }
    return const EvaluationResult(allowed: true);
  }

  // ===========================================================================
  // Helpers
  // ===========================================================================

  Future<void> _syncToNative() async {
    await nativeBridge.syncPolicySnapshot({
      'config': config.toJson(),
      'adult_domains': _bundledAdultDomains.toList(),
      'adult_keywords': _bundledAdultKeywords,
      'site_rules': siteRules.map((e) => e.toJson()).toList(),
      'keyword_rules': keywordRules.map((e) => e.toJson()).toList(),
      'app_rules': appRules.map((e) => e.toJson()).toList(),
      'schedules': schedules.map((e) => e.toJson()).toList(),
      'quotas': quotas.map((e) => e.toJson()).toList(),
    });
  }

  String? _verifyLocalPin(String pin) {
    if (!config.pinConfigured || _localPin == null) {
      return 'Configure an Admin PIN first.';
    }
    if (pin != _localPin) {
      return 'Invalid Admin PIN.';
    }
    return null;
  }

  bool _isConfigWeakened(AdminConfig oldC, AdminConfig newC) {
    int rank(GateMode g) => switch (g) {
          GateMode.either => 1,
          GateMode.typingOnly => 2,
          GateMode.waitOnly => 3,
          GateMode.both => 4,
        };
    return (oldC.adultShieldEnabled && !newC.adultShieldEnabled) ||
        (oldC.safesearchEnabled && !newC.safesearchEnabled) ||
        (oldC.dohBlockEnabled && !newC.dohBlockEnabled) ||
        (oldC.uninstallLocked && !newC.uninstallLocked) ||
        (oldC.strictWhitelistMode && !newC.strictWhitelistMode) ||
        (!oldC.whitelistOverridesAdult && newC.whitelistOverridesAdult) ||
        (newC.cooldownSeconds < oldC.cooldownSeconds) ||
        (newC.typingLength < oldC.typingLength) ||
        (rank(newC.gateMode) < rank(oldC.gateMode));
  }

  String _generateLocalChallengeText(int targetLen, TypingMode mode, String nonce) {
    final rng = Random.secure();
    final effectiveLen = targetLen.clamp(60, 4000);
    if (mode == TypingMode.highEntropy) {
      const chars =
          'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#\$%&*?';
      final buf = StringBuffer();
      for (int i = 0; i < effectiveLen; i++) {
        if (i > 0 && i % 6 == 0) buf.write(' ');
        buf.write(chars[rng.nextInt(chars.length)]);
      }
      return buf.toString();
    }
    final shuffled = List<String>.from(_proseSegments)..shuffle(rng);
    final buf = StringBuffer();
    int idx = 0;
    while (buf.length < effectiveLen) {
      if (buf.isNotEmpty) buf.write(' ');
      buf.write(shuffled[idx % shuffled.length]);
      idx++;
    }
    buf.write(' Confirmation code: ${nonce.toUpperCase()}.');
    return buf.toString();
  }

  void _addLocalAudit(String category, String action, String details) {
    auditLog = [
      AuditEntry(
        timestamp: _nowSec(),
        category: category,
        action: action,
        details: details,
      ),
      ...auditLog.take(99),
    ];
  }

  Future<dynamic> _ipcRequest(
    String method,
    String path, {
    Map<String, dynamic>? body,
  }) async {
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 2);
    try {
      final uri = Uri.parse('$daemonBaseUrl$path');
      final req = await client.openUrl(method, uri);
      req.headers.contentType = ContentType.json;
      if (activeSession != null && !activeSession!.isExpired) {
        req.headers.set('X-Admin-Session', activeSession!.token);
      }
      if (body != null) {
        req.write(jsonEncode(body));
      }
      final resp = await req.close();
      final text = await resp.transform(utf8.decoder).join();
      final decoded = text.isEmpty ? <String, dynamic>{} : jsonDecode(text);
      if (resp.statusCode >= 400) {
        final msg = decoded is Map && decoded['error'] != null
            ? decoded['error'].toString()
            : 'HTTP ${resp.statusCode}';
        throw Exception(msg);
      }
      return decoded;
    } finally {
      client.close(force: true);
    }
  }

  static int _nowSec() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

  static String _randomHex(int bytes) {
    final rng = Random.secure();
    return List.generate(
      bytes,
      (_) => rng.nextInt(256).toRadixString(16).padLeft(2, '0'),
    ).join();
  }
}

class _LocalPendingAnchor {
  int lastWallTs;
  int lastMonoMs;
  _LocalPendingAnchor({required this.lastWallTs, required this.lastMonoMs});
}
