enum ListType { block, whitelist }

enum SiteMatchType { exact, wildcard, urlPrefix }

enum KeywordMatchType { word, substring, regex }

enum KeywordScope { all, url, content, windowTitle }

enum AppPlatform { all, windows, macos, linux, android, ios }

enum ScheduleMode { blockDuring, allowOnlyDuring }

enum TargetType { app, site, category, global }

enum GateMode { either, waitOnly, typingOnly, both }

enum TypingMode { prose, highEntropy }

enum PendingChangeStatus { waiting, windowOpen, applied, cancelled, expired }

class SiteRule {
  final String id;
  final String pattern;
  final SiteMatchType matchType;
  final ListType listType;
  final String category;
  final bool enabled;

  const SiteRule({
    required this.id,
    required this.pattern,
    required this.matchType,
    required this.listType,
    required this.category,
    this.enabled = true,
  });

  Map<String, dynamic> toJson() => {
        'id': id,
        'pattern': pattern,
        'match_type': switch (matchType) {
          SiteMatchType.exact => 'exact',
          SiteMatchType.wildcard => 'wildcard',
          SiteMatchType.urlPrefix => 'url_prefix',
        },
        'list_type': listType == ListType.block ? 'block' : 'whitelist',
        'category': category,
        'enabled': enabled,
      };

  factory SiteRule.fromJson(Map<String, dynamic> j) => SiteRule(
        id: j['id'] as String,
        pattern: j['pattern'] as String,
        matchType: switch (j['match_type']) {
          'exact' => SiteMatchType.exact,
          'url_prefix' => SiteMatchType.urlPrefix,
          _ => SiteMatchType.wildcard,
        },
        listType: j['list_type'] == 'whitelist'
            ? ListType.whitelist
            : ListType.block,
        category: (j['category'] as String?) ?? 'custom',
        enabled: (j['enabled'] as bool?) ?? true,
      );
}

class KeywordRule {
  final String id;
  final String keyword;
  final KeywordMatchType matchType;
  final ListType listType;
  final KeywordScope scope;
  final bool enabled;

  const KeywordRule({
    required this.id,
    required this.keyword,
    required this.matchType,
    required this.listType,
    required this.scope,
    this.enabled = true,
  });

  Map<String, dynamic> toJson() => {
        'id': id,
        'keyword': keyword,
        'match_type': switch (matchType) {
          KeywordMatchType.word => 'word',
          KeywordMatchType.substring => 'substring',
          KeywordMatchType.regex => 'regex',
        },
        'list_type': listType == ListType.block ? 'block' : 'whitelist',
        'scope': switch (scope) {
          KeywordScope.all => 'all',
          KeywordScope.url => 'url',
          KeywordScope.content => 'content',
          KeywordScope.windowTitle => 'window_title',
        },
        'enabled': enabled,
      };

  factory KeywordRule.fromJson(Map<String, dynamic> j) => KeywordRule(
        id: j['id'] as String,
        keyword: j['keyword'] as String,
        matchType: switch (j['match_type']) {
          'substring' => KeywordMatchType.substring,
          'regex' => KeywordMatchType.regex,
          _ => KeywordMatchType.word,
        },
        listType: j['list_type'] == 'whitelist'
            ? ListType.whitelist
            : ListType.block,
        scope: switch (j['scope']) {
          'url' => KeywordScope.url,
          'content' => KeywordScope.content,
          'window_title' => KeywordScope.windowTitle,
          _ => KeywordScope.all,
        },
        enabled: (j['enabled'] as bool?) ?? true,
      );
}

class AppRule {
  final String id;
  final AppPlatform platform;
  final String identifier;
  final String displayName;
  final ListType listType;
  final String category;
  final bool enabled;

  const AppRule({
    required this.id,
    required this.platform,
    required this.identifier,
    required this.displayName,
    required this.listType,
    required this.category,
    this.enabled = true,
  });

  Map<String, dynamic> toJson() => {
        'id': id,
        'platform': platform.name,
        'identifier': identifier,
        'display_name': displayName,
        'list_type': listType == ListType.block ? 'block' : 'whitelist',
        'category': category,
        'enabled': enabled,
      };

  factory AppRule.fromJson(Map<String, dynamic> j) => AppRule(
        id: j['id'] as String,
        platform: AppPlatform.values.firstWhere(
          (e) => e.name == j['platform'],
          orElse: () => AppPlatform.all,
        ),
        identifier: j['identifier'] as String,
        displayName: (j['display_name'] as String?) ?? (j['identifier'] as String),
        listType: j['list_type'] == 'whitelist'
            ? ListType.whitelist
            : ListType.block,
        category: (j['category'] as String?) ?? 'general',
        enabled: (j['enabled'] as bool?) ?? true,
      );
}

class ScheduleRule {
  final String id;
  final String name;
  final int daysMask; // bit 0 = Mon .. bit 6 = Sun
  final int startMinute;
  final int endMinute;
  final ScheduleMode mode;
  final TargetType targetType;
  final String targetIdentifier;
  final bool enabled;

  const ScheduleRule({
    required this.id,
    required this.name,
    required this.daysMask,
    required this.startMinute,
    required this.endMinute,
    required this.mode,
    required this.targetType,
    required this.targetIdentifier,
    this.enabled = true,
  });

  String get formattedWindow =>
      '${_fmtMin(startMinute)} – ${_fmtMin(endMinute)}';

  static String _fmtMin(int m) {
    final h = (m ~/ 60).toString().padLeft(2, '0');
    final min = (m % 60).toString().padLeft(2, '0');
    return '$h:$min';
  }

  Map<String, dynamic> toJson() => {
        'id': id,
        'name': name,
        'days_mask': daysMask,
        'start_minute': startMinute,
        'end_minute': endMinute,
        'mode': mode == ScheduleMode.blockDuring
            ? 'block_during'
            : 'allow_only_during',
        'target_type': targetType.name,
        'target_identifier': targetIdentifier,
        'enabled': enabled,
      };

  factory ScheduleRule.fromJson(Map<String, dynamic> j) => ScheduleRule(
        id: j['id'] as String,
        name: j['name'] as String,
        daysMask: (j['days_mask'] as num).toInt(),
        startMinute: (j['start_minute'] as num).toInt(),
        endMinute: (j['end_minute'] as num).toInt(),
        mode: j['mode'] == 'allow_only_during'
            ? ScheduleMode.allowOnlyDuring
            : ScheduleMode.blockDuring,
        targetType: TargetType.values.firstWhere(
          (e) => e.name == j['target_type'],
          orElse: () => TargetType.app,
        ),
        targetIdentifier: j['target_identifier'] as String,
        enabled: (j['enabled'] as bool?) ?? true,
      );
}

class QuotaRule {
  final String id;
  final TargetType targetType;
  final String targetIdentifier;
  final int dailyLimitSeconds;
  final int resetHour;
  final bool enabled;

  const QuotaRule({
    required this.id,
    required this.targetType,
    required this.targetIdentifier,
    required this.dailyLimitSeconds,
    this.resetHour = 0,
    this.enabled = true,
  });

  Map<String, dynamic> toJson() => {
        'id': id,
        'target_type': targetType.name,
        'target_identifier': targetIdentifier,
        'daily_limit_seconds': dailyLimitSeconds,
        'reset_hour': resetHour,
        'enabled': enabled,
      };

  factory QuotaRule.fromJson(Map<String, dynamic> j) => QuotaRule(
        id: j['id'] as String,
        targetType: TargetType.values.firstWhere(
          (e) => e.name == j['target_type'],
          orElse: () => TargetType.app,
        ),
        targetIdentifier: j['target_identifier'] as String,
        dailyLimitSeconds: (j['daily_limit_seconds'] as num).toInt(),
        resetHour: (j['reset_hour'] as num?)?.toInt() ?? 0,
        enabled: (j['enabled'] as bool?) ?? true,
      );
}

class AdminConfig {
  final bool pinConfigured;
  final GateMode gateMode;
  final int cooldownSeconds;
  final int confirmationWindowSeconds;
  final int adminSessionSeconds;
  final int typingLength;
  final TypingMode typingMode;
  final int typingMaxMistakes;
  final bool allowImmediateTighten;
  final bool uninstallLocked;
  final bool strictWhitelistMode;
  final bool adultShieldEnabled;
  final bool whitelistOverridesAdult;
  final bool safesearchEnabled;
  final bool dohBlockEnabled;

  const AdminConfig({
    this.pinConfigured = false,
    this.gateMode = GateMode.either,
    this.cooldownSeconds = 86400,
    this.confirmationWindowSeconds = 1800,
    this.adminSessionSeconds = 900,
    this.typingLength = 1000,
    this.typingMode = TypingMode.prose,
    this.typingMaxMistakes = 15,
    this.allowImmediateTighten = true,
    this.uninstallLocked = true,
    this.strictWhitelistMode = false,
    this.adultShieldEnabled = true,
    this.whitelistOverridesAdult = false,
    this.safesearchEnabled = true,
    this.dohBlockEnabled = true,
  });

  AdminConfig copyWith({
    bool? pinConfigured,
    GateMode? gateMode,
    int? cooldownSeconds,
    int? confirmationWindowSeconds,
    int? adminSessionSeconds,
    int? typingLength,
    TypingMode? typingMode,
    int? typingMaxMistakes,
    bool? allowImmediateTighten,
    bool? uninstallLocked,
    bool? strictWhitelistMode,
    bool? adultShieldEnabled,
    bool? whitelistOverridesAdult,
    bool? safesearchEnabled,
    bool? dohBlockEnabled,
  }) =>
      AdminConfig(
        pinConfigured: pinConfigured ?? this.pinConfigured,
        gateMode: gateMode ?? this.gateMode,
        cooldownSeconds: cooldownSeconds ?? this.cooldownSeconds,
        confirmationWindowSeconds:
            confirmationWindowSeconds ?? this.confirmationWindowSeconds,
        adminSessionSeconds: adminSessionSeconds ?? this.adminSessionSeconds,
        typingLength: typingLength ?? this.typingLength,
        typingMode: typingMode ?? this.typingMode,
        typingMaxMistakes: typingMaxMistakes ?? this.typingMaxMistakes,
        allowImmediateTighten:
            allowImmediateTighten ?? this.allowImmediateTighten,
        uninstallLocked: uninstallLocked ?? this.uninstallLocked,
        strictWhitelistMode: strictWhitelistMode ?? this.strictWhitelistMode,
        adultShieldEnabled: adultShieldEnabled ?? this.adultShieldEnabled,
        whitelistOverridesAdult:
            whitelistOverridesAdult ?? this.whitelistOverridesAdult,
        safesearchEnabled: safesearchEnabled ?? this.safesearchEnabled,
        dohBlockEnabled: dohBlockEnabled ?? this.dohBlockEnabled,
      );

  Map<String, dynamic> toJson() => {
        'pin_configured': pinConfigured,
        'gate_mode': switch (gateMode) {
          GateMode.either => 'either',
          GateMode.waitOnly => 'wait_only',
          GateMode.typingOnly => 'typing_only',
          GateMode.both => 'both',
        },
        'cooldown_seconds': cooldownSeconds,
        'confirmation_window_seconds': confirmationWindowSeconds,
        'admin_session_seconds': adminSessionSeconds,
        'typing_length': typingLength,
        'typing_mode':
            typingMode == TypingMode.highEntropy ? 'high_entropy' : 'prose',
        'typing_max_mistakes': typingMaxMistakes,
        'allow_immediate_tighten': allowImmediateTighten,
        'uninstall_locked': uninstallLocked,
        'strict_whitelist_mode': strictWhitelistMode,
        'adult_shield_enabled': adultShieldEnabled,
        'whitelist_overrides_adult': whitelistOverridesAdult,
        'safesearch_enabled': safesearchEnabled,
        'doh_block_enabled': dohBlockEnabled,
      };

  factory AdminConfig.fromJson(Map<String, dynamic> j) => AdminConfig(
        pinConfigured: (j['pin_configured'] as bool?) ?? false,
        gateMode: switch (j['gate_mode']) {
          'wait_only' => GateMode.waitOnly,
          'typing_only' => GateMode.typingOnly,
          'both' => GateMode.both,
          _ => GateMode.either,
        },
        cooldownSeconds: (j['cooldown_seconds'] as num?)?.toInt() ?? 86400,
        confirmationWindowSeconds:
            (j['confirmation_window_seconds'] as num?)?.toInt() ?? 1800,
        adminSessionSeconds:
            (j['admin_session_seconds'] as num?)?.toInt() ?? 900,
        typingLength: (j['typing_length'] as num?)?.toInt() ?? 1000,
        typingMode: j['typing_mode'] == 'high_entropy'
            ? TypingMode.highEntropy
            : TypingMode.prose,
        typingMaxMistakes: (j['typing_max_mistakes'] as num?)?.toInt() ?? 15,
        allowImmediateTighten: (j['allow_immediate_tighten'] as bool?) ?? true,
        uninstallLocked: (j['uninstall_locked'] as bool?) ?? true,
        strictWhitelistMode: (j['strict_whitelist_mode'] as bool?) ?? false,
        adultShieldEnabled: (j['adult_shield_enabled'] as bool?) ?? true,
        whitelistOverridesAdult:
            (j['whitelist_overrides_adult'] as bool?) ?? false,
        safesearchEnabled: (j['safesearch_enabled'] as bool?) ?? true,
        dohBlockEnabled: (j['doh_block_enabled'] as bool?) ?? true,
      );
}

class PendingChange {
  final String id;
  final String actionSummary;
  final int requestedWallTs;
  final int accumulatedElapsedSeconds;
  final int requiredWaitSeconds;
  final int confirmationWindowSeconds;
  final int? windowOpenedWallTs;
  final PendingChangeStatus status;
  final bool requiresTypingAfterWait;

  const PendingChange({
    required this.id,
    required this.actionSummary,
    required this.requestedWallTs,
    required this.accumulatedElapsedSeconds,
    required this.requiredWaitSeconds,
    required this.confirmationWindowSeconds,
    this.windowOpenedWallTs,
    required this.status,
    required this.requiresTypingAfterWait,
  });

  int get remainingSeconds =>
      (requiredWaitSeconds - accumulatedElapsedSeconds).clamp(0, requiredWaitSeconds);

  factory PendingChange.fromJson(Map<String, dynamic> j) => PendingChange(
        id: j['id'] as String,
        actionSummary: j['action_summary'] as String,
        requestedWallTs: (j['requested_wall_ts'] as num).toInt(),
        accumulatedElapsedSeconds:
            (j['accumulated_elapsed_seconds'] as num).toInt(),
        requiredWaitSeconds: (j['required_wait_seconds'] as num).toInt(),
        confirmationWindowSeconds:
            (j['confirmation_window_seconds'] as num).toInt(),
        windowOpenedWallTs: (j['window_opened_wall_ts'] as num?)?.toInt(),
        status: switch (j['status']) {
          'window_open' => PendingChangeStatus.windowOpen,
          'applied' => PendingChangeStatus.applied,
          'cancelled' => PendingChangeStatus.cancelled,
          'expired' => PendingChangeStatus.expired,
          _ => PendingChangeStatus.waiting,
        },
        requiresTypingAfterWait:
            (j['requires_typing_after_wait'] as bool?) ?? false,
      );
}

class TypingChallenge {
  final String id;
  final String nonce;
  final String expectedText;
  final TypingMode mode;
  final int maxMistakes;

  const TypingChallenge({
    required this.id,
    required this.nonce,
    required this.expectedText,
    required this.mode,
    required this.maxMistakes,
  });

  factory TypingChallenge.fromJson(Map<String, dynamic> j) => TypingChallenge(
        id: j['id'] as String,
        nonce: j['nonce'] as String,
        expectedText: j['expected_text'] as String,
        mode: j['mode'] == 'high_entropy'
            ? TypingMode.highEntropy
            : TypingMode.prose,
        maxMistakes: (j['max_mistakes'] as num?)?.toInt() ?? 15,
      );
}

class KeystrokeEvent {
  final int elapsedMs;
  final int insertedLen;
  final bool isBackspace;
  final String? ch;

  const KeystrokeEvent({
    required this.elapsedMs,
    required this.insertedLen,
    required this.isBackspace,
    this.ch,
  });

  Map<String, dynamic> toJson() => {
        'elapsed_ms': elapsedMs,
        'inserted_len': insertedLen,
        'is_backspace': isBackspace,
        'ch': ch,
      };
}

class AdminSession {
  final String token;
  final int issuedWallTs;
  final int expiresWallTs;
  final String unlockedVia;

  const AdminSession({
    required this.token,
    required this.issuedWallTs,
    required this.expiresWallTs,
    required this.unlockedVia,
  });

  bool get isExpired =>
      DateTime.now().millisecondsSinceEpoch ~/ 1000 > expiresWallTs;

  int get remainingSeconds =>
      (expiresWallTs - (DateTime.now().millisecondsSinceEpoch ~/ 1000))
          .clamp(0, 86400);

  factory AdminSession.fromJson(Map<String, dynamic> j) => AdminSession(
        token: j['token'] as String,
        issuedWallTs: (j['issued_wall_ts'] as num).toInt(),
        expiresWallTs: (j['expires_wall_ts'] as num).toInt(),
        unlockedVia: j['unlocked_via'] as String,
      );
}

class UninstallToken {
  final String token;
  final int issuedWallTs;
  final int expiresWallTs;
  final String signature;

  const UninstallToken({
    required this.token,
    required this.issuedWallTs,
    required this.expiresWallTs,
    required this.signature,
  });

  Map<String, dynamic> toJson() => {
        'token': token,
        'issued_wall_ts': issuedWallTs,
        'expires_wall_ts': expiresWallTs,
        'signature': signature,
      };

  factory UninstallToken.fromJson(Map<String, dynamic> j) => UninstallToken(
        token: j['token'] as String,
        issuedWallTs: (j['issued_wall_ts'] as num).toInt(),
        expiresWallTs: (j['expires_wall_ts'] as num).toInt(),
        signature: j['signature'] as String,
      );
}

class AuditEntry {
  final int timestamp;
  final String category;
  final String action;
  final String details;

  const AuditEntry({
    required this.timestamp,
    required this.category,
    required this.action,
    required this.details,
  });

  factory AuditEntry.fromJson(Map<String, dynamic> j) => AuditEntry(
        timestamp: (j['timestamp'] as num).toInt(),
        category: j['category'] as String,
        action: j['action'] as String,
        details: j['details'] as String,
      );
}

class EvaluationResult {
  final bool allowed;
  final String? reason;
  final String? matchedRule;
  final String? safesearchRedirect;

  const EvaluationResult({
    required this.allowed,
    this.reason,
    this.matchedRule,
    this.safesearchRedirect,
  });

  factory EvaluationResult.fromJson(Map<String, dynamic> j) => EvaluationResult(
        allowed: (j['allowed'] as bool?) ?? true,
        reason: j['reason'] as String?,
        matchedRule: j['matched_rule'] as String?,
        safesearchRedirect: j['safesearch_redirect'] as String?,
      );
}

class NativeProtectionStatus {
  final bool vpnActive;
  final bool accessibilityEnabled;
  final bool usageStatsEnabled;
  final bool deviceAdminEnabled;
  final bool iosFamilyControlsAuthorized;

  const NativeProtectionStatus({
    this.vpnActive = false,
    this.accessibilityEnabled = false,
    this.usageStatsEnabled = false,
    this.deviceAdminEnabled = false,
    this.iosFamilyControlsAuthorized = false,
  });

  factory NativeProtectionStatus.fromMap(Map<dynamic, dynamic> m) =>
      NativeProtectionStatus(
        vpnActive: (m['vpnActive'] as bool?) ?? false,
        accessibilityEnabled: (m['accessibilityEnabled'] as bool?) ?? false,
        usageStatsEnabled: (m['usageStatsEnabled'] as bool?) ?? false,
        deviceAdminEnabled: (m['deviceAdminEnabled'] as bool?) ?? false,
        iosFamilyControlsAuthorized:
            (m['iosFamilyControlsAuthorized'] as bool?) ?? false,
      );
}
