import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:riskguard/main.dart';
import 'package:riskguard/models/riskguard_models.dart';
import 'package:riskguard/services/riskguard_controller.dart';
import 'package:riskguard/widgets/anti_cheat_typing_widget.dart';

void main() {
  testWidgets('Dashboard renders Risk Technologies branding and blocks adult domains in Live Policy Tester',
      (WidgetTester tester) async {
    final controller = RiskGuardController(enableDaemonProbe: false);
    addTearDown(controller.dispose);

    await tester.pumpWidget(RiskGuardApp(controller: controller));
    await tester.pump();

    expect(find.text('RiskGuard'), findsOneWidget);
    expect(find.text('RISK TECHNOLOGIES'), findsOneWidget);

    final testerInput = find.byKey(const Key('policy_tester_input'));
    await tester.scrollUntilVisible(testerInput, 300);
    await tester.enterText(testerInput, 'pornhub.com');
    await tester.ensureVisible(find.byKey(const Key('policy_tester_btn')));
    await tester.tap(find.byKey(const Key('policy_tester_btn')));
    await tester.pump();

    expect(find.textContaining('BLOCKED — Reason: adult_domain'), findsOneWidget);
  });

  testWidgets('Anti-cheat typing widget rejects bulk paste insertion and accepts manual typing',
      (WidgetTester tester) async {
    bool submitted = false;
    const sampleChallenge = TypingChallenge(
      id: 'ch1',
      nonce: 'abc123',
      expectedText: 'RiskGuard protects focus.',
      mode: TypingMode.prose,
      maxMistakes: 5,
    );

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: AntiCheatTypingChallengeWidget(
              challenge: sampleChallenge,
              onCancel: () {},
              onSubmit: ({
                required typedText,
                required keystrokes,
                required mistakeCount,
                required focusLostCount,
              }) async {
                submitted = true;
                return null;
              },
            ),
          ),
        ),
      ),
    );

    final inputFinder = find.byKey(const Key('anti_cheat_typing_input'));

    // 1. Attempt bulk paste -> blocked by AntiPasteInputFormatter!
    await tester.enterText(inputFinder, 'RiskGuard protects focus.');
    await tester.pump();
    expect(find.textContaining('Paste / autofill blocked'), findsOneWidget);
    expect(submitted, isFalse);

    // 2. Simulate manual character-by-character typing
    String current = '';
    for (final ch in sampleChallenge.expectedText.split('')) {
      current += ch;
      await tester.enterText(inputFinder, current);
      await tester.pump(const Duration(milliseconds: 50));
    }

    await tester.ensureVisible(find.byKey(const Key('submit_typing_challenge_btn')));
    await tester.tap(find.byKey(const Key('submit_typing_challenge_btn')));
    await tester.pump();

    expect(submitted, isTrue);
  });

  test('Controller enforces Admin Mode for weakening changes and supports 24h cooldown', () async {
    final controller = RiskGuardController(enableDaemonProbe: false);
    addTearDown(controller.dispose);

    expect(await controller.setAdminPin('RiskTech2026'), isNull);
    expect(controller.config.pinConfigured, isTrue);

    // Weakening change (disabling adult shield) must be rejected while locked
    final err = await controller
        .updateConfig(controller.config.copyWith(adultShieldEnabled: false));
    expect(err, isNotNull);
    expect(controller.config.adultShieldEnabled, isTrue);

    // Tightening change (adding a blocked site) succeeds immediately
    final tightenErr = await controller.addSiteRule(
      pattern: 'tiktok.com',
      matchType: SiteMatchType.wildcard,
      listType: ListType.block,
    );
    expect(tightenErr, isNull);
    expect(controller.siteRules.length, 1);

    // Whitelist addition weakens protection -> rejected while locked
    final whitelistErr = await controller.addSiteRule(
      pattern: 'example.com',
      matchType: SiteMatchType.exact,
      listType: ListType.whitelist,
    );
    expect(whitelistErr, isNotNull);

    // Opera Desktop / Mobile built-in VPN bypass endpoint blocked
    final operaVpnRes = await controller.testSite('api.sec-tunnel.com');
    expect(operaVpnRes.allowed, isFalse);
    expect(operaVpnRes.reason, 'doh_bypass_blocked');

    // Start 24-hour cooldown with valid PIN
    final waitErr = await controller.startCooldownUnlock(
        'RiskTech2026', 'Allow example.com');
    expect(waitErr, isNull);
    expect(controller.pendingChanges.length, 1);
    expect(controller.pendingChanges.first.requiredWaitSeconds, 86400);
    expect(controller.pendingChanges.first.status, PendingChangeStatus.waiting);
  });
}
