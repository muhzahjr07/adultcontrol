import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../models/riskguard_models.dart';
import '../theme/risk_theme.dart';

/// Custom TextInputFormatter that strictly rejects paste, autofill, drag-drop,
/// or any bulk multi-character insertion (> 2 chars at once).
class AntiPasteInputFormatter extends TextInputFormatter {
  final VoidCallback onAntiCheatViolation;

  AntiPasteInputFormatter({required this.onAntiCheatViolation});

  @override
  TextEditingValue formatEditUpdate(
    TextEditingValue oldValue,
    TextEditingValue newValue,
  ) {
    final delta = newValue.text.length - oldValue.text.length;
    if (delta > 2) {
      onAntiCheatViolation();
      return oldValue;
    }
    return newValue;
  }
}

/// Anti-cheat Long-Text Typing Challenge widget.
/// - Disables paste, context menu, interactive selection, suggestions, autocorrect.
/// - Records monotonic keystroke telemetry for verification.
/// - Highlights exact progress character-by-character and tracks mistakes & focus loss.
class AntiCheatTypingChallengeWidget extends StatefulWidget {
  final TypingChallenge challenge;
  final Future<String?> Function({
    required String typedText,
    required List<KeystrokeEvent> keystrokes,
    required int mistakeCount,
    required int focusLostCount,
  }) onSubmit;
  final VoidCallback onCancel;

  const AntiCheatTypingChallengeWidget({
    super.key,
    required this.challenge,
    required this.onSubmit,
    required this.onCancel,
  });

  @override
  State<AntiCheatTypingChallengeWidget> createState() =>
      _AntiCheatTypingChallengeWidgetState();
}

class _AntiCheatTypingChallengeWidgetState
    extends State<AntiCheatTypingChallengeWidget> with WidgetsBindingObserver {
  final TextEditingController _textController = TextEditingController();
  final Stopwatch _stopwatch = Stopwatch();
  final List<KeystrokeEvent> _keystrokes = [];

  String _previousText = '';
  int _mistakeCount = 0;
  int _focusLostCount = 0;
  String? _antiCheatAlert;
  String? _submitError;
  bool _submitting = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _textController.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.inactive ||
        state == AppLifecycleState.paused) {
      setState(() {
        _focusLostCount++;
        _antiCheatAlert =
            'Focus lost ($_focusLostCount/3). Stay on this screen while typing.';
      });
    }
  }

  void _handleTextChanged(String nextText) {
    if (!_stopwatch.isRunning) {
      _stopwatch.start();
    }
    final delta = nextText.length - _previousText.length;
    final elapsedMs = _stopwatch.elapsedMilliseconds;

    if (delta > 2) {
      setState(() {
        _antiCheatAlert =
            'Paste / autofill blocked by RiskGuard Anti-Cheat. Type manually.';
      });
      _textController.value = TextEditingValue(
        text: _previousText,
        selection: TextSelection.collapsed(offset: _previousText.length),
      );
      return;
    }

    if (delta < 0) {
      _keystrokes.add(KeystrokeEvent(
        elapsedMs: elapsedMs,
        insertedLen: 0,
        isBackspace: true,
      ));
    } else if (delta > 0) {
      final inserted = nextText.substring(_previousText.length);
      _keystrokes.add(KeystrokeEvent(
        elapsedMs: elapsedMs,
        insertedLen: delta,
        isBackspace: false,
        ch: delta == 1 ? inserted : null,
      ));
      // Check if latest character matches expected text
      final expected = widget.challenge.expectedText;
      final idx = nextText.length - 1;
      if (idx >= expected.length || nextText[idx] != expected[idx]) {
        _mistakeCount++;
      }
    }

    setState(() {
      _previousText = nextText;
      _antiCheatAlert = null;
      _submitError = null;
    });
  }

  Future<void> _submit() async {
    setState(() {
      _submitting = true;
      _submitError = null;
    });
    final err = await widget.onSubmit(
      typedText: _textController.text,
      keystrokes: List.unmodifiable(_keystrokes),
      mistakeCount: _mistakeCount,
      focusLostCount: _focusLostCount,
    );
    if (mounted) {
      setState(() {
        _submitting = false;
        _submitError = err;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final expected = widget.challenge.expectedText;
    final typed = _textController.text;
    final matchedPrefixLen = _computeMatchedPrefix(expected, typed);
    final progress = expected.isEmpty ? 0.0 : matchedPrefixLen / expected.length;
    final isComplete = typed == expected;

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                const Icon(Icons.keyboard_alt_rounded,
                    color: RiskColors.primaryLight),
                const SizedBox(width: 10),
                const Expanded(
                  child: Text(
                    'Anti-Cheat Long-Text Typing Challenge',
                    style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold),
                  ),
                ),
                TextButton(
                  onPressed: widget.onCancel,
                  child: const Text('Cancel'),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              'Type the exact passage below manually to unlock Admin Mode. '
              'Clipboard paste, autofill, and drag-and-drop are disabled.',
              style: const TextStyle(color: RiskColors.textSecondary, fontSize: 13),
            ),
            const SizedBox(height: 14),
            LinearProgressIndicator(
              value: progress,
              backgroundColor: RiskColors.bgDark,
              color: isComplete ? RiskColors.emerald : RiskColors.primary,
              minHeight: 8,
              borderRadius: BorderRadius.circular(6),
            ),
            const SizedBox(height: 8),
            Wrap(
              spacing: 16,
              runSpacing: 6,
              children: [
                Text(
                  'Progress: $matchedPrefixLen / ${expected.length} chars',
                  style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
                ),
                Text(
                  'Mistakes: $_mistakeCount / ${widget.challenge.maxMistakes}',
                  style: TextStyle(
                    fontSize: 13,
                    color: _mistakeCount > widget.challenge.maxMistakes
                        ? RiskColors.crimson
                        : RiskColors.textSecondary,
                  ),
                ),
                Text(
                  'Keystrokes: ${_keystrokes.length}',
                  style: const TextStyle(
                      fontSize: 13, color: RiskColors.textSecondary),
                ),
              ],
            ),
            if (_antiCheatAlert != null) ...[
              const SizedBox(height: 10),
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: RiskColors.crimson.withValues(alpha: 0.16),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: RiskColors.crimson),
                ),
                child: Row(
                  children: [
                    const Icon(Icons.gpp_bad_rounded,
                        color: RiskColors.crimson, size: 18),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        _antiCheatAlert!,
                        style: const TextStyle(
                            color: RiskColors.crimson, fontSize: 13),
                      ),
                    ),
                  ],
                ),
              ),
            ],
            const SizedBox(height: 14),
            // Target passage display (non-selectable!)
            Container(
              width: double.infinity,
              constraints: const BoxConstraints(maxHeight: 210),
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: RiskColors.bgDark,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: RiskColors.borderDark),
              ),
              child: SingleChildScrollView(
                child: RichText(
                  text: TextSpan(
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 14,
                      height: 1.55,
                    ),
                    children: [
                      TextSpan(
                        text: expected.substring(0, matchedPrefixLen),
                        style: const TextStyle(color: RiskColors.emerald),
                      ),
                      if (typed.length > matchedPrefixLen &&
                          matchedPrefixLen < expected.length)
                        TextSpan(
                          text: expected.substring(
                            matchedPrefixLen,
                            (typed.length).clamp(matchedPrefixLen, expected.length),
                          ),
                          style: const TextStyle(
                            color: Colors.white,
                            backgroundColor: RiskColors.crimson,
                          ),
                        ),
                      if (typed.length.clamp(matchedPrefixLen, expected.length) <
                          expected.length)
                        TextSpan(
                          text: expected.substring(
                            typed.length.clamp(matchedPrefixLen, expected.length),
                          ),
                          style: const TextStyle(color: RiskColors.textSecondary),
                        ),
                    ],
                  ),
                ),
              ),
            ),
            const SizedBox(height: 14),
            TextField(
              key: const Key('anti_cheat_typing_input'),
              controller: _textController,
              maxLines: 4,
              autocorrect: false,
              enableSuggestions: false,
              enableInteractiveSelection: false,
              contextMenuBuilder: null,
              inputFormatters: [
                AntiPasteInputFormatter(
                  onAntiCheatViolation: () {
                    setState(() {
                      _antiCheatAlert =
                          'Paste / autofill blocked by RiskGuard Anti-Cheat. Type manually.';
                    });
                  },
                ),
              ],
              onChanged: _handleTextChanged,
              decoration: const InputDecoration(
                hintText: 'Start typing the exact text above manually...',
              ),
            ),
            if (_submitError != null) ...[
              const SizedBox(height: 10),
              Text(_submitError!,
                  style: const TextStyle(color: RiskColors.crimson)),
            ],
            const SizedBox(height: 14),
            Row(
              mainAxisAlignment: MainAxisAlignment.end,
              children: [
                ElevatedButton.icon(
                  key: const Key('submit_typing_challenge_btn'),
                  onPressed: isComplete && !_submitting ? _submit : null,
                  icon: const Icon(Icons.verified_user_rounded),
                  label: Text(
                    _submitting
                        ? 'Verifying...'
                        : 'Verify & Unlock Admin Mode',
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  int _computeMatchedPrefix(String expected, String typed) {
    int i = 0;
    while (i < expected.length && i < typed.length && expected[i] == typed[i]) {
      i++;
    }
    return i;
  }
}
