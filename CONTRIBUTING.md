# Contributing to RiskGuard (Risk Technologies)

Thank you for contributing to **RiskGuard**.

## Prerequisites

- **Rust** 1.80+ (`rustup`, `cargo`)
- **Flutter** 3.47+ & **Dart** 3.14+
- **Android SDK** (API 35/36) & JDK 21 (for Android builds)
- **Node.js** 22+ (for Browser Extension tests)

## Verification Before Opening a Pull Request

All four test suites must pass with zero warnings:

```bash
# 1. Rust Core, Daemon, CLI & FFI
cd core && cargo test --workspace

# 2. Browser Extension
cd extensions/browser && npm test

# 3. Flutter Static Analysis & Tests
cd app && flutter analyze && flutter test

# 4. Android Native Build Check
cd app && flutter build apk --debug
```

## Coding Standards

- Never introduce bypasses to Admin Mode gates, HMAC policy seals, or anti-cheat verifiers.
- Any new weakening action must be gated via `RiskGuardEngine::enforce_change_permission`.
- Keep all OS tamper-resistance strictly within documented, platform-sanctioned APIs.
