# Changelog

All notable changes to **RiskGuard** (by **Risk Technologies**) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-02

### Added
- **Shared Rust Core (`riskguard-core`)**:
  - Bundled curated adult domain list, adult keyword list, DoH bypass list, and SafeSearch / YouTube Restricted Mode CNAME mappings.
  - Unified Blocklist & Whitelist evaluator for Sites (`exact`, `wildcard`, `url_prefix`), Keywords (Aho-Corasick whole-word, substring, regex, whitelist masking), and Apps, plus Strict Whitelist-Only Mode.
  - Weekly Schedules (including overnight/cross-midnight ranges) and Daily Usage Quotas with monotonic anti-clock-tampering protection.
  - Admin Mode with Argon2id PIN hashing, smart tightening/weakening asymmetry, monotonic 24-Hour Cooldown Wait state machine, Anti-Cheat Long-Text Typing Challenge engine, and HMAC-SHA256 signed 15-minute Uninstall Tokens.
  - HMAC-SHA256 sealed SQLite policy store and SHA-256 hash-chained audit logs.
- **Desktop Privileged Daemon & CLI (`riskguard-daemon`, `riskguard-cli`, `riskguard-ffi`)**:
  - Local RFC-1035 UDP DNS filtering proxy with SafeSearch redirection.
  - Cross-platform desktop process guard and foreground daily quota tracker.
  - Local HTTP/JSON IPC server (`127.0.0.1:17420`), integrity diagnostics CLI, and C-ABI FFI bridge.
- **Manifest V3 Browser Extension (`extensions/browser`)**:
  - Real-time URL, search query, SafeSearch, and DOM keyword filtering synced with `riskguard-daemon`.
  - Branded Risk Technologies block page and Chrome/Edge/Firefox Enterprise Managed Policy templates.
- **Unified Flutter Desktop & Mobile Application (`app/`)**:
  - Responsive Risk Technologies dark enterprise console across Windows, macOS, Linux, Android, and iOS.
  - Live Policy Tester, Block & Allow Manager, Weekly Schedule & Daily Quota Builder, Admin Gate (24h countdown + paste-blocking `AntiCheatTypingChallengeWidget`), Uninstall Token issuer, and Audit Trail viewer.
- **Native Mobile Enforcement**:
  - **Android (Kotlin)**: `RiskGuardVpnService` local DNS blocker, `RiskGuardAccessibilityService` app/keyword/Settings uninstall guard, `UsageStatsManager` daily quotas, `RiskGuardDeviceAdminReceiver`, and `BootReceiver`.
  - **iOS (Swift)**: `RiskGuardScreenTimeBridge` using `FamilyControls` and `ManagedSettings` (`denyAppRemoval` & web content filtering).
- **Packaging, CI/CD & Documentation**:
  - Linux `systemd`, Windows `LocalSystem` Service, and macOS `LaunchDaemon` packaging & token-gated uninstall scripts.
  - Static RiskGuard product website (`site/`) for GitHub Pages and automated CI/Release/Pages GitHub Actions workflows.
