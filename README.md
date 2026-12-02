<p align="center">
  <img src="docs/assets/banner.jpg" alt="RiskGuard by Risk Technologies" width="100%" />
</p>

<h1 align="center">RiskGuard by Risk Technologies</h1>

<p align="center">
  <strong>Cross-platform Desktop &amp; Mobile Adult Content Control, Time-Based App/Site Usage Limits, Blocklists &amp; Whitelists, Uninstall Protection, and High-Friction Admin Mode (24-Hour Wait &amp; Anti-Cheat Long-Text Typing).</strong>
</p>

<p align="center">
  <a href="https://github.com/muhzahjr07/adultcontrol/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/muhzahjr07/adultcontrol/ci.yml?label=CI&logo=github" alt="CI Status" /></a>
  <a href="https://github.com/muhzahjr07/adultcontrol/releases/latest"><img src="https://img.shields.io/github/v/release/muhzahjr07/adultcontrol?color=0ea5e9&label=Release" alt="Latest Release" /></a>
  <a href="https://muhzahjr07.github.io/adultcontrol/"><img src="https://img.shields.io/badge/Website-RiskGuard%20Docs-10b981?logo=googlechrome&logoColor=white" alt="Website" /></a>
  <img src="https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Android%20%7C%20iOS-1e293b" alt="Platforms" />
  <img src="https://img.shields.io/badge/Core-Rust%20%2B%20Flutter%20%2B%20Kotlin%20%2B%20Swift-38bdf8" alt="Tech Stack" />
</p>

---

## Overview

**RiskGuard** is an enterprise-grade, 100% local-first content and application control platform developed for **Risk Technologies**. It combines a privileged **Rust enforcement daemon** (Desktop), native **Kotlin** (Android) and **Swift** (iOS) OS guards, a **Manifest V3 Browser Extension**, and a unified **Flutter** Desktop & Mobile console.

### Key Features

- **Full Adult Content Shield**: Bundled adult domain & keyword lists, SafeSearch & YouTube Restricted Mode DNS/URL enforcement, public DoH/DoT bypass prevention, and Aho-Corasick real-time keyword filtering across URLs, search queries, web content, and window titles.
- **Unified Blocklists & Whitelists**: Granular allow/deny rules for **Sites** (`exact`, `*.wildcard`, `url/path/*`), **Keywords** (`word`, `substring`, `regex`, with whitelist exception masking), and **Apps** (desktop executables, Android package IDs, iOS app tokens), plus **Strict Whitelist-Only Mode**.
- **Time-Based App & Site Usage Control**: Weekly schedules (supporting overnight/cross-midnight ranges and `Block During` vs. `Allow Only During` modes) and daily foreground usage quotas guarded against system clock tampering.
- **High-Friction Admin Mode Gates**:
  - *Tightening* protection (adding new blocks or shorter limits) can apply immediately.
  - *Weakening* protection (removing blocks, adding whitelists, relaxing schedules/quotas, pausing protection, or unlocking uninstall) requires verifying the Argon2id Admin PIN **plus** passing either:
    1. **24-Hour Cooldown Wait** — Monotonic-clock-verified countdown (configurable 1h–7d) that rejects clock fast-forwarding/rollbacks, allows one-tap cancellation at any time, and opens a bounded 30-minute confirmation window once elapsed.
    2. **Anti-Cheat Long-Text Typing Challenge** — Randomized 1,000+ character prose or high-entropy verification with paste, autofill, drag-and-drop, and scripted burst insertion strictly blocked at both the UI and Rust core verifier levels.
  - Configurable Admin Gate modes: `Either`, `24h Wait Only`, `Long-Text Typing Only`, or `Both`.
- **Tamper-Resistant Uninstall Protection**:
  - **Desktop**: Privileged `systemd` / Windows `LocalSystem` Service / macOS `LaunchDaemon`, HMAC-SHA256 sealed SQLite store, hash-chained audit logs, browser enterprise policies, and **cryptographically signed 15-minute Uninstall Tokens**.
  - **Android**: `DeviceAdminReceiver`, `AccessibilityService` Settings/Uninstall screen guard, local DNS `VpnService`, `UsageStatsManager` daily quotas, and `BootReceiver`.
  - **iOS**: `FamilyControls` + `ManagedSettings` (`denyAppRemoval` & `webContent.blockedByFilter`) ready for Xcode entitlement & MDM deployment.

---

## Screenshots

### Desktop Security Console & Live Policy Tester
<p align="center">
  <img src="docs/assets/screenshot_dashboard.jpg" alt="RiskGuard Desktop Dashboard" width="92%" />
</p>

### Admin Mode — 24-Hour Cooldown & Anti-Cheat Long-Text Typing Gate
<p align="center">
  <img src="docs/assets/screenshot_admin_gate.jpg" alt="RiskGuard Admin Gate" width="92%" />
</p>

### Mobile App — Block & Allow Lists, Time Limits & Uninstall Protection
<p align="center">
  <img src="docs/assets/screenshot_mobile.jpg" alt="RiskGuard Mobile Screens" width="92%" />
</p>

---

## System Architecture

```mermaid
flowchart TD
    UI["Flutter Unified UI (Risk Technologies)<br/>Windows / macOS / Linux / Android / iOS"]

    subgraph Desktop["Desktop Enforcement"]
        IPC["Local HTTP/JSON IPC (127.0.0.1:17420)"]
        Daemon["riskguard-daemon (Rust Service)"]
        DNS["Local RFC-1035 DNS Filter & SafeSearch"]
        Proc["Process Watcher & Daily Quota Enforcer"]
        Ext["Manifest V3 Browser Extension<br/>(Chrome / Edge / Brave / Firefox)"]
    end

    subgraph Mobile["Mobile Enforcement"]
        Android["Android Kotlin Services<br/>VpnService + Accessibility + UsageStats + DeviceAdmin"]
        iOS["iOS Swift Frameworks<br/>FamilyControls + ManagedSettings"]
    end

    subgraph Core["Shared Core (core/riskguard-core)"]
        Engine["Site / Aho-Corasick Keyword / App Matchers"]
        Time["Weekly Schedules + Monotonic Clock Guard"]
        Gate["Argon2id PIN + 24h Cooldown + Anti-Cheat Typing"]
        Store["HMAC-SHA256 Sealed SQLite + Hash-Chained Audit Log"]
    end

    UI --> IPC --> Daemon --> Core
    Daemon --> DNS
    Daemon --> Proc
    Ext --> IPC
    UI --> Android
    UI --> iOS
```

---

## Packages & Releases

Download prebuilt release packages and SHA-256 checksums from the [**GitHub Releases**](https://github.com/muhzahjr07/adultcontrol/releases) page:

| Package | Target Platform | Contents |
| :--- | :--- | :--- |
| `riskguard-linux-x86_64-v1.0.0.tar.gz` | Linux (x86_64) | `riskguard-daemon`, `riskguard-cli`, `libriskguard_ffi.so`, `systemd` unit, token-gated uninstaller, blocklists |
| `riskguard-browser-extension-v1.0.0.zip` | Chrome, Edge, Brave, Firefox, Opera, Opera GX | Manifest V3 Web Shield extension + Enterprise Managed Policy JSON templates |
| `riskguard-android-v1.0.0.apk` | Android 8.0+ | Flutter Mobile UI + Kotlin `VpnService`, `AccessibilityService`, `UsageStats`, `DeviceAdminReceiver` |
| `SHA256SUMS.txt` | All Platforms | Cryptographic SHA-256 verification checksums |

---

## Repository Layout

```text
adultcontrol/
├── core/                         # Rust workspace
│   ├── riskguard-core/           # Shared policy engine, time controls, admin gates, HMAC SQLite store
│   ├── riskguard-daemon/         # Privileged desktop service (DNS proxy, process guard, IPC API)
│   ├── riskguard-cli/            # Diagnostics & token-gated uninstall verifier
│   └── riskguard-ffi/            # C-ABI native library bridge
├── app/                          # Flutter 3.x unified Desktop & Mobile application
│   ├── lib/                      # Branded UI, controller, anti-cheat typing widget, MethodChannel bridge
│   ├── android/                  # Kotlin VpnService, AccessibilityService, UsageStats, DeviceAdminReceiver
│   └── ios/                      # Swift FamilyControls & ManagedSettings bridge
├── extensions/browser/           # Manifest V3 extension + Chrome/Firefox enterprise policy templates
├── blocklists/                   # Bundled adult domains, adult keywords, and DoH resolver lists
├── packaging/                    # systemd, Windows LocalSystem Service, macOS LaunchDaemon & uninstallers
├── site/                         # Static product website deployed via GitHub Pages
└── docs/                         # Architecture, User Guide, Deployment & Security documentation
```

---

## Quick Start

### 1. Build & Test Rust Core, Daemon & CLI
```bash
cd core
cargo test --workspace
cargo build --release --workspace
```

### 2. Run the Desktop Daemon Locally
```bash
./core/target/release/riskguard-daemon \
  --data-dir ./dev-data \
  --dns-bind 127.0.0.1:5353 \
  --ipc-bind 127.0.0.1:17420 \
  --enforce-process-kill=false
```

### 3. Run & Test the Flutter Desktop / Mobile App
```bash
cd app
flutter pub get
flutter analyze
flutter test
flutter build apk --debug
```

### 4. Test the Manifest V3 Browser Extension
```bash
cd extensions/browser
npm test
```

---

## Documentation

- [**Product Website**](https://muhzahjr07.github.io/adultcontrol/) — Landing page, features, and release downloads
- [**User & Admin Guide**](docs/USER_GUIDE.md) — Step-by-step usage for lists, schedules, quotas, 24h wait, and long-text typing
- [**System Architecture & IPC API**](docs/ARCHITECTURE.md) — Engine internals, database schema, IPC endpoints, and cryptographic design
- [**Deployment, MDM & Security Guide**](docs/DEPLOYMENT_AND_SECURITY.md) — Linux, Windows, macOS, Android, and iOS production rollout
- [**Security Policy**](SECURITY.md) — Threat model, OS boundaries, and vulnerability reporting
- [**Changelog**](CHANGELOG.md) — Version history

---

<p align="center">
  <strong>Developed for Risk Technologies</strong> &bull; Copyright &copy; 2026 Risk Technologies. All rights reserved.
</p>
