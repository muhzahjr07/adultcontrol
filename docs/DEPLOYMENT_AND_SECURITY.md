# RiskGuard Deployment & Security Guide (Risk Technologies)

## 1. Architecture Overview

RiskGuard operates with defense-in-depth across Desktop (Windows, macOS, Linux) and Mobile (Android, iOS):

- **Shared Policy & Security Engine (`core/riskguard-core`)**:
  - Curated adult domain & keyword lists + custom Blocklists & Whitelists (Sites, Keywords, Apps).
  - Aho-Corasick multi-pattern keyword engine with whole-word boundaries and whitelist exceptions.
  - Weekly schedules (including cross-midnight intervals) and daily usage budgets.
  - Anti-tamper monotonic clock guard rejecting system-clock rollbacks or fast-forwards.
  - HMAC-SHA256 policy sealing and SHA-256 hash-chained audit logs.
- **Admin Mode High-Friction Gates**:
  - *Tightening* protection (adding blocks / stricter limits) applies immediately when `allow_immediate_tighten` is enabled.
  - *Weakening* protection (removing blocks, whitelisting, relaxing schedules/quotas, pausing Adult Shield, or unlocking uninstall) requires PIN verification plus either:
    1. **24-Hour Cooldown Wait** (configurable 1h–7d, monotonic-clock verified, 30-min confirmation window), or
    2. **Anti-Cheat Long-Text Typing Challenge** (default 1,000 characters, paste/autofill/drop blocked, per-keystroke monotonic telemetry verified).
  - Policy supports `Either`, `24h Only`, `Typing Only`, or `Both`.

## 2. Desktop Deployment

### Linux
1. Build release binaries: `cd core && cargo build --release`
2. Copy `target/release/riskguard-daemon` and `target/release/riskguard-cli` to `/usr/local/bin/`.
3. Install `packaging/linux/riskguard-daemon.service` to `/etc/systemd/system/` and run:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now riskguard-daemon
   sudo chattr +i /etc/systemd/system/riskguard-daemon.service
   ```
4. Point system DNS (`systemd-resolved` / NetworkManager) to `127.0.0.1` and install Chrome/Firefox managed policies from `extensions/browser/policies/`.
5. To uninstall later, obtain a signed Uninstall Token from RiskGuard Admin Mode and run:
   ```bash
   sudo bash packaging/linux/uninstall-riskguard.sh '<TOKEN_JSON>'
   ```

### Windows
1. Build `riskguard-daemon.exe`, `riskguard-cli.exe`, and the Flutter Windows app (`flutter build windows`).
2. Run `packaging/windows/install-service.ps1` as Administrator.
3. Deploy `extensions/browser/policies/chrome_managed_policy.json` via Windows Group Policy / Registry under `HKLM\SOFTWARE\Policies\Google\Chrome`.
4. To uninstall later, run `packaging/windows/uninstall-service.ps1 -TokenJson '<TOKEN_JSON>'`.

### macOS
1. Install `packaging/macos/com.risktechnologies.riskguard.daemon.plist` into `/Library/LaunchDaemons/` (owned by `root:wheel`, `0644`).
2. Load via `sudo launchctl bootstrap system /Library/LaunchDaemons/com.risktechnologies.riskguard.daemon.plist`.
3. For enterprise managed Macs, push browser policies & System Extension lock via MDM.

## 3. Mobile Deployment

### Android
- Build APK: `cd app && flutter build apk --release`
- Enable the four native layers inside **RiskGuard → Protection**:
  1. **Local VPN Shield** (`RiskGuardVpnService`) + Android Settings → VPN → enable *Always-on VPN* & *Block connections without VPN*.
  2. **Accessibility Service** (`RiskGuardAccessibilityService`) — enforces app schedules, daily quotas, browser URL/keyword filtering, and Settings/Uninstall screen guard.
  3. **Usage Access** (`PACKAGE_USAGE_STATS`) — tracks foreground daily app minutes.
  4. **Device Admin** (`RiskGuardDeviceAdminReceiver`) — blocks direct app uninstallation.
- **Enterprise MDM (Device Owner)**: On Risk Technologies managed Android devices, provision Device Owner (`dpm set-device-owner com.risktechnologies.riskguard/.RiskGuardDeviceAdminReceiver`) to also disable Safe Mode and lock uninstall at the OS kernel policy level.

- **iOS**:
  - Open `app/ios/Runner.xcworkspace` in Xcode on macOS.
  - Add Apple Developer capabilities: **Family Controls** (`com.apple.developer.family-controls`), **App Groups** (`group.com.risktechnologies.riskguard`), and **Network Extensions**.
  - `RiskGuardScreenTimeBridge.swift` integrates `FamilyControls` and `ManagedSettings` (`denyAppRemoval` & `webContent.blockedByFilter`). For non-child devices requiring strict uninstall blocking, enroll devices in Supervised MDM.

## 4. Browser Coverage (Including Opera Desktop & Opera Mobile)

- **Desktop (Chrome, Edge, Brave, Firefox, Opera, Opera GX)**:
  - System-level adult blocking, custom site rules, SafeSearch, and DoH/VPN bypass blocking are enforced by `riskguard-daemon`.
  - Opera & Opera GX support Chromium Manifest V3 extensions — install `extensions/browser/` directly for real-time search query & DOM keyword filtering.
  - Opera's built-in Free VPN tunnel endpoints (`sec-tunnel.com`, `opera-proxy.net`, `surfeasy.com`) are automatically blocked when **DoH / Proxy Bypass Blocking** is enabled so users cannot bypass DNS filtering.
- **Mobile (Android & iOS — Chrome, Firefox, Edge, Brave, Samsung Internet, Opera, Opera Beta, Opera GX, Opera Mini, Opera Touch)**:
  - `RiskGuardVpnService` blocks adult sites, custom blocklists, DoH resolvers, Opera's built-in VPN (`sec-tunnel.com`, `opera-proxy.net`), and Opera Mini's compression proxy (`opera-mini.net`).
  - `RiskGuardAccessibilityService` explicitly monitors `com.opera.browser`, `com.opera.browser.beta`, `com.opera.gx`, `com.opera.mini.native`, `com.opera.mini.native.beta`, and `com.opera.touch` for both **domain** and **keyword** filtering as well as time schedules and daily quotas.

