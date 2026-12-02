# Security Policy — RiskGuard (Risk Technologies)

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` | Yes |

## Security Architecture & Honest OS Boundaries

RiskGuard uses **only official, OS-sanctioned protection mechanisms** — never rootkits, kernel exploits, or covert hooks:

- **Policy Integrity**: SQLite policy tables are sealed with HMAC-SHA256 keyed by a root/SYSTEM-only `seal.key` (chmod `0600` on Unix, `SYSTEM`/`Administrators` ACL on Windows). Audit logs are SHA-256 hash-chained.
- **Admin Credentials**: Admin PINs/passphrases are hashed with **Argon2id** (`argon2` crate) with unique per-install CSPRNG salts.
- **Anti-Clock-Tampering**: 24-hour cooldowns and daily quotas compare OS monotonic uptime against wall-clock deltas and freeze/flag tampering if system time is rolled back or fast-forwarded.
- **Anti-Cheat Typing**: Paste, autofill, drag-and-drop, scripted bursts, and challenge replays are blocked in both the Flutter UI and Rust core verifier.
- **Platform Limits**:
  - On Desktop OSes, an attacker with physical access + full `root`/Administrator/Safe Mode/Live-USB privileges can override any user-space protection. Enterprise rollouts should use standard user accounts for daily use and MDM policies.
  - On Android, full Safe Mode & OS-level uninstall locking requires provisioning RiskGuard as **Device Owner (MDM)**.
  - On iOS, strict app removal prevention requires Apple's `com.apple.developer.family-controls` entitlement and Supervised MDM for adult devices.

## Reporting a Vulnerability

If you discover a bypass, privilege escalation, or security vulnerability in RiskGuard, please open a private security advisory on GitHub or contact **Risk Technologies Security Engineering** with:

1. Platform & RiskGuard version
2. Clear reproduction steps
3. Expected vs. actual enforcement behavior

We will acknowledge reports within 48 hours and coordinate a verified fix prior to public disclosure.
