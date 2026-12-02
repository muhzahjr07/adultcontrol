# RiskGuard System Architecture & API Reference

**Organization:** Risk Technologies  
**Version:** 1.0.0

---

## 1. Core Design Principles

1. **Local-First Enforcement & Privacy**: All DNS lookups, keyword inspections, usage tracking, and audit logs remain strictly on the user's device with zero cloud tracking.
2. **Privilege Separation**: On desktop OSes, enforcement runs inside a root/`LocalSystem` background service (`riskguard-daemon`), separated from the unprivileged Flutter UI.
3. **Rule Asymmetry (Smart Lock)**: Tightening protection (adding blocks or stricter limits) can apply immediately, while weakening protection always requires passing the Admin Gate.
4. **Tamper Evidence & Anti-Clock-Tampering**: Policy tables are sealed with HMAC-SHA256, audit logs are SHA-256 hash-chained, and 24-hour cooldowns track monotonic clock deltas alongside wall clocks.

---

## 2. Database Schema (`riskguard.db`)

Managed by `core/riskguard-core/src/store.rs` in SQLite WAL mode:

| Table | Purpose |
| :--- | :--- |
| `admin_config` | Singleton row holding Argon2id PIN hash, gate mode, cooldown duration, typing settings, adult shield & whitelist toggles |
| `site_rules` | Blocklist & whitelist site entries (`exact`, `wildcard`, `url_prefix`) |
| `keyword_rules` | Blocklist & whitelist keyword entries (`word`, `substring`, `regex`, scoped to `all`/`url`/`content`/`window_title`) |
| `app_rules` | Blocklist & whitelist apps across Windows, macOS, Linux, Android, iOS |
| `schedules` | Weekly schedules (`days_mask` bit 0=Mon..bit 6=Sun, `start_minute`, `end_minute`, supports cross-midnight) |
| `quotas` | Daily time budgets (`daily_limit_seconds`, `reset_hour`) per app, site, or category |
| `usage_ledger` | Per-day foreground usage totals paired with `last_monotonic_ms` |
| `pending_changes` | Active and historical 24-hour cooldown unlock requests with monotonic accumulation |
| `typing_challenges` | One-time nonced long-text typing challenges |
| `admin_sessions` | Short-lived (default 15m) unlocked admin session tokens |
| `audit_log` | Append-only SHA-256 hash-chained log (`prev_hash` → `entry_hash`) |
| `policy_meta` | Stores `policy_hmac` (HMAC-SHA256 over canonical serialized policy tables) |

---

## 3. Local Daemon IPC REST API (`127.0.0.1:17420`)

Authenticated weakening endpoints require header `X-Admin-Session: <session_token>`.

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Service liveness & vendor metadata |
| `GET` | `/api/v1/status` | Full configuration, rule counts, HMAC integrity status, and today's usage |
| `POST` | `/api/v1/evaluate/site` | Evaluate domain/URL (`{ "target": "https://..." }`) |
| `POST` | `/api/v1/evaluate/keywords` | Evaluate text against Aho-Corasick + regex keywords (`{ "text": "...", "scope": "content" }`) |
| `POST` | `/api/v1/evaluate/app` | Evaluate app blocklist, schedules, and daily quota |
| `GET/POST/DELETE` | `/api/v1/rules/sites` | Manage site blocklist & whitelist rules |
| `GET/POST/DELETE` | `/api/v1/rules/keywords` | Manage keyword blocklist & whitelist rules |
| `GET/POST/DELETE` | `/api/v1/rules/apps` | Manage application blocklist & whitelist rules |
| `GET/POST/DELETE` | `/api/v1/schedules` | Manage weekly schedules |
| `GET/POST/DELETE` | `/api/v1/quotas` | Manage daily time budgets |
| `GET` | `/api/v1/audit` | Retrieve latest 100 hash-chained audit entries |
| `GET/PUT` | `/api/v1/admin/config` | Read or update admin settings |
| `POST` | `/api/v1/admin/pin` | Configure or update Argon2id Admin PIN |
| `POST` | `/api/v1/admin/cooldown/start` | Start 24-hour monotonic cooldown request |
| `GET` | `/api/v1/admin/cooldowns` | List pending cooldown requests |
| `POST` | `/api/v1/admin/cooldown/{id}/refresh` | Advance monotonic timer & detect clock tampering |
| `POST` | `/api/v1/admin/cooldown/{id}/cancel` | Cancel pending cooldown immediately |
| `POST` | `/api/v1/admin/cooldown/{id}/claim` | Claim unlocked Admin Session during confirmation window |
| `POST` | `/api/v1/admin/typing/start` | Generate nonced long-text typing challenge |
| `POST` | `/api/v1/admin/typing/submit` | Submit typed text + keystroke telemetry for anti-cheat verification |
| `POST` | `/api/v1/admin/session/lock` | Immediately lock active Admin Session |
| `POST` | `/api/v1/admin/uninstall-token` | Issue HMAC-SHA256 signed 15-minute Uninstall Token |
| `POST` | `/api/v1/admin/uninstall-token/verify` | Verify signed Uninstall Token |

---

## 4. Anti-Cheat & Anti-Tamper Protocols

### Monotonic Cooldown Verification
For consecutive checks $(t_1, m_1)$ and $(t_2, m_2)$ where $t$ is Unix wall time and $m$ is monotonic uptime milliseconds:
- If $t_2 - t_1 < -120\text{s}$: **Clock rollback detected** → cooldown freezes and tamper event logged.
- If $m_2 \ge m_1$ (same boot): $\Delta_{\text{mono}} = \lfloor(m_2 - m_1)/1000\rfloor$. If $|(t_2 - t_1) - \Delta_{\text{mono}}| > 120\text{s}$: **Wall-clock manipulation detected** → cooldown freezes and tamper event logged.
- Only verified monotonic elapsed seconds increment `accumulated_elapsed_seconds`.

### Long-Text Typing Anti-Cheat
1. **UI Layer**: Disables selection, copy/paste, context menu, autofill, autocorrect, and uses `AntiPasteInputFormatter` rejecting insertions $> 2$ chars.
2. **Core Verifier**: Validates exact text equality, one-time cryptographic nonce, mistake budget, focus-loss budget ($\le 3$), zero bulk-insert events (`inserted_len <= 2`), monotonic keystroke timestamps, no scripted zero-delay bursts, and total duration $\ge 45\text{ ms/char}$.
