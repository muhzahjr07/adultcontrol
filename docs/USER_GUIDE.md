# RiskGuard User & Administrator Guide

**Developed for:** Risk Technologies

---

## 1. First-Time Setup

1. Launch **RiskGuard** on Desktop or Mobile.
2. Open **Admin Gate** and set your **Admin PIN / Passphrase** (at least 4 characters; stored with Argon2id hashing).
3. Choose your preferred **Admin Gate Friction Policy**:
   - **Either (Default):** Choose **24-Hour Wait** *or* **Long-Text Typing** when making weakening changes.
   - **24-Hour Wait Only:** Enforces the full cooldown timer on every weakening change.
   - **Long-Text Typing Only:** Requires completing the manual typing challenge.
   - **Both (Maximum Lock):** Requires completing the 24-Hour Wait **and** then completing the Long-Text Typing challenge.
4. Open **Protection** and complete your OS checklist (Desktop Daemon + Browser Managed Policies, Android VPN + Accessibility + Usage Access + Device Admin, or iOS FamilyControls).

---

## 2. Managing Adult Content, Blocklists & Whitelists

### Adult Shield (`Dashboard`)
- **Adult Content Shield**: Blocks curated adult domains, subdomains, and adult keywords automatically.
- **SafeSearch & YouTube Restricted Mode**: Redirects Google, Bing, DuckDuckGo, and YouTube to strict SafeSearch.
- **DoH / DoT Bypass Prevention**: Blocks public encrypted DNS endpoints so browsers cannot bypass RiskGuard DNS.
- **Strict Whitelist-Only Mode**: Blocks *every* site and app except entries explicitly added to your Whitelist.

### Custom Lists (`Block & Allow`)
- **Sites**: Add exact hosts (`example.com`), wildcards (`*.reddit.com`), or URL prefixes (`youtube.com/shorts/*`) to either **Blocklist** or **Whitelist**.
- **Keywords**: Add whole-word, substring, or regex rules scoped to URLs, web content, window titles, or all scopes. Add **Whitelist** keyword exceptions to avoid false positives on educational or medical phrases.
- **Apps**: Add desktop executable names (`discord.exe`, `steam`), Android package names (`com.zhiliaoapp.musically`), or iOS apps.

> **Smart Lock:** Adding a new block applies immediately. Adding to the Whitelist or deleting a blocked rule requires unlocking **Admin Mode**.

---

## 3. Time-Based Usage Control (`Time Limits`)

- **Weekly Schedules**: Select days (`Mon–Sun`), start and end time (supports overnight windows like `22:30 – 06:30`), and choose **Block During** or **Allow Only During**.
- **Daily Quotas**: Assign daily active minute caps (5–240 min/day) to specific apps or sites. Once exhausted, RiskGuard enforces the block until the configured daily reset hour.

---

## 4. Making Admin Changes & Uninstalling

1. Navigate to **Admin Gate** and enter your Admin PIN.
2. Complete your active gate:
   - **24-Hour Wait**: Click **Start 24-Hour Wait**. A tamper-proof countdown begins. You can **Cancel** at any time. Once elapsed, click **Claim Session** within the 30-minute confirmation window.
   - **Long-Text Typing**: Click **Start Long-Text Typing** and manually type the displayed randomized passage (default 1,000 characters). Paste and autofill are strictly blocked.
3. Once unlocked (15-minute session):
   - Modify whitelists, schedules, quotas, or Admin settings, **or**
   - Go to **Protection → Issue Signed Uninstall Token** to obtain a 15-minute cryptographic token for cleanly removing RiskGuard via `uninstall-riskguard.sh` (Linux), `uninstall-service.ps1` (Windows), or deactivating Android Device Admin.
4. Click **Lock Now** as soon as you finish.
