#!/usr/bin/env bash
# RiskGuard Token-Gated Linux Uninstaller (Risk Technologies)
# Requires a valid 15-minute signed Uninstall Token JSON issued after passing
# RiskGuard Admin Mode (24-Hour Wait or Long-Text Typing Challenge).
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: Run as root (sudo)." >&2
  exit 1
fi

TOKEN_JSON="${1:-}"
if [[ -z "$TOKEN_JSON" ]]; then
  echo "Usage: sudo $0 '<UNINSTALL_TOKEN_JSON>'" >&2
  echo "Obtain a signed token from RiskGuard -> Protection -> Issue Signed Uninstall Token after passing Admin Mode." >&2
  exit 1
fi

echo "[RiskGuard] Verifying cryptographic Uninstall Token..."
/usr/local/bin/riskguard-cli --data-dir /var/lib/riskguard verify-uninstall-token --token-json "$TOKEN_JSON"

echo "[RiskGuard] Token verified. Removing immutable locks and stopping daemon..."
chattr -i /etc/systemd/system/riskguard-daemon.service 2>/dev/null || true
systemctl stop riskguard-daemon.service || true
systemctl disable riskguard-daemon.service || true
rm -f /etc/systemd/system/riskguard-daemon.service
systemctl daemon-reload
rm -f /usr/local/bin/riskguard-daemon /usr/local/bin/riskguard-cli
echo "[RiskGuard] Uninstall complete. Policy database preserved in /var/lib/riskguard (remove manually if desired)."
