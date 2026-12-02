#!/usr/bin/env bash
# Builds reproducible RiskGuard release packages into dist/
# Usage: bash packaging/build-packages.sh v1.0.0
set -euo pipefail

VERSION="${1:-v1.0.0}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
STAGE_LINUX="$DIST_DIR/stage-linux/riskguard-linux-x86_64-${VERSION}"

rm -rf "$DIST_DIR"
mkdir -p "$STAGE_LINUX/bin" "$STAGE_LINUX/systemd" "$STAGE_LINUX/blocklists" "$STAGE_LINUX/docs"

# 1. Linux x86_64 Daemon, CLI, FFI & Packaging bundle
cp "$ROOT_DIR/core/target/release/riskguard-daemon" "$STAGE_LINUX/bin/"
cp "$ROOT_DIR/core/target/release/riskguard-cli" "$STAGE_LINUX/bin/"
if [[ -f "$ROOT_DIR/core/target/release/libriskguard_ffi.so" ]]; then
  cp "$ROOT_DIR/core/target/release/libriskguard_ffi.so" "$STAGE_LINUX/bin/"
fi
cp "$ROOT_DIR/packaging/linux/riskguard-daemon.service" "$STAGE_LINUX/systemd/"
cp "$ROOT_DIR/packaging/linux/uninstall-riskguard.sh" "$STAGE_LINUX/systemd/"
cp "$ROOT_DIR/blocklists/"*.txt "$STAGE_LINUX/blocklists/"
cp "$ROOT_DIR/docs/DEPLOYMENT_AND_SECURITY.md" "$ROOT_DIR/LICENSE" "$ROOT_DIR/README.md" "$STAGE_LINUX/docs/"

tar -C "$DIST_DIR/stage-linux" -czf "$DIST_DIR/riskguard-linux-x86_64-${VERSION}.tar.gz" "riskguard-linux-x86_64-${VERSION}"
rm -rf "$DIST_DIR/stage-linux"

# 2. Manifest V3 Browser Extension ZIP (using Python zipfile for portability)
python3 - "$ROOT_DIR/extensions/browser" "$DIST_DIR/riskguard-browser-extension-${VERSION}.zip" <<'PY'
import os, sys, zipfile
src, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in ("node_modules", "tests")]
        for f in files:
            full = os.path.join(root, f)
            rel = os.path.relpath(full, src)
            zf.write(full, rel)
PY

# 3. Android APK (if built)
APK_SRC="$ROOT_DIR/app/build/app/outputs/flutter-apk/app-debug.apk"
if [[ -f "$APK_SRC" ]]; then
  cp "$APK_SRC" "$DIST_DIR/riskguard-android-${VERSION}.apk"
fi

# 4. SHA-256 Checksums
(cd "$DIST_DIR" && sha256sum riskguard-* > SHA256SUMS.txt)
ls -lh "$DIST_DIR"
