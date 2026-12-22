#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_FILE="$SCRIPT_DIR/src/webrecon/burp/CookieBridgeExtension.java"
DIST_DIR="$SCRIPT_DIR/dist"
OUT_JAR="$DIST_DIR/webrecon-cookie-bridge.jar"

# Locate Burp Suite JAR or standalone montoya-api JAR for compilation
resolve_burp_cp() {
  if [[ -n "${BURP_JAR:-}" && -f "$BURP_JAR" ]]; then
    echo "$BURP_JAR"
    return 0
  fi

  local candidates=(
    "$SCRIPT_DIR/lib/montoya-api.jar"
    "/home/thuc/Downloads/Burpsuite-Professional/burpsuite_pro_v2026.jar"
    "/home/thuc/Burp/BurpSuitePro/burpsuite_pro.jar"
    "/opt/BurpSuitePro/burpsuite_pro.jar"
    "/usr/share/burpsuite/burpsuite.jar"
  )

  for cand in "${candidates[@]}"; do
    if [[ -f "$cand" ]]; then
      echo "$cand"
      return 0
    fi
  done

  return 1
}

if ! command -v javac >/dev/null 2>&1 || ! command -v jar >/dev/null 2>&1; then
  echo "Error: javac/jar not found. Please install JDK 17+." >&2
  exit 1
fi

CP_JAR="$(resolve_burp_cp || true)"
if [[ -z "$CP_JAR" ]]; then
  echo "Error: Could not find Burp Suite JAR or montoya-api.jar. Set BURP_JAR=/path/to/burpsuite_pro.jar" >&2
  exit 1
fi

BUILD_TMP="$(mktemp -d)"
trap 'rm -rf "$BUILD_TMP"' EXIT

mkdir -p "$DIST_DIR"
echo "[*] Compiling with classpath: $CP_JAR"
javac --release 17 -implicit:none -cp "$CP_JAR" -d "$BUILD_TMP" "$SRC_FILE"

jar cf "$OUT_JAR" -C "$BUILD_TMP" .
echo "[+] Built Burp extension JAR: $OUT_JAR ($(du -h "$OUT_JAR" | awk '{print $1}'))"
