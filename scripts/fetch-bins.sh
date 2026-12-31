#!/usr/bin/env bash
set -euo pipefail

# Rebuild / fetch all excluded native binaries for Devs-Vpn apps (Linux, Windows, Android).
# Usage: bash scripts/fetch-bins.sh

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
XRAY_VER="${XRAY_VER:-v25.1.30}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "=== 1. Fetching Xray-core ($XRAY_VER) ==="
fetch_xray() {
  local asset="$1" dest="$2" name="$3"
  echo " -> $asset -> $dest/$name"
  mkdir -p "$dest"
  curl -fSL --retry 3 "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VER}/${asset}" -o "$TMP/$asset"
  unzip -qo "$TMP/$asset" -d "$TMP/x_${asset}"
  cp "$TMP/x_${asset}/${name}" "$dest/$name"
  chmod +x "$dest/$name"
}

fetch_xray "Xray-linux-64.zip"         "$ROOT/devs-vpn-linux/bin"                                   "xray"
fetch_xray "Xray-windows-64.zip"       "$ROOT/devs-vpn-windows/bin"                                 "xray.exe"
fetch_xray "Xray-android-arm64-v8a.zip" "$ROOT/devs-vpn-android-v2/app/src/main/jniLibs/arm64-v8a"  "xray"
mv -f "$ROOT/devs-vpn-android-v2/app/src/main/jniLibs/arm64-v8a/xray" \
      "$ROOT/devs-vpn-android-v2/app/src/main/jniLibs/arm64-v8a/libxray.so"
fetch_xray "Xray-android-arm32-v7a.zip" "$ROOT/devs-vpn-android-v2/app/src/main/jniLibs/armeabi-v7a" "xray"
mv -f "$ROOT/devs-vpn-android-v2/app/src/main/jniLibs/armeabi-v7a/xray" \
      "$ROOT/devs-vpn-android-v2/app/src/main/jniLibs/armeabi-v7a/libxray.so"

echo "=== 2. Building devsvpn-core (Go) ==="
if [ -d "$ROOT/devs-vpn-linux-go" ]; then
  (cd "$ROOT/devs-vpn-linux-go" && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o "$ROOT/devs-vpn-linux/bin/devsvpn-core" . && \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o "$ROOT/devs-vpn-windows/bin/devsvpn-core.exe" .)
fi

if [ -d "$ROOT/devs-vpn-android-v2/go-core" ]; then
  mkdir -p "$ROOT/devs-vpn-android-v2/app/src/main/jniLibs/"{arm64-v8a,armeabi-v7a,x86_64}
  (cd "$ROOT/devs-vpn-android-v2/go-core" && \
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o "$ROOT/devs-vpn-android-v2/app/src/main/jniLibs/arm64-v8a/libdevsvpn-core.so" . && \
    CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -ldflags="-s -w" -o "$ROOT/devs-vpn-android-v2/app/src/main/jniLibs/armeabi-v7a/libdevsvpn-core.so" . && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o "$ROOT/devs-vpn-android-v2/app/src/main/jniLibs/x86_64/libdevsvpn-core.so" .)
fi

echo "=== 3. Notes ==="
echo " - libhev-socks5-tunnel.so (Android) & hev-socks5-tunnel (Linux) : récupérables depuis la GitHub Release 'native-bins'."
echo " - Keystore Android : ne jamais le mettre dans Git ; à conserver en sauvegarde privée."
echo "=== DONE ==="
