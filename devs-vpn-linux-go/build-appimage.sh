#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="$APP_DIR/dist"
APPDIR="$OUT_DIR/DevsVpnGo.AppDir"
RUNTIME="$HOME/.cache/electron-builder/appimage/appimage-12.0.1/runtime-x64"
APPIMAGE="$OUT_DIR/Devs-Vpn-Go-Test-0.1.0-x86_64.AppImage"

rm -rf "$APPDIR"
mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/share/icons/hicolor/256x256/apps" "$OUT_DIR"

echo "1) Compilation du binaire Go statique (linux/amd64)..."
cd "$APP_DIR"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 /usr/local/go/bin/go build -trimpath -ldflags="-s -w" -o "$APPDIR/usr/bin/devsvpn-go" .

echo "2) Copie de xray et hev-socks5-tunnel..."
cp "/home/devs-dylan/Téléchargements/Panel vpn/devs-vpn-linux/bin/xray" "$APPDIR/usr/bin/xray"
cp "/home/devs-dylan/Téléchargements/Panel vpn/devs-vpn-linux/bin/hev-socks5-tunnel" "$APPDIR/usr/bin/hev-socks5-tunnel"
chmod +x "$APPDIR/usr/bin/"*

echo "3) Icône & métadonnées AppImage..."
cp "$APP_DIR/web/dragon-logo.png" "$APPDIR/devsvpn-go.png"
cp "$APP_DIR/web/dragon-logo.png" "$APPDIR/usr/share/icons/hicolor/256x256/apps/devsvpn-go.png"

cat > "$APPDIR/devsvpn-go.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Devs-Vpn Go Test
Comment=Client Linux Devs-Vpn reconstruit en Go pur
Exec=devsvpn-go
Icon=devsvpn-go
Categories=Network;VPN;
Terminal=false
EOF

cat > "$APPDIR/AppRun" <<'EOF'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/usr/bin/devsvpn-go" "$@"
EOF
chmod +x "$APPDIR/AppRun"

echo "4) Création du squashfs + AppImage..."
SQUASH="$OUT_DIR/devsvpn-go.squashfs"
rm -f "$SQUASH" "$APPIMAGE"
mksquashfs "$APPDIR" "$SQUASH" -root-owned -noappend -comp gzip >/dev/null
cat "$RUNTIME" "$SQUASH" > "$APPIMAGE"
chmod +x "$APPIMAGE"
rm -f "$SQUASH"

ls -lh "$APPIMAGE" "$APPDIR/usr/bin/devsvpn-go"
echo "OK: $APPIMAGE"
