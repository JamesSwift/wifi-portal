#!/usr/bin/env bash
set -euo pipefail

REPO="JamesSwift/wifi-portal"
BIN_DIR="$HOME/.local/bin"
SYSTEMD_DIR="$HOME/.config/systemd/user"

if [ "${1:-}" = "--uninstall" ]; then
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user disable --now wifi-portal.service 2>/dev/null || true
    fi
    rm -f "$SYSTEMD_DIR/wifi-portal.service" "$BIN_DIR/wifi-portal"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user daemon-reload 2>/dev/null || true
    fi
    echo "Uninstalled wifi-portal (saved profiles remain in ~/.config/wifi-portal; run with --purge via 'wifi-portal uninstall --purge' to remove them)."
    exit 0
fi

mkdir -p "$BIN_DIR" "$SYSTEMD_DIR"

# If invoked from inside a local git checkout with Cargo.toml, build from source;
# otherwise download the prebuilt release binary from GitHub.
SCRIPT_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/Cargo.toml" ]; then
    echo "Building wifi-portal from source in $SCRIPT_DIR..."
    (cd "$SCRIPT_DIR" && cargo build --release)
    rm -f "$BIN_DIR/wifi-portal"
    install -m 0755 "$SCRIPT_DIR/target/release/wifi-portal" "$BIN_DIR/wifi-portal"
else
    ARCH="$(uname -m)"
    case "$ARCH" in
        x86_64|amd64)  ASSET="wifi-portal-linux-x86_64.tar.gz" ;;
        aarch64|arm64) ASSET="wifi-portal-linux-aarch64.tar.gz" ;;
        *)
            echo "No prebuilt binary for architecture '$ARCH' yet." >&2
            echo "Build from source instead: git clone https://github.com/$REPO && cd wifi-portal && ./install.sh" >&2
            exit 1
            ;;
    esac

    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "$TMP_DIR"' EXIT

    URL="https://github.com/$REPO/releases/latest/download/$ASSET"
    echo "Downloading $URL..."
    curl -fsSL "$URL" -o "$TMP_DIR/$ASSET"

    # Verify SHA256 if published alongside the release
    if curl -fsSL "https://github.com/$REPO/releases/latest/download/SHA256SUMS" -o "$TMP_DIR/SHA256SUMS" 2>/dev/null; then
        if command -v sha256sum >/dev/null 2>&1; then
            (cd "$TMP_DIR" && grep "$ASSET" SHA256SUMS | sha256sum -c -)
        fi
    fi

    tar -xzf "$TMP_DIR/$ASSET" -C "$TMP_DIR"
    rm -f "$BIN_DIR/wifi-portal"
    install -m 0755 "$TMP_DIR/wifi-portal" "$BIN_DIR/wifi-portal"
fi

# Remove legacy Python lib symlink if upgrading from an older install
if [ -L "$HOME/.local/lib/wifi_portal" ]; then
    rm -f "$HOME/.local/lib/wifi_portal"
fi

cat > "$SYSTEMD_DIR/wifi-portal.service" <<EOF
[Unit]
Description=Wi-Fi Captive Portal Monitor and Auto-Login (VPN-safe)
After=graphical-session.target
PartOf=graphical-session.target

[Service]
Type=simple
ExecStart=$BIN_DIR/wifi-portal watch
Restart=on-failure
RestartSec=5
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=graphical-session.target
EOF

if command -v systemctl >/dev/null 2>&1; then
    systemctl --user daemon-reload
    systemctl --user enable --now wifi-portal.service
    systemctl --user restart wifi-portal.service
    echo "Enabled and started wifi-portal.service."
fi

echo "Installed wifi-portal to $BIN_DIR/wifi-portal"
case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) echo "Note: add $BIN_DIR to your PATH (e.g. export PATH=\"\$HOME/.local/bin:\$PATH\")" ;;
esac
