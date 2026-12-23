#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

cd "$REPO_DIR"
cargo build --release

mkdir -p "$HOME/.local/bin" "$HOME/.config/systemd/user"

# Install compiled Rust binary (remove legacy symlink if present)
rm -f "$HOME/.local/bin/wifi-portal"
install -m 0755 "$REPO_DIR/target/release/wifi-portal" "$HOME/.local/bin/wifi-portal"

# Remove legacy Python lib symlink if present
if [ -L "$HOME/.local/lib/wifi_portal" ]; then
    rm -f "$HOME/.local/lib/wifi_portal"
fi

sed "s|%h|$HOME|g" "$REPO_DIR/systemd/wifi-portal.service" > "$HOME/.config/systemd/user/wifi-portal.service"

if command -v systemctl >/dev/null 2>&1; then
    systemctl --user daemon-reload
    systemctl --user enable --now wifi-portal.service
    systemctl --user restart wifi-portal.service
fi

echo "Installed Rust wifi-portal from $REPO_DIR"
