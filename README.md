# wifi-portal

Automatically detect, record, and headlessly replay public Wi-Fi captive portal logins on Linux — even while a full-tunnel VPN (**Tailscale**, **WireGuard**, **Mullvad**, **OpenVPN**, etc.) stays active.

Built as a single ~3.2 MB native Rust binary (~1.5 MB cgroup RAM idle) using direct NetworkManager D-Bus (`zbus`), FreeDesktop Secret Service keyring storage (`org.freedesktop.secrets`), Linux `SO_BINDTODEVICE`, and any Chromium-based browser via Chrome DevTools Protocol (CDP).

## How it works

1. **Zero-packet stall detection & event hooks (`wifi-portal watch`):**
   - Watches `/proc/net/dev` (auto-detected VPN tunnel TX packets with `0` RX replies) and `/proc/net/snmp` (`Tcp.RetransSegs` without incoming segments) in memory to spot unanswered traffic within ~2 seconds without sending background packets.
   - Subscribes directly to NetworkManager D-Bus signals (and `/run/tailscale/tailscaled.sock` if Tailscale is installed) with zero child daemons, caching Wi-Fi and DHCP state in memory.
   - Runs a relaxed 60-second backup probe (`--interval 60`, or `--interval 0` for purely reactive mode) over Wi-Fi + raw DHCP DNS to distinguish `ONLINE` (`HTTP 204`), `PORTAL` (redirect / intercepted HTML / 511 / hijacked private DNS IP), and `OFFLINE` (timeouts — never falsely pops up when home broadband drops).
2. **VPN bypass without disabling your VPN (`SO_BINDTODEVICE` SOCKS5 proxy):**
   - Starts an ephemeral local SOCKS5 proxy that resolves hostnames using the Wi-Fi's raw DHCP `domain_name_servers` and `domain_name` search domains, and binds upstream sockets directly to the Wi-Fi interface via `SO_BINDTODEVICE` (no `sudo` required on Linux 5.7+).
3. **Record once, replay headlessly:**
   - The first time a portal appears on an SSID, opens a bare isolated browser window (`--app=`) routed through the Wi-Fi SOCKS5 proxy and records your clicks, checkboxes, selects, and form inputs via CDP (preserving deliberate double-clicks).
   - Saves non-sensitive steps to `~/.config/wifi-portal/profiles/` (`0600`) and stores any `type="password"` inputs securely in your **desktop keyring** (KWallet / GNOME Keyring / KeePassXC via `org.freedesktop.secrets`) — passwords are never written in plaintext JSON.
   - Next time that SSID requires re-authentication, replays the saved steps headlessly in the background. If internet isn't restored within 10 seconds (or a CAPTCHA is detected), opens a fresh visible window to let you complete login and re-record.

## Requirements

- Linux with kernel 5.7+ (unprivileged `SO_BINDTODEVICE`) and NetworkManager (D-Bus)
- Rust toolchain (`cargo` / `rustc`) to build from source
- Any Chromium-based browser (auto-detected in `PATH`: Chrome, Chromium, Brave, Vivaldi, Edge, Ungoogled Chromium, Opera — or specify `--browser` / `WIFI_PORTAL_BROWSER`). *(Ladybird support is planned once it leaves alpha and standardizes automation/proxy flags.)*
- Optional: FreeDesktop Secret Service keyring (KWallet / GNOME Keyring) for password storage, and `kdialog` or `notify-send` for desktop notifications

## Build & Install

```bash
./install.sh
```

This builds `target/release/wifi-portal`, installs it to `~/.local/bin/wifi-portal`, and enables the `systemd --user` service (`wifi-portal.service`) under `graphical-session.target`.

## Configuration

Copy [`config.example.toml`](config.example.toml) to `~/.config/wifi-portal/config.toml` to customize defaults (all keys are optional; CLI flags override the config file):

```bash
mkdir -p ~/.config/wifi-portal
cp config.example.toml ~/.config/wifi-portal/config.toml
wifi-portal config   # Inspect effective settings, detected browser & VPN interface
```

## Usage

```bash
# Watch Wi-Fi and handle captive portals automatically (also run by systemd --user)
wifi-portal watch

# Single connectivity check directly over Wi-Fi
wifi-portal check

# Manually open bare isolated Wi-Fi browser & record login steps (for when detection fails)
wifi-portal login
wifi-portal login --gateway
wifi-portal login --keep-open

# Open a plain isolated browser using raw Wi-Fi DHCP config (bypasses VPN & local DNS; no recording)
wifi-portal browse
wifi-portal browse --gateway
wifi-portal browse http://example.com

# Manage saved SSID profiles
wifi-portal list
wifi-portal show "Hotel_WiFi"
wifi-portal forget "Hotel_WiFi"   # Also deletes keyring secrets for that SSID
wifi-portal replay
```

### Systemd service

```bash
systemctl --user status wifi-portal.service
journalctl --user -u wifi-portal.service -f
```

## Security notes

- **Ephemeral browser sandbox:** Every portal session launches the browser with a fresh temporary `--user-data-dir` (no cookies, extensions, or access to your normal browser profile), deleted immediately on exit.
- **Self-signed portal certificates:** Many Cisco/hotel captive portals serve self-signed HTTPS certificates on private IPs (e.g. `192.0.2.1`). `wifi-portal` enables CDP `Security.setIgnoreCertificateErrors` *only* inside that temporary portal window so captive portals can load without blocking headless replay.
- **Keyring password storage:** `type="password"` inputs are stored in your system keyring via `org.freedesktop.secrets` and referenced only by a random `secret_ref` ID in the profile JSON. If no keyring daemon is available, password values are omitted rather than written in plaintext. Pass `--no-record-passwords` (or `record_passwords = false` in `config.toml`) to disable password capture completely.
- **CAPTCHA handling:** If a CAPTCHA widget (reCAPTCHA, hCaptcha, Cloudflare Turnstile, Altcha) is detected during headless replay, replay aborts immediately and opens the visible window for you to solve directly.

## License

[MIT](LICENSE)
