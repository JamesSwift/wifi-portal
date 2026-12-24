# wifi-portal

Automatic public Wi-Fi captive portal login for Linux — without ever turning off your VPN.

- **VPN-friendly:** Reaches hotel/cafe/hospital splash pages directly over Wi-Fi while Tailscale, WireGuard, Mullvad, or OpenVPN stays connected.
- **Record once, auto-login forever:** Pops up a clean bare window on new hotspots, records your clicks/forms (storing passwords in your desktop keyring), and replays them invisibly next time — including fuzzy-matching sister hotspots in the same chain (without ever reusing passwords).
- **Fast & lightweight:** ~3.2 MB Rust binary (~1.5 MB RAM idle) that detects unanswered packets in ~2 seconds with zero background probe spam.
- **Fallback-safe:** If replay fails or a CAPTCHA appears, opens a fresh login window (or leaves a **Log In / Dismiss** notification if you close it).

## Quick Install

```bash
curl -fsSL https://raw.githubusercontent.com/JamesSwift/wifi-portal/main/install.sh | bash
```

Installs `~/.local/bin/wifi-portal` (`linux-x86_64` / `linux-aarch64`) and starts the `systemd --user` service (no `sudo` needed). Requires Linux 5.7+, NetworkManager, and Chrome, Chromium, Brave, Vivaldi, Edge, Opera, or Firefox.

## Everyday Commands

```bash
wifi-portal login                 # Manually open bare Wi-Fi login window & record clicks
wifi-portal browse [url]          # Open plain isolated browser over Wi-Fi DHCP (no recording)
wifi-portal browse --gateway      # Open the Wi-Fi router/gateway directly
wifi-portal logout [url]          # Log out of the hotspot (learns URL + clicks; add --pause to stay logged out)
wifi-portal test                  # Roundtrip logout -> re-login test with timing (--via-daemon to test watcher)
wifi-portal pause [minutes]       # Pause background monitoring (until `wifi-portal resume`)
wifi-portal resume                # Resume background monitoring
wifi-portal check                 # Check Wi-Fi status: ONLINE / PORTAL / OFFLINE
wifi-portal list                  # List saved hotspots
wifi-portal show "Hotel_WiFi"     # Inspect saved steps (passwords stay in keyring)
wifi-portal forget "Hotel_WiFi"   # Delete saved steps + keyring passwords
wifi-portal config                # Show effective config, detected browser & VPN interface
wifi-portal uninstall [--purge]   # Stop service and remove binary (--purge also deletes profiles & keyring secrets)
```

---

## Configuration

Copy [`config.example.toml`](config.example.toml) to `~/.config/wifi-portal/config.toml` (all keys optional; CLI flags override the file):

```bash
mkdir -p ~/.config/wifi-portal
cp config.example.toml ~/.config/wifi-portal/config.toml
```

---

## Technical Details

### How it works

1. **Zero-packet stall detection:** Reads `/proc/net/dev` (auto-detected VPN tunnel TX packets with `0` RX replies) and `/proc/net/snmp` (`Tcp.RetransSegs` without incoming segments) in memory once per second to spot unanswered traffic in ~2 seconds.
2. **Event-driven hooks:** Subscribes directly to NetworkManager D-Bus (`zbus`), FreeDesktop Desktop Notifications (`org.freedesktop.Notifications` action buttons), and Tailscale's `/run/tailscale/tailscaled.sock` IPN bus (if present), with a relaxed 60s backup poll (`--interval 60`, or `--interval 0` for purely reactive mode).
3. **VPN bypass (`SO_BINDTODEVICE`):** Runs an ephemeral local SOCKS5 proxy resolving hostnames against the Wi-Fi's raw DHCP DNS + search domains and binding upstream TCP sockets directly to the Wi-Fi interface.
4. **Browser automation (Chromium CDP & Firefox WebDriver BiDi):**
   - Auto-detects Chrome, Chromium, Brave, Vivaldi, Edge, Ungoogled Chromium, Opera, Firefox, Firefox ESR, LibreWolf, Zen, and Waterfox (or override with `--browser` / `WIFI_PORTAL_BROWSER`).
   - Interactive recording opens a bare window (`--app=<url>` on Chromium; hidden toolbar via `userChrome.css` on Firefox), captures clicks/inputs across redirects and same-origin iframes (preserving deliberate double-clicks), and auto-closes once internet returns.
   - Headless replay navigates straight to the detected portal URL, uses trusted mouse/pointer events and resilient element scoring, and falls back to a visible window if internet isn't restored within 10 seconds.
   - *(Ladybird support is planned once it leaves alpha and standardizes automation/proxy flags.)*

### Security & privacy model

- **Ephemeral browser profile:** Every portal session runs in a fresh temporary profile directory (no cookies, extensions, or access to your normal profile), deleted immediately on exit.
- **Keyring password storage:** `type="password"` inputs are stored in your desktop keyring via `org.freedesktop.secrets` (KWallet, GNOME Keyring, KeePassXC) and referenced only by a random `secret_ref` ID in `~/.config/wifi-portal/profiles/` (`0600`). If no keyring is available, passwords are omitted rather than written in plaintext. Pass `--no-record-passwords` (or `record_passwords = false` in `config.toml`) to disable password capture.
- **Self-signed portal certificates:** Certificate errors are ignored *only* inside the throwaway portal window so Cisco/hotel self-signed certs don't block headless replay.
- **CAPTCHA handling:** If a CAPTCHA widget (reCAPTCHA, hCaptcha, Cloudflare Turnstile, Altcha) is detected during headless replay, replay aborts immediately and opens the visible window for you to solve directly.

### Background service, locked screens, and boot-time linger

`wifi-portal.service` runs as a `systemd --user` service under `graphical-session.target`:

- **Locked screen / sleep & wake:** Keeps running while your screen is locked, so saved hotspots reconnect automatically even before you unlock.
- **Starting before first GUI login (optional):** If you want headless auto-login to run at boot before anyone logs into the desktop, enable systemd user lingering:
  ```bash
  loginctl enable-linger "$USER"
  ```
- **Managing the service & logs:**
  ```bash
  systemctl --user status wifi-portal.service
  journalctl --user -u wifi-portal.service -f
  systemctl --user restart wifi-portal.service
  ```

### Build from source

Requires a Rust toolchain (`cargo` / `rustc`):

```bash
git clone https://github.com/JamesSwift/wifi-portal.git
cd wifi-portal
./install.sh
```

## License

[MIT](LICENSE)
