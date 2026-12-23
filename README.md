# wifi-portal

**Stay logged into public Wi-Fi on Linux — without ever turning off your VPN.**

Hotel, hospital, cafe, and train Wi-Fi networks love timing you out and asking you to click "Connect" again. If you use **Tailscale** (especially with an exit node), **WireGuard**, **Mullvad**, or **OpenVPN**, the Wi-Fi splash page won't even load until you turn your VPN off.

`wifi-portal` fixes that quietly in the background:

- **No VPN toggling:** Opens portal pages directly over your Wi-Fi connection while your VPN stays up.
- **Click once, then forget it:** The first time a hotspot asks you to log in, it pops up a clean bare window and remembers what you clicked or typed (passwords go straight into your desktop keyring).
- **Automatic background re-login:** Whenever that hotspot times out — even while your screen is locked — `wifi-portal` detects the stall within ~2 seconds and clicks through for you invisibly. If anything changes (or a CAPTCHA appears), it pops up a fresh window for you to handle.

## Quick Install

```bash
curl -fsSL https://raw.githubusercontent.com/JamesSwift/wifi-portal/main/install.sh | bash
```

This downloads the prebuilt Linux `x86_64` binary to `~/.local/bin/wifi-portal` and enables the background `systemd --user` service (no `sudo` needed).

**Needs:** Linux (kernel 5.7+) with NetworkManager and any Chromium-based browser already installed (Chrome, Chromium, Brave, Vivaldi, Edge, or Opera).

## Everyday Commands

Once installed, it runs automatically in the background. You also get a few handy CLI commands:

```bash
# Open a bare Wi-Fi login window manually & record your clicks (if auto-detection missed a portal)
wifi-portal login

# Open a plain isolated browser directly over Wi-Fi DHCP (bypassing your VPN, no recording)
wifi-portal browse
wifi-portal browse --gateway          # Open the Wi-Fi router/gateway IP directly

# Check whether Wi-Fi is currently ONLINE, behind a PORTAL, or OFFLINE
wifi-portal check

# Manage saved hotspots
wifi-portal list
wifi-portal show "Hotel_WiFi"
wifi-portal forget "Hotel_WiFi"       # Deletes saved steps + keyring passwords
```

---

## Configuration

Optional — copy [`config.example.toml`](config.example.toml) to `~/.config/wifi-portal/config.toml` to customize defaults (CLI flags always override the config file):

```bash
mkdir -p ~/.config/wifi-portal
cp config.example.toml ~/.config/wifi-portal/config.toml
wifi-portal config   # Show effective settings, detected browser & VPN interface
```

You can ignore home networks (`ignore_ssids`), choose a specific `--browser` (or set `WIFI_PORTAL_BROWSER`), set `--vpn-iface`, tune poll intervals, or disable password capture (`record_passwords = false`).

---

## Technical Details

<details>
<summary>How it works under the hood</summary>

`wifi-portal` is a single ~3.2 MB native Rust binary (~1.5 MB cgroup RAM idle, zero child daemons):

1. **Zero-packet stall detection:** Reads `/proc/net/dev` (auto-detected VPN tunnel TX packets with `0` RX replies) and `/proc/net/snmp` (`Tcp.RetransSegs` without incoming segments) in memory once per second. When active traffic goes unanswered for 2 seconds, it immediately runs a Wi-Fi portal check.
2. **Event-driven hooks:** Subscribes directly to NetworkManager over D-Bus (`zbus`) and Tailscale's `/run/tailscale/tailscaled.sock` IPN bus (if present), caching Wi-Fi and DHCP state in memory. A relaxed 60-second backup check (`--interval 60`, or `--interval 0` for purely reactive mode) catches timeouts that happen while completely idle.
3. **VPN bypass (`SO_BINDTODEVICE`):** Starts an ephemeral local SOCKS5 proxy that resolves hostnames using the Wi-Fi's raw DHCP `domain_name_servers` and `domain_name` search domains, and binds upstream sockets directly to the Wi-Fi interface via `SO_BINDTODEVICE` (unprivileged on Linux 5.7+).
4. **Recording & headless replay (CDP):** Talks directly to your installed Chromium-based browser over Chrome DevTools Protocol (raw WebSocket, no Playwright/Selenium/Node).
   - Interactive recording opens a bare `--app=` window, records clicks, checkboxes, selects, and text/password inputs across redirects and same-origin iframes (preserving deliberate double-clicks), and closes automatically once internet returns.
   - Headless replay navigates straight to the detected portal redirect URL (`--headless=new`), executes each step using trusted CDP mouse events (`Input.dispatchMouseEvent`) and resilient element scoring, and waits up to 10 seconds for internet to return before falling back to a visible window.
   - *(Ladybird browser support is planned once it leaves alpha and standardizes automation/proxy flags.)*

</details>

<details>
<summary>Security & privacy model</summary>

- **Ephemeral browser profile:** Every portal session launches the browser with a fresh temporary `--user-data-dir` (no cookies, extensions, or access to your normal profile), deleted immediately when the window closes.
- **Keyring password storage:** `type="password"` inputs are stored in your desktop keyring via FreeDesktop Secret Service (`org.freedesktop.secrets` — KWallet, GNOME Keyring, KeePassXC) and referenced only by a random `secret_ref` ID in `~/.config/wifi-portal/profiles/` (`0600`). If no keyring daemon is available, passwords are omitted rather than written in plaintext. Pass `--no-record-passwords` (or `record_passwords = false`) to disable password capture altogether.
- **Self-signed portal certificates:** Many Cisco/hotel captive portals serve self-signed HTTPS certs on private IPs (e.g. `192.0.2.1`). `wifi-portal` enables CDP `Security.setIgnoreCertificateErrors` *only* inside that throwaway portal window so headless replay isn't blocked by cert interstitials.
- **CAPTCHA handling:** If a CAPTCHA widget (reCAPTCHA, hCaptcha, Cloudflare Turnstile, Altcha) is detected during headless replay, replay aborts immediately and pops up a visible window for you to complete directly.

</details>

<details>
<summary>Build from source & systemd logs</summary>

### Build from source

Requires a Rust toolchain (`cargo` / `rustc`):

```bash
git clone https://github.com/JamesSwift/wifi-portal.git
cd wifi-portal
./install.sh
```

### Managing the background service

```bash
systemctl --user status wifi-portal.service
journalctl --user -u wifi-portal.service -f
systemctl --user restart wifi-portal.service
```

</details>

## License

[MIT](LICENSE)
