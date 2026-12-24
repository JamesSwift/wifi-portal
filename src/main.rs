mod cdp;
mod config;
mod keyring;
mod network;
mod notify;
mod portal_session;
mod socks_proxy;

use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::Local;
use clap::{Args, Parser, Subcommand};

use config::{config_path, load_config, AppConfig};
use network::{
    check_connectivity, detect_vpn_iface, detect_wifi, find_logout_url, get_dhcp_config,
    read_iface_packets, read_tcp_counters, ConnectivityStatus, DhcpConfig, NetworkMonitor,
    PacketStallMonitor, TailscaleMonitor, WakeSignal, WifiInfo, DEFAULT_CHECK_URL,
};
use notify::NotificationMonitor;
use portal_session::{
    delete_profile, find_similar_profile, list_profiles, load_profile, open_dhcp_browser,
    record_portal_login, record_portal_logout, replay_portal_login, replay_portal_logout,
    save_profile,
};

#[derive(Parser)]
#[command(
    name = "wifi-portal",
    version,
    about = "Detect public Wi-Fi captive portals behind any VPN (Tailscale, WireGuard, OpenVPN, Mullvad), auto-replay saved login steps headlessly, or open an isolated Wi-Fi-bound browser window to record them."
)]
struct Cli {
    /// Wi-Fi interface override (default: auto-detect via NetworkManager)
    #[arg(long, global = true)]
    iface: Option<String>,

    /// VPN tunnel interface for unanswered-packet stall detection (default: auto-detect tailscale0/wg*/tun*/mullvad*)
    #[arg(long, global = true)]
    vpn_iface: Option<String>,

    /// Browser binary name or path (default: auto-detect Chrome/Chromium/Brave/Vivaldi/Edge/Opera/Firefox)
    #[arg(long, global = true)]
    browser: Option<String>,

    /// Connectivity check URL
    #[arg(long, global = true)]
    check_url: Option<String>,

    /// Per-probe network timeout in seconds
    #[arg(long, global = true)]
    timeout: Option<f64>,

    /// Seconds to wait for internet after headless replay before opening browser
    #[arg(long, global = true)]
    replay_timeout: Option<f64>,

    /// Skip recording type=password inputs (stored in system keyring by default)
    #[arg(long, global = true)]
    no_record_passwords: bool,

    /// Disable trying similar saved SSID profiles when no exact profile exists
    #[arg(long, global = true)]
    no_fuzzy_match: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Clone)]
enum Commands {
    /// Monitor Wi-Fi and auto-handle captive portals (default)
    Watch(WatchArgs),
    /// Run a single connectivity check directly over Wi-Fi
    Check,
    /// Manually open isolated Wi-Fi browser & record login steps (for when detection fails)
    Login(LoginArgs),
    /// Open isolated browser using raw Wi-Fi DHCP config (bypasses VPN & local DNS; no recording)
    Browse(BrowseArgs),
    /// Open the hotspot's captive-portal logout page (if supported, e.g. Cisco WLC)
    Logout(LogoutArgs),
    /// Run a full logout -> detect -> headless re-login roundtrip test on the current Wi-Fi
    Test(TestArgs),
    /// Pause background portal monitoring (optionally for N minutes)
    Pause(PauseArgs),
    /// Resume background portal monitoring
    Resume,
    /// Replay saved steps for the current Wi-Fi SSID
    Replay(ReplayArgs),
    /// List saved SSID profiles
    List,
    /// Show saved steps for an SSID (passwords remain in system keyring)
    Show { ssid: String },
    /// Delete saved steps and keyring secrets for an SSID
    Forget { ssid: String },
    /// Show config file path and effective settings
    Config,
    /// Stop/disable the systemd user service and remove the installed binary
    Uninstall(UninstallArgs),
    /// Internal /proc reader microbenchmark
    #[command(hide = true)]
    BenchProc {
        #[arg(default_value_t = 5000)]
        iters: usize,
    },
}

#[derive(Args, Clone, Default)]
struct WatchArgs {
    /// Backup poll interval in seconds (default: 60; 0 for purely event/stall-driven)
    #[arg(long)]
    interval: Option<u64>,

    /// Seconds of unanswered packets on VPN/TCP before instant probe (default: 2; 0 to disable)
    #[arg(long)]
    stall_seconds: Option<u32>,

    /// Only monitor open/unencrypted Wi-Fi or SSIDs that already have a saved profile
    #[arg(long)]
    open_only: bool,

    /// SSID to ignore (may be passed multiple times)
    #[arg(long = "ignore-ssid")]
    ignore_ssids: Vec<String>,

    /// Seconds to pause before re-opening browser if user closes it without logging in (default: 120)
    #[arg(long)]
    cancel_cooldown: Option<u64>,

    /// Log every poll cycle
    #[arg(short, long)]
    verbose: bool,
}

#[derive(Args, Clone)]
struct LoginArgs {
    /// Optional starting URL
    url: Option<String>,

    /// Starting URL (alias for positional url)
    #[arg(long)]
    portal_url: Option<String>,

    /// Open the Wi-Fi DHCP router/gateway IP directly
    #[arg(long)]
    gateway: bool,

    /// Keep browser open until manually closed and save recorded steps on close
    #[arg(long)]
    keep_open: bool,
}

#[derive(Args, Clone)]
struct BrowseArgs {
    /// Starting URL (default: DHCP captive-portal URI if set, else http://neverssl.com/)
    url: Option<String>,

    /// Open the Wi-Fi DHCP router/gateway IP directly
    #[arg(long)]
    gateway: bool,
}

#[derive(Args, Clone)]
struct LogoutArgs {
    /// Explicit logout URL (if omitted, uses learned logout URL or probes common endpoints)
    url: Option<String>,

    /// Always open the logout browser window to re-record logout steps
    #[arg(long)]
    record: bool,

    /// Pause background monitoring so the daemon doesn't immediately log you back in
    #[arg(long)]
    pause: bool,
}

#[derive(Args, Clone)]
struct TestArgs {
    /// Let the running background wifi-portal.service perform detection & re-login instead of running replay directly
    #[arg(long)]
    via_daemon: bool,
}

#[derive(Args, Clone)]
struct PauseArgs {
    /// Optional number of minutes to pause before automatically resuming (omit for indefinite)
    minutes: Option<u64>,
}

#[derive(Args, Clone)]
struct UninstallArgs {
    /// Also delete ~/.config/wifi-portal (saved profiles, config.toml) and all keyring secrets
    #[arg(long)]
    purge: bool,
}

#[derive(Args, Clone)]
struct ReplayArgs {
    /// Do not open a visible browser window if headless replay fails
    #[arg(long)]
    no_fallback: bool,
}

struct EffectiveSettings {
    iface: Option<String>,
    vpn_iface: Option<String>,
    browser: Option<String>,
    check_url: String,
    timeout: Duration,
    replay_timeout: Duration,
    record_passwords: bool,
    fuzzy_match: bool,
}

impl EffectiveSettings {
    fn from(cli: &Cli, cfg: &AppConfig) -> Self {
        Self {
            iface: cli.iface.clone().or_else(|| cfg.iface.clone()),
            vpn_iface: cli.vpn_iface.clone().or_else(|| cfg.vpn_iface.clone()),
            browser: cli.browser.clone().or_else(|| cfg.browser.clone()),
            check_url: cli
                .check_url
                .clone()
                .or_else(|| cfg.check_url.clone())
                .unwrap_or_else(|| DEFAULT_CHECK_URL.to_string()),
            timeout: Duration::from_secs_f64(cli.timeout.or(cfg.timeout).unwrap_or(5.0).max(0.5)),
            replay_timeout: Duration::from_secs_f64(
                cli.replay_timeout
                    .or(cfg.replay_timeout)
                    .unwrap_or(10.0)
                    .max(1.0),
            ),
            record_passwords: if cli.no_record_passwords {
                false
            } else {
                cfg.record_passwords.unwrap_or(true)
            },
            fuzzy_match: if cli.no_fuzzy_match {
                false
            } else {
                cfg.fuzzy_match.unwrap_or(true)
            },
        }
    }
}

fn runtime_state_dir() -> PathBuf {
    if let Some(dir) = env::var_os("XDG_RUNTIME_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    env::temp_dir()
}

fn pause_file_path() -> PathBuf {
    let uid = unsafe { libc::geteuid() };
    runtime_state_dir().join(format!("wifi-portal-{uid}.paused"))
}

fn epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Returns None if not paused, Some(None) if paused indefinitely, or Some(Some(remaining_secs)).
fn pause_remaining() -> Option<Option<u64>> {
    let path = pause_file_path();
    let raw = fs::read_to_string(&path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "indefinite" {
        return Some(None);
    }
    if let Ok(until) = trimmed.parse::<u64>() {
        let now = epoch_secs();
        if now < until {
            return Some(Some(until - now));
        }
        let _ = fs::remove_file(&path);
    }
    None
}

fn set_pause(minutes: Option<u64>) -> Result<(), String> {
    let path = pause_file_path();
    let body = match minutes {
        Some(m) => (epoch_secs() + m.saturating_mul(60)).to_string(),
        None => "indefinite".to_string(),
    };
    fs::write(&path, body).map_err(|e| format!("Failed writing {}: {e}", path.display()))
}

fn clear_pause() {
    let _ = fs::remove_file(pause_file_path());
}

fn log_line(msg: &str) {
    let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
    println!("[{ts}] {msg}");
}

fn handle_portal(
    wifi: &WifiInfo,
    portal_url: &str,
    settings: &EffectiveSettings,
    fallback_to_browser: bool,
) -> bool {
    if let Some(profile) = load_profile(&wifi.ssid) {
        if !profile.actions.is_empty() {
            let ok = replay_portal_login::<fn() -> bool, _>(
                wifi,
                &profile,
                portal_url,
                &settings.check_url,
                None,
                settings.browser.as_deref(),
                settings.replay_timeout,
                false,
                log_line,
            );
            if ok {
                return true;
            }
            if !fallback_to_browser {
                return false;
            }
            log_line(&format!(
                "Falling back to interactive browser to re-record login for '{}'...",
                wifi.ssid
            ));
        }
    } else {
        // No exact profile yet — try a similar non-password saved profile (e.g. sister ferry/cafe)
        if settings.fuzzy_match {
            if let Some((similar, score)) = find_similar_profile(&wifi.ssid, Some(portal_url)) {
                log_line(&format!(
                    "No exact profile for '{}'; trying similar profile '{}' ({:.0}% match, non-password)...",
                    wifi.ssid,
                    similar.ssid,
                    score * 100.0
                ));
                let ok = replay_portal_login::<fn() -> bool, _>(
                    wifi,
                    &similar,
                    portal_url,
                    &settings.check_url,
                    None,
                    settings.browser.as_deref(),
                    settings.replay_timeout,
                    false,
                    log_line,
                );
                if ok {
                    if let Ok(path) =
                        save_profile(&wifi.ssid, similar.actions.clone(), portal_url, &log_line)
                    {
                        log_line(&format!(
                            "Cloned working steps from '{}' -> {} for future exact matches.",
                            similar.ssid,
                            path.display()
                        ));
                    }
                    return true;
                }
                log_line(&format!(
                    "Similar profile '{}' did not unlock '{}'; opening login window...",
                    similar.ssid, wifi.ssid
                ));
            }
        }
        if !fallback_to_browser {
            log_line(&format!("No saved profile for '{}'.", wifi.ssid));
            return false;
        }
    }

    let (restored, _) = record_portal_login::<fn() -> bool, _>(
        wifi,
        portal_url,
        &settings.check_url,
        None,
        settings.browser.as_deref(),
        settings.record_passwords,
        true,
        false,
        false,
        Duration::from_secs(300),
        log_line,
    );
    restored
}

fn cmd_watch(settings: &EffectiveSettings, cfg: &AppConfig, args: WatchArgs) -> i32 {
    let stop = Arc::new(AtomicBool::new(false));
    let wake = WakeSignal::new();
    let network_changed = Arc::new(AtomicBool::new(false));

    {
        let stop_sig = stop.clone();
        let wake_sig = wake.clone();
        let _ = ctrlc::set_handler(move || {
            stop_sig.store(true, Ordering::SeqCst);
            wake_sig.notify();
        });
    }

    let interval = args.interval.or(cfg.interval).unwrap_or(60);
    let stall_seconds = args.stall_seconds.or(cfg.stall_seconds).unwrap_or(2);
    let cancel_cooldown = args.cancel_cooldown.or(cfg.cancel_cooldown).unwrap_or(120);
    let open_only = args.open_only || cfg.open_only.unwrap_or(false);
    let verbose = args.verbose || cfg.verbose.unwrap_or(false);

    let mut ignore_ssids: HashSet<String> = cfg.ignore_ssids.iter().cloned().collect();
    ignore_ssids.extend(args.ignore_ssids);

    let net_monitor = NetworkMonitor::start(wake.clone(), network_changed.clone());
    let stall_monitor = if stall_seconds > 0 {
        Some(PacketStallMonitor::start(
            wake.clone(),
            settings.vpn_iface.clone(),
            stall_seconds,
            3,
            Duration::from_secs(10),
        ))
    } else {
        None
    };
    let ts_monitor = TailscaleMonitor::start(wake.clone(), Duration::from_secs(10));
    let notif_monitor = NotificationMonitor::start(wake.clone());

    let mut cached_wifi: Option<WifiInfo> = None;
    let mut cached_dhcp: Option<DhcpConfig> = None;
    let mut last_refresh = Instant::now() - Duration::from_secs(600);
    let mut last_ssid: Option<String> = None;
    let mut last_status: Option<&'static str> = None;
    let mut cancel_cooldown_until: Option<Instant> = None;

    let poll_desc = if interval > 0 {
        format!("{interval}s")
    } else {
        "off (event-only)".into()
    };
    let stall_desc = if stall_seconds > 0 {
        let vpn =
            detect_vpn_iface(settings.vpn_iface.as_deref()).unwrap_or_else(|| "auto/tcp".into());
        format!("{stall_seconds}s ({vpn})")
    } else {
        "off".into()
    };
    log_line(&format!(
        "Watching Wi-Fi connectivity (backup_poll={poll_desc}, stall_detect={stall_desc}, replay_timeout={:.1}s, open_only={open_only})...",
        settings.replay_timeout.as_secs_f64()
    ));

    let wait_next = || {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let dur = if interval > 0 {
            Some(Duration::from_secs(interval))
        } else {
            None
        };
        wake.wait(dur);
    };

    while !stop.load(Ordering::Relaxed) {
        wake.clear();

        if let Some(rem) = pause_remaining() {
            if let Some(ref m) = stall_monitor {
                m.set_paused(true);
            }
            notif_monitor.clear_login_prompt();
            if last_status != Some("PAUSED") {
                match rem {
                    Some(secs) => log_line(&format!(
                        "Monitoring paused for ~{}m (run `wifi-portal resume` to resume early).",
                        secs.div_ceil(60)
                    )),
                    None => log_line(
                        "Monitoring paused indefinitely (run `wifi-portal resume` to resume).",
                    ),
                }
                last_status = Some("PAUSED");
            }
            // Check pause state every 5s so `wifi-portal resume` takes effect promptly
            let sleep_for = rem
                .map(|s| Duration::from_secs(s.clamp(1, 5)))
                .unwrap_or(Duration::from_secs(5));
            wake.wait(Some(sleep_for));
            continue;
        } else if last_status == Some("PAUSED") {
            log_line("Monitoring resumed.");
            last_status = None;
        }

        let stall_reason = stall_monitor
            .as_ref()
            .map(|m| m.consume_reason())
            .unwrap_or_default();
        let ts_reason = ts_monitor.consume_reason();
        let reopen_clicked = notif_monitor.take_reopen_requested();
        if reopen_clicked {
            cancel_cooldown_until = None;
        }
        let trigger_reason = if reopen_clicked {
            "notification Log In button".to_string()
        } else if !stall_reason.is_empty() {
            stall_reason
        } else {
            ts_reason
        };

        let now = Instant::now();
        let need_refresh = network_changed.swap(false, Ordering::SeqCst)
            || cached_wifi.is_none()
            || now.duration_since(last_refresh) >= Duration::from_secs(300);

        if need_refresh {
            cached_wifi = detect_wifi(settings.iface.as_deref());
            cached_dhcp = cached_wifi.as_ref().map(get_dhcp_config);
            last_refresh = now;
        }

        let Some(mut wifi) = cached_wifi.clone() else {
            if let Some(ref m) = stall_monitor {
                m.set_paused(true);
            }
            if last_status != Some("NO_WIFI") {
                log_line("No connected Wi-Fi interface; waiting for Wi-Fi...");
                last_status = Some("NO_WIFI");
                last_ssid = None;
                cancel_cooldown_until = None;
                notif_monitor.clear_login_prompt();
            }
            wait_next();
            continue;
        };

        if last_ssid.as_deref() != Some(wifi.ssid.as_str()) {
            let sec = if wifi.security.is_empty() {
                "open"
            } else {
                &wifi.security
            };
            log_line(&format!(
                "Connected to Wi-Fi '{}' on {} (security={sec})",
                wifi.ssid, wifi.iface
            ));
            last_ssid = Some(wifi.ssid.clone());
            last_status = None;
            cancel_cooldown_until = None;
            notif_monitor.clear_login_prompt();
            if let Some(ref m) = stall_monitor {
                m.reset();
            }
        }

        if ignore_ssids.contains(&wifi.ssid)
            || (open_only && !wifi.is_open() && load_profile(&wifi.ssid).is_none())
        {
            if let Some(ref m) = stall_monitor {
                m.set_paused(true);
            }
            wait_next();
            continue;
        }

        if let Some(ref m) = stall_monitor {
            m.set_paused(false);
        }

        let dns_slice = cached_dhcp.as_ref().map(|d| d.dns_servers.as_slice());
        let mut result =
            check_connectivity(&wifi, &settings.check_url, settings.timeout, dns_slice);

        if result.status == ConnectivityStatus::Offline && !need_refresh {
            let prev_dns = cached_dhcp.as_ref().map(|d| d.dns_servers.clone());
            cached_wifi = detect_wifi(settings.iface.as_deref());
            cached_dhcp = cached_wifi.as_ref().map(get_dhcp_config);
            last_refresh = Instant::now();
            if let (Some(w2), Some(d2)) = (cached_wifi.clone(), cached_dhcp.as_ref()) {
                if prev_dns.as_ref() != Some(&d2.dns_servers) {
                    wifi = w2;
                    result = check_connectivity(
                        &wifi,
                        &settings.check_url,
                        settings.timeout,
                        Some(&d2.dns_servers),
                    );
                }
            }
        }

        match result.status {
            ConnectivityStatus::Online => {
                if last_status != Some("ONLINE") || verbose {
                    let via = if !trigger_reason.is_empty() && verbose {
                        format!(" [trigger: {trigger_reason}]")
                    } else {
                        String::new()
                    };
                    log_line(&format!(
                        "ONLINE: {} ({}) dns={} -> {}{via}",
                        wifi.iface, wifi.ssid, result.dns_server, result.detail
                    ));
                }
                last_status = Some("ONLINE");
                cancel_cooldown_until = None;
                notif_monitor.clear_login_prompt();
            }
            ConnectivityStatus::Portal => {
                let in_cooldown = cancel_cooldown_until
                    .map(|until| Instant::now() < until)
                    .unwrap_or(false);
                if !in_cooldown || last_status != Some("PORTAL") || verbose {
                    let via = if !trigger_reason.is_empty() {
                        format!(" (triggered by {trigger_reason})")
                    } else {
                        String::new()
                    };
                    log_line(&format!(
                        "PORTAL DETECTED on '{}' ({}){via}: {}",
                        wifi.ssid, wifi.iface, result.detail
                    ));
                }
                last_status = Some("PORTAL");

                if in_cooldown {
                    if verbose {
                        let rem = cancel_cooldown_until
                            .unwrap()
                            .saturating_duration_since(Instant::now())
                            .as_secs();
                        log_line(&format!(
                            "In cancel cooldown ({rem}s remaining); skipping browser popup."
                        ));
                    }
                } else {
                    if let Some(ref m) = stall_monitor {
                        m.set_paused(true);
                    }
                    let portal_url = result.location.as_deref().unwrap_or(&settings.check_url);
                    let ok = handle_portal(&wifi, portal_url, settings, true);
                    if let Some(ref m) = stall_monitor {
                        m.set_paused(false);
                    }
                    if ok {
                        last_status = Some("ONLINE");
                        cancel_cooldown_until = None;
                        notif_monitor.clear_login_prompt();
                    } else {
                        cancel_cooldown_until =
                            Some(Instant::now() + Duration::from_secs(cancel_cooldown));
                        notif_monitor.show_login_prompt(&wifi.ssid);
                        log_line(&format!(
                            "Portal not cleared; notification posted with Log In / Dismiss buttons (cooldown {}s).",
                            cancel_cooldown
                        ));
                    }
                }
            }
            ConnectivityStatus::Offline => {
                if last_status != Some("OFFLINE") || verbose {
                    let via = if !trigger_reason.is_empty() {
                        format!(" (triggered by {trigger_reason})")
                    } else {
                        String::new()
                    };
                    log_line(&format!(
                        "OFFLINE: {} ({}){via}: {}",
                        wifi.iface, wifi.ssid, result.detail
                    ));
                }
                last_status = Some("OFFLINE");
            }
        }

        wait_next();
    }

    net_monitor.stop();
    if let Some(ref m) = stall_monitor {
        m.stop();
    }
    ts_monitor.stop();
    notif_monitor.stop();
    0
}

fn cmd_check(settings: &EffectiveSettings) -> i32 {
    let Some(wifi) = detect_wifi(settings.iface.as_deref()) else {
        log_line("No connected Wi-Fi interface.");
        return 2;
    };
    let res = check_connectivity(&wifi, &settings.check_url, settings.timeout, None);
    let sec = if wifi.security.is_empty() {
        "open"
    } else {
        &wifi.security
    };
    let dns = if res.dns_server.is_empty() {
        "-"
    } else {
        &res.dns_server
    };
    log_line(&format!(
        "{}: {} ({}, security={sec}) dns={dns} -> {}",
        res.status.as_str(),
        wifi.iface,
        wifi.ssid,
        res.detail
    ));
    if res.status == ConnectivityStatus::Online {
        0
    } else {
        1
    }
}

fn cmd_login(settings: &EffectiveSettings, args: LoginArgs) -> i32 {
    let Some(wifi) = detect_wifi(settings.iface.as_deref()) else {
        log_line("No connected Wi-Fi interface.");
        return 1;
    };
    let dhcp = get_dhcp_config(&wifi);
    let start_url = if args.gateway {
        if dhcp.gateway.is_empty() {
            log_line(&format!("No DHCP gateway found on {}.", wifi.iface));
            return 1;
        }
        format!("http://{}/", dhcp.gateway)
    } else if let Some(raw) = args.url.or(args.portal_url) {
        if raw.contains("://") {
            raw
        } else {
            format!("http://{raw}")
        }
    } else if !dhcp.captive_portal_uri.is_empty() {
        dhcp.captive_portal_uri
    } else {
        settings.check_url.clone()
    };

    let mut already_online = false;
    if !args.keep_open {
        already_online = check_connectivity(
            &wifi,
            &settings.check_url,
            settings.timeout,
            Some(&dhcp.dns_servers),
        )
        .status
            == ConnectivityStatus::Online;
        if already_online {
            log_line(
                "Note: connectivity check currently reports ONLINE; keeping browser open until you close it (recorded steps will still be saved).",
            );
        }
    }

    let keep_open = args.keep_open || already_online;
    let (ok, actions) = record_portal_login::<fn() -> bool, _>(
        &wifi,
        &start_url,
        &settings.check_url,
        None,
        settings.browser.as_deref(),
        settings.record_passwords,
        !keep_open,
        keep_open,
        false,
        Duration::from_secs(300),
        log_line,
    );
    if ok || (keep_open && !actions.is_empty()) {
        0
    } else {
        1
    }
}

fn cmd_browse(settings: &EffectiveSettings, args: BrowseArgs) -> i32 {
    let Some(wifi) = detect_wifi(settings.iface.as_deref()) else {
        log_line("No connected Wi-Fi interface.");
        return 1;
    };
    open_dhcp_browser(
        &wifi,
        args.url.as_deref(),
        args.gateway,
        false,
        settings.browser.as_deref(),
        log_line,
    )
}

fn cmd_logout(settings: &EffectiveSettings, args: LogoutArgs) -> i32 {
    let Some(wifi) = detect_wifi(settings.iface.as_deref()) else {
        log_line("No connected Wi-Fi interface.");
        return 1;
    };

    if args.pause {
        if let Err(e) = set_pause(None) {
            log_line(&format!("Warning: {e}"));
        } else {
            log_line("Paused background monitoring (`wifi-portal resume` to re-enable).");
        }
    }

    let profile = load_profile(&wifi.ssid);

    // 1. If we already learned a working logout URL + actions (and user didn't pass a new URL or --record),
    // try headless logout first.
    if args.url.is_none() && !args.record {
        if let Some(ref p) = profile {
            if let Some(ref saved_logout_url) = p.logout_url {
                let ok = replay_portal_logout::<fn() -> bool, _>(
                    &wifi,
                    saved_logout_url,
                    &p.logout_actions,
                    &settings.check_url,
                    None,
                    settings.browser.as_deref(),
                    settings.replay_timeout,
                    false,
                    log_line,
                );
                if ok {
                    return 0;
                }
                log_line("Falling back to interactive logout browser to re-record...");
            }
        }
    }

    // 2. Choose target logout URL: explicit CLI URL -> saved logout_url -> auto-discovered endpoint
    let target_url = if let Some(u) = args.url {
        let normalized = if u.contains("://") {
            u
        } else {
            format!("http://{u}")
        };
        Some(normalized)
    } else if let Some(saved_logout) = profile.as_ref().and_then(|p| p.logout_url.clone()) {
        Some(saved_logout)
    } else {
        let saved_portal = profile.as_ref().map(|p| p.portal_url.as_str());
        find_logout_url(&wifi, saved_portal)
    };

    let Some(url) = target_url else {
        log_line(&format!(
            "No logout page found for '{}' (captive portals have no universal logout standard).",
            wifi.ssid
        ));
        log_line("Tip: pass a URL explicitly with `wifi-portal logout <url>`, or toggle Wi-Fi.");
        return 1;
    };

    let (ok, _) = record_portal_logout::<fn() -> bool, _>(
        &wifi,
        &url,
        &settings.check_url,
        None,
        settings.browser.as_deref(),
        false,
        Duration::from_secs(180),
        log_line,
    );
    if ok {
        0
    } else {
        1
    }
}

fn cmd_test(settings: &EffectiveSettings, args: TestArgs) -> i32 {
    let Some(wifi) = detect_wifi(settings.iface.as_deref()) else {
        log_line("No connected Wi-Fi interface.");
        return 1;
    };
    let Some(profile) = load_profile(&wifi.ssid) else {
        log_line(&format!(
            "No saved login profile for '{}'. Run `wifi-portal login` first.",
            wifi.ssid
        ));
        return 1;
    };

    // Pause daemon only during direct mode so it doesn't race with our test
    let was_paused = pause_remaining().is_some();
    if !args.via_daemon && !was_paused {
        let _ = set_pause(Some(5));
    }

    let res_start = check_connectivity(&wifi, &settings.check_url, settings.timeout, None);
    let total_t0 = Instant::now();
    let mut logout_dur = Duration::ZERO;

    if res_start.status == ConnectivityStatus::Online {
        let t0 = Instant::now();
        let logout_ok = if let Some(ref saved_logout) = profile.logout_url {
            replay_portal_logout::<fn() -> bool, _>(
                &wifi,
                saved_logout,
                &profile.logout_actions,
                &settings.check_url,
                None,
                settings.browser.as_deref(),
                settings.replay_timeout,
                false,
                log_line,
            )
        } else if let Some(found) = find_logout_url(&wifi, Some(&profile.portal_url)) {
            let (ok, _) = record_portal_logout::<fn() -> bool, _>(
                &wifi,
                &found,
                &settings.check_url,
                None,
                settings.browser.as_deref(),
                false,
                Duration::from_secs(120),
                log_line,
            );
            ok
        } else {
            log_line(&format!(
                "No logout URL known for '{}'. Run `wifi-portal logout <url>` once to teach it.",
                wifi.ssid
            ));
            if !args.via_daemon && !was_paused {
                clear_pause();
            }
            return 1;
        };
        logout_dur = t0.elapsed();
        if !logout_ok {
            log_line("FAIL: logout step did not drop Wi-Fi to PORTAL.");
            if !args.via_daemon && !was_paused {
                clear_pause();
            }
            return 1;
        }
    }

    let after_logout = check_connectivity(&wifi, &settings.check_url, settings.timeout, None);
    if after_logout.status != ConnectivityStatus::Portal {
        log_line(&format!(
            "Expected PORTAL after logout, got {} ({})",
            after_logout.status.as_str(),
            after_logout.detail
        ));
        if !args.via_daemon && !was_paused {
            clear_pause();
        }
        return 1;
    }

    let relogin_t0 = Instant::now();
    let relogin_ok = if args.via_daemon {
        log_line("Waiting up to 30s for background wifi-portal.service to detect and re-login...");
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut ok = false;
        while Instant::now() < deadline {
            if check_connectivity(&wifi, &settings.check_url, settings.timeout, None).status
                == ConnectivityStatus::Online
            {
                ok = true;
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        ok
    } else {
        let portal_url = after_logout
            .location
            .as_deref()
            .unwrap_or(&settings.check_url);
        replay_portal_login::<fn() -> bool, _>(
            &wifi,
            &profile,
            portal_url,
            &settings.check_url,
            None,
            settings.browser.as_deref(),
            settings.replay_timeout,
            false,
            log_line,
        )
    };
    let relogin_dur = relogin_t0.elapsed();

    if !args.via_daemon && !was_paused {
        clear_pause();
    }

    if relogin_ok {
        log_line(&format!(
            "PASS: Logout {:.1}s -> Re-login {:.1}s (total {:.1}s) — ONLINE restored!",
            logout_dur.as_secs_f64(),
            relogin_dur.as_secs_f64(),
            total_t0.elapsed().as_secs_f64()
        ));
        0
    } else {
        log_line("FAIL: Re-login did not restore ONLINE connectivity.");
        1
    }
}

fn cmd_pause(args: PauseArgs) -> i32 {
    if let Err(e) = set_pause(args.minutes) {
        eprintln!("{e}");
        return 1;
    }
    match args.minutes {
        Some(m) => println!("Paused wifi-portal monitoring for {m} minute(s)."),
        None => println!("Paused wifi-portal monitoring (run `wifi-portal resume` to resume)."),
    }
    0
}

fn cmd_resume() -> i32 {
    clear_pause();
    println!("Resumed wifi-portal monitoring.");
    0
}

fn cmd_uninstall(args: UninstallArgs) -> i32 {
    let home = PathBuf::from(env::var_os("HOME").unwrap_or_default());
    let service_file = home.join(".config/systemd/user/wifi-portal.service");
    let bin_file = home.join(".local/bin/wifi-portal");

    let _ = Command::new("systemctl")
        .args(["--user", "disable", "--now", "wifi-portal.service"])
        .status();

    if service_file.exists() {
        let _ = fs::remove_file(&service_file);
        println!("Removed {}", service_file.display());
    }
    let _ = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status();

    clear_pause();

    if args.purge {
        for p in list_profiles() {
            delete_profile(&p.ssid);
        }
        let cfg_dir = home.join(".config/wifi-portal");
        if cfg_dir.exists() {
            let _ = fs::remove_dir_all(&cfg_dir);
            println!("Purged {} and keyring secrets.", cfg_dir.display());
        }
    }

    if bin_file.exists() {
        let _ = fs::remove_file(&bin_file);
        println!("Removed {}", bin_file.display());
    }

    println!("wifi-portal uninstalled.");
    0
}

fn cmd_replay(settings: &EffectiveSettings, args: ReplayArgs) -> i32 {
    let Some(wifi) = detect_wifi(settings.iface.as_deref()) else {
        log_line("No connected Wi-Fi interface.");
        return 1;
    };
    let res = check_connectivity(&wifi, &settings.check_url, settings.timeout, None);
    let portal_url = res.location.as_deref().unwrap_or(&settings.check_url);
    let ok = handle_portal(&wifi, portal_url, settings, !args.no_fallback);
    if ok {
        0
    } else {
        1
    }
}

fn cmd_list() -> i32 {
    let profiles = list_profiles();
    if profiles.is_empty() {
        println!("No saved captive portal profiles.");
        return 0;
    }
    for p in profiles {
        println!(
            "- {}: {} step(s), updated {}",
            p.ssid,
            p.actions.len(),
            p.updated_at
        );
    }
    0
}

fn cmd_show(ssid: &str) -> i32 {
    match load_profile(ssid) {
        Some(p) => {
            println!("{}", serde_json::to_string_pretty(&p).unwrap_or_default());
            0
        }
        None => {
            eprintln!("No saved profile for '{ssid}'.");
            1
        }
    }
}

fn cmd_forget(ssid: &str) -> i32 {
    if delete_profile(ssid) {
        println!("Deleted profile and keyring secrets for '{ssid}'.");
        0
    } else {
        eprintln!("No saved profile for '{ssid}'.");
        1
    }
}

fn cmd_config(settings: &EffectiveSettings, cfg: &AppConfig) -> i32 {
    let path = config_path();
    let exists = path.exists();
    println!(
        "Config file: {} ({})",
        path.display(),
        if exists {
            "loaded"
        } else {
            "not present, using defaults"
        }
    );
    let browser = cdp::find_browser(settings.browser.as_deref())
        .map(|b| format!("{} ({:?})", b.path.display(), b.kind))
        .unwrap_or_else(|e| format!("not found ({e})"));
    let vpn =
        detect_vpn_iface(settings.vpn_iface.as_deref()).unwrap_or_else(|| "(none detected)".into());
    println!("Browser:     {browser}");
    println!("VPN iface:   {vpn}");
    println!("Check URL:   {}", settings.check_url);
    println!("Interval:    {}s", cfg.interval.unwrap_or(60));
    println!("Stall secs:  {}s", cfg.stall_seconds.unwrap_or(2));
    println!(
        "Passwords:   {} (stored in system keyring)",
        settings.record_passwords
    );
    println!(
        "Fuzzy match: {} (reuses non-password steps across similar SSIDs)",
        settings.fuzzy_match
    );
    let pause_state = match pause_remaining() {
        None => "active".to_string(),
        Some(None) => "paused (indefinite)".to_string(),
        Some(Some(s)) => format!("paused (~{}m remaining)", s.div_ceil(60)),
    };
    println!("Monitoring:  {pause_state}");
    if !cfg.ignore_ssids.is_empty() {
        println!("Ignored:     {}", cfg.ignore_ssids.join(", "));
    }
    0
}

fn cmd_bench_proc(iters: usize) -> i32 {
    let t0 = Instant::now();
    let mut sum: u64 = 0;
    let vpn = detect_vpn_iface(None).unwrap_or_else(|| "lo".into());
    for _ in 0..iters {
        if let Some((r, t)) = read_iface_packets(&vpn) {
            sum = sum.wrapping_add(r ^ t);
        }
        if let Some((i, r)) = read_tcp_counters() {
            sum = sum.wrapping_add(i ^ r);
        }
    }
    let dt = t0.elapsed();
    println!(
        "{iters} iters: {:.2} ms ({:.1} us/iter) [iface={vpn}, checksum={sum}]",
        dt.as_secs_f64() * 1000.0,
        dt.as_secs_f64() / (iters as f64) * 1e6
    );
    0
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let cfg = load_config();
    let settings = EffectiveSettings::from(&cli, &cfg);

    let code = match cli.command.clone() {
        None => cmd_watch(&settings, &cfg, WatchArgs::default()),
        Some(Commands::Watch(args)) => cmd_watch(&settings, &cfg, args),
        Some(Commands::Check) => cmd_check(&settings),
        Some(Commands::Login(args)) => cmd_login(&settings, args),
        Some(Commands::Browse(args)) => cmd_browse(&settings, args),
        Some(Commands::Logout(args)) => cmd_logout(&settings, args),
        Some(Commands::Test(args)) => cmd_test(&settings, args),
        Some(Commands::Pause(args)) => cmd_pause(args),
        Some(Commands::Resume) => cmd_resume(),
        Some(Commands::Replay(args)) => cmd_replay(&settings, args),
        Some(Commands::List) => cmd_list(),
        Some(Commands::Show { ssid }) => cmd_show(&ssid),
        Some(Commands::Forget { ssid }) => cmd_forget(&ssid),
        Some(Commands::Config) => cmd_config(&settings, &cfg),
        Some(Commands::Uninstall(args)) => cmd_uninstall(args),
        Some(Commands::BenchProc { iters }) => cmd_bench_proc(iters),
    };
    ExitCode::from(code as u8)
}
