//! Wi-Fi detection & DHCP config via NetworkManager D-Bus, SO_BINDTODEVICE DNS/HTTP probing,
//! zero-packet /proc packet-stall monitoring, and direct tailscaled.sock IPN event watching.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use zbus::blocking::{Connection, MessageIterator, Proxy};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
use zbus::MatchRule;

pub const DEFAULT_CHECK_URL: &str = "http://connectivitycheck.gstatic.com/generate_204";

pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_AAAA: u16 = 28;
const DNS_CLASS_IN: u16 = 1;

const NM_DEST: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const NM_DEVICE_TYPE_WIFI: u32 = 2;
const NM_DEVICE_STATE_ACTIVATED: u32 = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiInfo {
    pub iface: String,
    pub device_path: String,
    pub connection: String,
    pub ssid: String,
    pub security: String,
}

impl WifiInfo {
    pub fn is_open(&self) -> bool {
        matches!(self.security.as_str(), "" | "none" | "open" | "owe")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DhcpConfig {
    pub dns_servers: Vec<String>,
    pub search_domains: Vec<String>,
    pub gateway: String,
    pub dhcp_server: String,
    pub captive_portal_uri: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectivityStatus {
    Online,
    Portal,
    Offline,
}

impl ConnectivityStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Online => "ONLINE",
            Self::Portal => "PORTAL",
            Self::Offline => "OFFLINE",
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct CheckResult {
    pub status: ConnectivityStatus,
    pub iface: String,
    pub ssid: String,
    pub dns_server: String,
    pub resolved_ip: String,
    pub http_code: Option<u16>,
    pub location: Option<String>,
    pub detail: String,
}

#[derive(Default)]
pub struct WakeSignal {
    state: Mutex<bool>,
    cvar: Condvar,
}

impl WakeSignal {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn notify(&self) {
        let mut guard = self.state.lock().unwrap();
        *guard = true;
        self.cvar.notify_all();
    }

    pub fn clear(&self) {
        let mut guard = self.state.lock().unwrap();
        *guard = false;
    }

    pub fn wait(&self, timeout: Option<Duration>) {
        let mut guard = self.state.lock().unwrap();
        if *guard {
            *guard = false;
            return;
        }
        match timeout {
            Some(dur) => {
                let (mut g, _) = self.cvar.wait_timeout(guard, dur).unwrap();
                *g = false;
            }
            None => {
                while !*guard {
                    guard = self.cvar.wait(guard).unwrap();
                }
                *guard = false;
            }
        }
    }
}

/// Bind any socket directly to a Linux network interface via SO_BINDTODEVICE
/// (bypasses Tailscale routing table 52 and exit nodes without root on Linux 5.7+).
pub fn bind_to_device(fd: i32, iface: &str) -> std::io::Result<()> {
    let mut name = iface.as_bytes().to_vec();
    name.push(0);
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr() as *const libc::c_void,
            name.len() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Open a TCP connection bound directly to `iface` via SO_BINDTODEVICE before connect().
pub fn connect_tcp_via_iface(
    addr: SocketAddr,
    iface: Option<&str>,
    timeout: Duration,
) -> std::io::Result<TcpStream> {
    let domain = match addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    let fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }

    // Wrap immediately in a guard so fd is always closed on error
    struct FdGuard(i32);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }
    let mut guard = FdGuard(fd);

    if let Some(ifname) = iface {
        if !ifname.is_empty() {
            bind_to_device(guard.0, ifname)?;
        }
    }

    let connect_res = match addr {
        SocketAddr::V4(v4) => {
            let sa = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                libc::connect(
                    guard.0,
                    &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sa = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                libc::connect(
                    guard.0,
                    &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };

    if connect_res != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(err);
        }
        let mut pfd = libc::pollfd {
            fd: guard.0,
            events: libc::POLLOUT,
            revents: 0,
        };
        let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        let pr = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if pr == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "TCP connect timed out",
            ));
        }
        if pr < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut so_err: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let gr = unsafe {
            libc::getsockopt(
                guard.0,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut so_err as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if gr != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if so_err != 0 {
            return Err(std::io::Error::from_raw_os_error(so_err));
        }
    }

    // Clear O_NONBLOCK for normal blocking TcpStream I/O with read/write timeouts
    let flags = unsafe { libc::fcntl(guard.0, libc::F_GETFL) };
    if flags >= 0 {
        unsafe {
            libc::fcntl(guard.0, libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }
    }

    use std::os::fd::FromRawFd;
    let raw = guard.0;
    guard.0 = -1;
    let stream = unsafe { TcpStream::from_raw_fd(raw) };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    Ok(stream)
}

/// Detect the currently connected Wi-Fi device via NetworkManager D-Bus (zero subprocesses).
pub fn detect_wifi(iface_override: Option<&str>) -> Option<WifiInfo> {
    let conn = Connection::system().ok()?;
    let nm = Proxy::new(&conn, NM_DEST, NM_PATH, NM_DEST).ok()?;
    let devices: Vec<OwnedObjectPath> = nm.get_property("Devices").ok()?;

    for dev_path in devices {
        let dev = Proxy::new(
            &conn,
            NM_DEST,
            dev_path.as_str(),
            "org.freedesktop.NetworkManager.Device",
        )
        .ok()?;
        let iface: String = dev.get_property("Interface").ok()?;
        let dev_type: u32 = dev.get_property("DeviceType").ok()?;
        let state: u32 = dev.get_property("State").ok()?;

        if state != NM_DEVICE_STATE_ACTIVATED {
            continue;
        }
        if let Some(want) = iface_override {
            if iface != want {
                continue;
            }
        } else if dev_type != NM_DEVICE_TYPE_WIFI {
            continue;
        }

        let mut connection_name = String::new();
        if let Ok(ac_path) = dev.get_property::<OwnedObjectPath>("ActiveConnection") {
            if ac_path.as_str() != "/" {
                if let Ok(ac) = Proxy::new(
                    &conn,
                    NM_DEST,
                    ac_path.as_str(),
                    "org.freedesktop.NetworkManager.Connection.Active",
                ) {
                    if let Ok(id) = ac.get_property::<String>("Id") {
                        connection_name = id;
                    }
                }
            }
        }

        let mut ssid = connection_name.clone();
        let mut security = String::new();
        if let Ok(wifi_proxy) = Proxy::new(
            &conn,
            NM_DEST,
            dev_path.as_str(),
            "org.freedesktop.NetworkManager.Device.Wireless",
        ) {
            if let Ok(ap_path) = wifi_proxy.get_property::<OwnedObjectPath>("ActiveAccessPoint") {
                if ap_path.as_str() != "/" {
                    if let Ok(ap) = Proxy::new(
                        &conn,
                        NM_DEST,
                        ap_path.as_str(),
                        "org.freedesktop.NetworkManager.AccessPoint",
                    ) {
                        if let Ok(raw_ssid) = ap.get_property::<Vec<u8>>("Ssid") {
                            let s = String::from_utf8_lossy(&raw_ssid).into_owned();
                            if !s.is_empty() {
                                ssid = s;
                            }
                        }
                        let flags: u32 = ap.get_property("Flags").unwrap_or(0);
                        let wpa: u32 = ap.get_property("WpaFlags").unwrap_or(0);
                        let rsn: u32 = ap.get_property("RsnFlags").unwrap_or(0);
                        security = classify_ap_security(flags, wpa, rsn).to_string();
                    }
                }
            }
        }

        return Some(WifiInfo {
            iface,
            device_path: dev_path.to_string(),
            connection: connection_name,
            ssid,
            security,
        });
    }
    None
}

fn classify_ap_security(flags: u32, wpa_flags: u32, rsn_flags: u32) -> &'static str {
    let combined = wpa_flags | rsn_flags;
    if flags == 0 && combined == 0 {
        "open"
    } else if (combined & 0x200) != 0 {
        "wpa-eap"
    } else if combined != 0 {
        "wpa-psk"
    } else {
        "wep"
    }
}

fn value_to_string(v: &OwnedValue) -> Option<String> {
    let inner: &Value = v;
    match inner {
        Value::Str(s) => Some(s.as_str().to_string()),
        _ => None,
    }
}

/// Extract raw DHCP4/DHCP6 options (and IP4Config fallback) directly via NetworkManager D-Bus.
pub fn get_dhcp_config(wifi: &WifiInfo) -> DhcpConfig {
    let mut cfg = DhcpConfig::default();
    if wifi.device_path.is_empty() {
        return cfg;
    }
    let Ok(conn) = Connection::system() else {
        return cfg;
    };
    let Ok(dev) = Proxy::new(
        &conn,
        NM_DEST,
        wifi.device_path.as_str(),
        "org.freedesktop.NetworkManager.Device",
    ) else {
        return cfg;
    };

    // 1. Raw DHCP4 options
    if let Ok(dhcp4_path) = dev.get_property::<OwnedObjectPath>("Dhcp4Config") {
        if dhcp4_path.as_str() != "/" {
            if let Ok(dhcp4) = Proxy::new(
                &conn,
                NM_DEST,
                dhcp4_path.as_str(),
                "org.freedesktop.NetworkManager.DHCP4Config",
            ) {
                if let Ok(opts) = dhcp4.get_property::<HashMap<String, OwnedValue>>("Options") {
                    parse_dhcp_options(&opts, &mut cfg);
                }
            }
        }
    }

    // 2. Raw DHCP6 options
    if let Ok(dhcp6_path) = dev.get_property::<OwnedObjectPath>("Dhcp6Config") {
        if dhcp6_path.as_str() != "/" {
            if let Ok(dhcp6) = Proxy::new(
                &conn,
                NM_DEST,
                dhcp6_path.as_str(),
                "org.freedesktop.NetworkManager.DHCP6Config",
            ) {
                if let Ok(opts) = dhcp6.get_property::<HashMap<String, OwnedValue>>("Options") {
                    parse_dhcp_options(&opts, &mut cfg);
                }
            }
        }
    }

    // 3. Fallback to Ip4Config if DHCP didn't provide DNS/gateway/domains
    if cfg.dns_servers.is_empty() || cfg.gateway.is_empty() || cfg.search_domains.is_empty() {
        if let Ok(ip4_path) = dev.get_property::<OwnedObjectPath>("Ip4Config") {
            if ip4_path.as_str() != "/" {
                if let Ok(ip4) = Proxy::new(
                    &conn,
                    NM_DEST,
                    ip4_path.as_str(),
                    "org.freedesktop.NetworkManager.IP4Config",
                ) {
                    if cfg.dns_servers.is_empty() {
                        if let Ok(ns_data) =
                            ip4.get_property::<Vec<HashMap<String, OwnedValue>>>("NameserverData")
                        {
                            for entry in ns_data {
                                if let Some(addr) = entry.get("address").and_then(value_to_string) {
                                    if addr.parse::<IpAddr>().is_ok()
                                        && !cfg.dns_servers.contains(&addr)
                                    {
                                        cfg.dns_servers.push(addr);
                                    }
                                }
                            }
                        }
                    }
                    if cfg.gateway.is_empty() {
                        if let Ok(gw) = ip4.get_property::<String>("Gateway") {
                            if !gw.is_empty() && gw != "--" {
                                cfg.gateway = gw;
                            }
                        }
                    }
                    if cfg.search_domains.is_empty() {
                        if let Ok(domains) = ip4.get_property::<Vec<String>>("Domains") {
                            for d in domains {
                                let d = d.trim().trim_matches('.').to_string();
                                if !d.is_empty() && !cfg.search_domains.contains(&d) {
                                    cfg.search_domains.push(d);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    cfg
}

fn parse_dhcp_options(opts: &HashMap<String, OwnedValue>, cfg: &mut DhcpConfig) {
    for (k, v) in opts {
        let Some(val) = value_to_string(v) else {
            continue;
        };
        let val = val.trim();
        if val.is_empty() {
            continue;
        }
        match k.to_ascii_lowercase().as_str() {
            "domain_name_servers" | "dhcp6_name_servers" => {
                for tok in val.split(|c: char| c.is_whitespace() || c == ',') {
                    let tok = tok.trim();
                    if tok.parse::<IpAddr>().is_ok() && !cfg.dns_servers.iter().any(|s| s == tok) {
                        cfg.dns_servers.push(tok.to_string());
                    }
                }
            }
            "domain_name" | "domain_search" | "dhcp6_domain_search" => {
                for dom in val.split(|c: char| c.is_whitespace() || c == ',') {
                    let dom = dom.trim().trim_matches('.');
                    if !dom.is_empty() && !cfg.search_domains.iter().any(|s| s == dom) {
                        cfg.search_domains.push(dom.to_string());
                    }
                }
            }
            "routers" if cfg.gateway.is_empty() => {
                if let Some(first) = val.split_whitespace().next() {
                    cfg.gateway = first.to_string();
                }
            }
            "dhcp_server_identifier" if cfg.dhcp_server.is_empty() => {
                if let Some(first) = val.split_whitespace().next() {
                    cfg.dhcp_server = first.to_string();
                }
            }
            "captive_portal" | "dhcp_captive_portal" if cfg.captive_portal_uri.is_empty() => {
                cfg.captive_portal_uri = val.to_string();
            }
            _ => {}
        }
    }
}

fn encode_dns_name(hostname: &str) -> Result<Vec<u8>, String> {
    let host = hostname.trim_matches('.');
    let mut out = Vec::with_capacity(host.len() + 2);
    for label in host.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(format!("Invalid DNS label: {label:?}"));
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    Ok(out)
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Result<usize, String> {
    let mut seen = 0usize;
    while offset < packet.len() {
        let b = packet[offset];
        if b == 0 {
            return Ok(offset + 1);
        }
        if (b & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                return Err("Truncated DNS pointer".into());
            }
            return Ok(offset + 2);
        }
        offset += 1 + (b as usize);
        seen += 1;
        if seen > 128 {
            return Err("DNS name loop detected".into());
        }
    }
    Err("Truncated DNS name".into())
}

pub fn dns_query_via_iface(
    hostname: &str,
    dns_server: &str,
    iface: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<Vec<IpAddr>, String> {
    let mut tx_bytes = [0u8; 2];
    getrandom::getrandom(&mut tx_bytes).map_err(|e| e.to_string())?;
    let txid = u16::from_be_bytes(tx_bytes);

    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&txid.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&encode_dns_name(hostname)?);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());

    let server_ip: IpAddr = dns_server
        .parse()
        .map_err(|e| format!("Invalid DNS IP: {e}"))?;
    let bind_addr: SocketAddr = match server_ip {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };

    let sock = UdpSocket::bind(bind_addr).map_err(|e| e.to_string())?;
    if !iface.is_empty() {
        bind_to_device(sock.as_raw_fd(), iface).map_err(|e| format!("SO_BINDTODEVICE: {e}"))?;
    }
    sock.set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    sock.send_to(&packet, SocketAddr::new(server_ip, 53))
        .map_err(|e| format!("DNS send failed: {e}"))?;

    let mut resp = [0u8; 4096];
    let (n, _) = sock
        .recv_from(&mut resp)
        .map_err(|e| format!("DNS recv failed: {e}"))?;
    let resp = &resp[..n];
    if resp.len() < 12 {
        return Err("DNS response too short".into());
    }

    let r_txid = u16::from_be_bytes([resp[0], resp[1]]);
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);

    if r_txid != txid {
        return Err("DNS transaction ID mismatch".into());
    }
    if (flags & 0x8000) == 0 {
        return Err("Not a DNS response".into());
    }
    let rcode = flags & 0x0F;
    if rcode != 0 {
        return Err(format!("DNS RCODE {rcode} from {dns_server}"));
    }

    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(resp, offset)?;
        offset += 4;
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        offset = skip_dns_name(resp, offset)?;
        if offset + 10 > resp.len() {
            return Err("Truncated DNS answer".into());
        }
        let rtype = u16::from_be_bytes([resp[offset], resp[offset + 1]]);
        let rclass = u16::from_be_bytes([resp[offset + 2], resp[offset + 3]]);
        let rdlen = u16::from_be_bytes([resp[offset + 8], resp[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlen > resp.len() {
            return Err("Truncated DNS rdata".into());
        }
        let rdata = &resp[offset..offset + rdlen];
        offset += rdlen;

        if rclass == DNS_CLASS_IN && rtype == DNS_TYPE_A && rdlen == 4 {
            ips.push(IpAddr::V4(Ipv4Addr::new(
                rdata[0], rdata[1], rdata[2], rdata[3],
            )));
        } else if rclass == DNS_CLASS_IN && rtype == DNS_TYPE_AAAA && rdlen == 16 {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(rdata);
            ips.push(IpAddr::V6(Ipv6Addr::from(arr)));
        }
    }

    Ok(ips)
}

/// Return true if `iface` has at least one global (non-link-local) IPv6 address.
fn iface_has_global_ipv6(iface: &str) -> bool {
    let Ok(content) = fs::read_to_string("/proc/net/if_inet6") else {
        return false;
    };
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 6 && parts[5] == iface && parts[3] == "00" {
            return true;
        }
    }
    false
}

pub fn resolve_via_wifi(
    hostname: &str,
    iface: &str,
    dns_servers: &[String],
    timeout: Duration,
    search_domains: &[String],
) -> Result<(Vec<IpAddr>, String), String> {
    if let Ok(ip) = hostname.parse::<IpAddr>() {
        return Ok((vec![ip], "literal".into()));
    }

    let mut candidates = vec![hostname.to_string()];
    if !hostname.contains('.') {
        for dom in search_domains {
            candidates.push(format!("{hostname}.{dom}"));
        }
    }

    // Try IPv4 A records across ALL DNS servers with fast retries first — on IPv4-only
    // public Wi-Fi, falling back to AAAA after a single dropped UDP packet returns
    // unreachable IPv6 addresses and causes ERR_SOCKS_CONNECTION_FAILED.
    let qtypes: &[u16] = if !iface.is_empty() && !iface_has_global_ipv6(iface) {
        &[DNS_TYPE_A]
    } else {
        &[DNS_TYPE_A, DNS_TYPE_AAAA]
    };

    let per_try = timeout.min(Duration::from_millis(1800));
    let mut last_err = String::from("no DNS servers");
    for &qtype in qtypes {
        for _attempt in 0..2 {
            for cand in &candidates {
                for dns_srv in dns_servers {
                    match dns_query_via_iface(cand, dns_srv, iface, qtype, per_try) {
                        Ok(ips) if !ips.is_empty() => return Ok((ips, dns_srv.clone())),
                        Ok(_) => {}
                        Err(e) => last_err = e,
                    }
                }
            }
        }
    }
    Err(format!(
        "Wi-Fi DNS lookup failed for {hostname}: {last_err}"
    ))
}

fn is_hijacked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

pub fn split_http_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("Only http:// URLs are supported for probing: {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if authority.starts_with('[') {
        if let Some(end) = authority.find(']') {
            let h = &authority[1..end];
            let p = authority[end + 1..]
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(80);
            (h.to_string(), p)
        } else {
            return Err(format!("Invalid IPv6 host in URL: {url}"));
        }
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str.parse::<u16>().unwrap_or(80);
        (h.to_string(), p)
    } else {
        (authority.to_string(), 80)
    };
    if host.is_empty() {
        return Err(format!("Missing host in URL: {url}"));
    }
    Ok((host, port, path.to_string()))
}

fn http_probe_via_iface(
    url: &str,
    target_ip: IpAddr,
    iface: &str,
    timeout: Duration,
) -> Result<(u16, String, Option<String>, Vec<u8>), String> {
    let (host, port, path) = split_http_url(url)?;
    let host_header = if port == 80 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36\r\n\
         Accept: text/html,application/xhtml+xml,*/*\r\n\
         Connection: close\r\n\r\n"
    );

    let mut stream = connect_tcp_via_iface(SocketAddr::new(target_ip, port), Some(iface), timeout)
        .map_err(|e| format!("TCP connect failed: {e}"))?;
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("HTTP send failed: {e}"))?;

    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    while raw.len() < 16384 {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() >= 4096 && raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    let (header_bytes, body_bytes) =
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            (&raw[..pos], &raw[pos + 4..])
        } else {
            (raw.as_slice(), &[][..])
        };

    let header_str = String::from_utf8_lossy(header_bytes);
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    if !status_line.starts_with("HTTP/") {
        return Err(format!("Malformed HTTP response: {status_line:?}"));
    }
    let mut parts = status_line.splitn(3, ' ');
    let _ver = parts.next();
    let code: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("Invalid HTTP status code: {status_line:?}"))?;
    let reason = parts.next().unwrap_or("").to_string();

    let mut location = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("location") {
                location = Some(v.trim().to_string());
                break;
            }
        }
    }

    let body_prefix = body_bytes[..body_bytes.len().min(1024)].to_vec();
    Ok((code, reason, location, body_prefix))
}

/// Probe candidate captive-portal logout URLs over Wi-Fi (returns the first HTTP 200 URL).
pub fn find_logout_url(wifi: &WifiInfo, saved_portal_url: Option<&str>) -> Option<String> {
    let dhcp = get_dhcp_config(wifi);
    let mut hosts: Vec<String> = Vec::new();

    if let Some(u) = saved_portal_url {
        if let Ok((h, p, _)) = split_http_url(u) {
            let hp = if p == 80 { h } else { format!("{h}:{p}") };
            if !hosts.contains(&hp) {
                hosts.push(hp);
            }
        }
    }
    if !dhcp.dhcp_server.is_empty() && !hosts.contains(&dhcp.dhcp_server) {
        hosts.push(dhcp.dhcp_server.clone());
    }
    if !dhcp.gateway.is_empty() && !hosts.contains(&dhcp.gateway) {
        hosts.push(dhcp.gateway.clone());
    }

    let timeout = Duration::from_secs(2);
    for host_port in hosts {
        let host = host_port.split(':').next().unwrap_or(&host_port);
        let Ok((ips, _)) = resolve_via_wifi(
            host,
            &wifi.iface,
            &dhcp.dns_servers,
            timeout,
            &dhcp.search_domains,
        ) else {
            continue;
        };
        let target_ip = ips[0];
        for path in ["/logout.html", "/logout"] {
            let url = format!("http://{host_port}{path}");
            if let Ok((200, _, _, body)) =
                http_probe_via_iface(&url, target_ip, &wifi.iface, timeout)
            {
                let low = String::from_utf8_lossy(&body).to_ascii_lowercase();
                if low.contains("logout") || low.contains("logoff") || low.contains("disconnect") {
                    return Some(url);
                }
            }
        }
    }
    None
}

fn extract_html_redirect(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let lower = text.to_ascii_lowercase();
    for needle in ["url=", "window.location=", "window.location.href="] {
        if let Some(pos) = lower.find(needle) {
            let after = text[pos + needle.len()..].trim_start();
            let after = after.trim_start_matches(['\'', '"']);
            if after.starts_with("http://") || after.starts_with("https://") {
                let end = after
                    .find(['\'', '"', '>', ';', ' ', '\r', '\n'])
                    .unwrap_or(after.len());
                if end > 8 {
                    return Some(after[..end].to_string());
                }
            }
        }
    }
    None
}

pub fn check_connectivity(
    wifi: &WifiInfo,
    check_url: &str,
    timeout: Duration,
    dns_override: Option<&[String]>,
) -> CheckResult {
    let owned_dns;
    let dns_servers: &[String] = match dns_override {
        Some(list) if !list.is_empty() => list,
        _ => {
            owned_dns = get_dhcp_config(wifi).dns_servers;
            &owned_dns
        }
    };

    if dns_servers.is_empty() {
        return CheckResult {
            status: ConnectivityStatus::Offline,
            iface: wifi.iface.clone(),
            ssid: wifi.ssid.clone(),
            dns_server: String::new(),
            resolved_ip: String::new(),
            http_code: None,
            location: None,
            detail: "No DHCP DNS servers on Wi-Fi interface".into(),
        };
    }

    let (host, _, _) = match split_http_url(check_url) {
        Ok(v) => v,
        Err(e) => {
            return CheckResult {
                status: ConnectivityStatus::Offline,
                iface: wifi.iface.clone(),
                ssid: wifi.ssid.clone(),
                dns_server: String::new(),
                resolved_ip: String::new(),
                http_code: None,
                location: None,
                detail: e,
            };
        }
    };

    let (ips, used_dns) = match resolve_via_wifi(&host, &wifi.iface, dns_servers, timeout, &[]) {
        Ok(res) => res,
        Err(e) => {
            return CheckResult {
                status: ConnectivityStatus::Offline,
                iface: wifi.iface.clone(),
                ssid: wifi.ssid.clone(),
                dns_server: String::new(),
                resolved_ip: String::new(),
                http_code: None,
                location: None,
                detail: e,
            };
        }
    };

    let target_ip = ips[0];
    if is_hijacked_ip(target_ip) {
        return CheckResult {
            status: ConnectivityStatus::Portal,
            iface: wifi.iface.clone(),
            ssid: wifi.ssid.clone(),
            dns_server: used_dns,
            resolved_ip: target_ip.to_string(),
            http_code: None,
            location: None,
            detail: format!("DNS hijacked {host} -> {target_ip} (captive portal)"),
        };
    }

    let (code, reason, mut location, body) =
        match http_probe_via_iface(check_url, target_ip, &wifi.iface, timeout) {
            Ok(v) => v,
            Err(e) => {
                return CheckResult {
                    status: ConnectivityStatus::Offline,
                    iface: wifi.iface.clone(),
                    ssid: wifi.ssid.clone(),
                    dns_server: used_dns,
                    resolved_ip: target_ip.to_string(),
                    http_code: None,
                    location: None,
                    detail: format!("HTTP error: {e}"),
                };
            }
        };

    let online = if check_url.trim_end_matches('/').ends_with("generate_204") {
        code == 204
    } else if host.contains("networkcheck.kde.org") {
        code == 200 && body.trim_ascii() == b"OK"
    } else {
        code == 204
    };

    if online {
        return CheckResult {
            status: ConnectivityStatus::Online,
            iface: wifi.iface.clone(),
            ssid: wifi.ssid.clone(),
            dns_server: used_dns,
            resolved_ip: target_ip.to_string(),
            http_code: Some(code),
            location: None,
            detail: format!("HTTP {code} {reason}"),
        };
    }

    if matches!(code, 200 | 301 | 302 | 303 | 307 | 308 | 511) {
        if location.is_none() && !body.is_empty() {
            location = extract_html_redirect(&body);
        }
        let extra = location
            .as_deref()
            .map(|l| format!(" -> {l}"))
            .unwrap_or_default();
        return CheckResult {
            status: ConnectivityStatus::Portal,
            iface: wifi.iface.clone(),
            ssid: wifi.ssid.clone(),
            dns_server: used_dns,
            resolved_ip: target_ip.to_string(),
            http_code: Some(code),
            location,
            detail: format!("Captive portal intercepted (HTTP {code} {reason}{extra})"),
        };
    }

    CheckResult {
        status: ConnectivityStatus::Offline,
        iface: wifi.iface.clone(),
        ssid: wifi.ssid.clone(),
        dns_server: used_dns,
        resolved_ip: target_ip.to_string(),
        http_code: Some(code),
        location,
        detail: format!("Unexpected HTTP {code} {reason}"),
    }
}

/// Auto-detect an active VPN/tunnel interface from /proc/net/dev (or use explicit override).
pub fn detect_vpn_iface(override_iface: Option<&str>) -> Option<String> {
    if let Some(explicit) = override_iface.filter(|s| !s.trim().is_empty()) {
        return Some(explicit.to_string());
    }
    let content = fs::read_to_string("/proc/net/dev").ok()?;
    let mut ifaces: Vec<String> = Vec::new();
    for line in content.lines().skip(2) {
        if let Some((name, _)) = line.split_once(':') {
            let name = name.trim();
            if !name.is_empty() && name != "lo" {
                ifaces.push(name.to_string());
            }
        }
    }

    // Priority order for common Linux VPN tunnel interface names
    const PREFIXES: &[&str] = &[
        "tailscale",
        "wg",
        "mullvad",
        "proton",
        "nordlynx",
        "tun",
        "utun",
        "ppp",
    ];
    for prefix in PREFIXES {
        for iface in &ifaces {
            if iface.starts_with(prefix) && iface_is_up(iface) {
                return Some(iface.clone());
            }
        }
    }
    None
}

fn iface_is_up(iface: &str) -> bool {
    // Check IFF_UP (0x1) via sysfs flags; TUN/WireGuard often reports operstate "unknown" even when UP
    let path = format!("/sys/class/net/{iface}/flags");
    if let Ok(raw) = fs::read_to_string(path) {
        let trimmed = raw.trim().trim_start_matches("0x");
        if let Ok(flags) = u32::from_str_radix(trimmed, 16) {
            return (flags & 0x1) != 0;
        }
    }
    true
}

/// Read (rx_packets, tx_packets) for `iface` from /proc/net/dev (zero subprocesses, zero packets).
pub fn read_iface_packets(iface: &str) -> Option<(u64, u64)> {
    let content = fs::read_to_string("/proc/net/dev").ok()?;
    for line in content.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed
            .strip_prefix(iface)
            .and_then(|s| s.strip_prefix(':'))
        {
            let mut fields = rest.split_whitespace();
            let _rx_bytes = fields.next()?;
            let rx_pkts = fields.next()?.parse::<u64>().ok()?;
            // Skip 6 RX fields + tx_bytes
            for _ in 0..7 {
                fields.next()?;
            }
            let tx_pkts = fields.next()?.parse::<u64>().ok()?;
            return Some((rx_pkts, tx_pkts));
        }
    }
    None
}

/// Read (InSegs, RetransSegs) from /proc/net/snmp (zero subprocesses, zero packets).
pub fn read_tcp_counters() -> Option<(u64, u64)> {
    let content = fs::read_to_string("/proc/net/snmp").ok()?;
    let mut tcp_lines = content.lines().filter(|l| l.starts_with("Tcp:"));
    let header_line = tcp_lines.next()?;
    let value_line = tcp_lines.next()?;

    let mut in_segs = None;
    let mut retrans_segs = None;
    for (h, v) in header_line
        .split_whitespace()
        .skip(1)
        .zip(value_line.split_whitespace().skip(1))
    {
        if h == "InSegs" {
            in_segs = v.parse::<u64>().ok();
        } else if h == "RetransSegs" {
            retrans_segs = v.parse::<u64>().ok();
        }
    }
    Some((in_segs?, retrans_segs?))
}

/// Direct D-Bus watcher for NetworkManager state/device/property changes (replaces `nmcli monitor`).
pub struct NetworkMonitor {
    stop: Arc<AtomicBool>,
}

impl NetworkMonitor {
    pub fn start(wake: Arc<WakeSignal>, network_changed: Arc<AtomicBool>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        thread::Builder::new()
            .name("nm-dbus-monitor".into())
            .spawn(move || {
                let Ok(conn) = Connection::system() else {
                    return;
                };
                let rule = match MatchRule::builder()
                    .msg_type(zbus::message::Type::Signal)
                    .sender(NM_DEST)
                    .map(|b| b.build())
                {
                    Ok(r) => r,
                    Err(_) => return,
                };
                let Ok(iter) = MessageIterator::for_match_rule(rule, &conn, Some(64)) else {
                    return;
                };
                for msg in iter {
                    if stop_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok(msg) = msg else { continue };
                    let hdr = msg.header();
                    let member = hdr.member().map(|m| m.as_str()).unwrap_or("");
                    if matches!(
                        member,
                        "StateChanged" | "DeviceAdded" | "DeviceRemoved" | "PropertiesChanged"
                    ) {
                        let path = hdr.path().map(|p| p.as_str()).unwrap_or("");
                        if path == NM_PATH
                            || path.starts_with("/org/freedesktop/NetworkManager/Devices/")
                            || path.starts_with("/org/freedesktop/NetworkManager/ActiveConnection/")
                        {
                            network_changed.store(true, Ordering::SeqCst);
                            wake.notify();
                        }
                    }
                }
            })
            .ok();
        Self { stop }
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Zero-packet, low-CPU unanswered-traffic detector reading /proc/net/dev & /proc/net/snmp.
pub struct PacketStallMonitor {
    stop: Arc<AtomicBool>,
    state: Arc<Mutex<StallState>>,
}

struct StallState {
    paused: bool,
    reset_requested: bool,
    last_reason: String,
    last_trigger: Option<Instant>,
}

impl PacketStallMonitor {
    pub fn start(
        wake: Arc<WakeSignal>,
        vpn_iface_override: Option<String>,
        stall_seconds: u32,
        min_unanswered_pkts: u64,
        min_trigger_gap: Duration,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(StallState {
            paused: false,
            reset_requested: false,
            last_reason: String::new(),
            last_trigger: None,
        }));

        let stop_bg = stop.clone();
        let state_bg = state.clone();
        let stall_target = stall_seconds.max(1);
        let min_pkts = min_unanswered_pkts.max(1);

        thread::Builder::new()
            .name("packet-stall-monitor".into())
            .spawn(move || {
                let mut active_vpn = detect_vpn_iface(vpn_iface_override.as_deref());
                let mut prev_vpn = active_vpn.as_deref().and_then(read_iface_packets);
                let mut prev_tcp = read_tcp_counters();
                let mut vpn_stall_secs: u32 = 0;
                let mut vpn_unanswered_tx: u64 = 0;
                let mut tcp_stall_secs: u32 = 0;
                let mut tcp_retrans: u64 = 0;
                let mut tick: u32 = 0;

                while !stop_bg.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_secs(1));
                    if stop_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    tick = tick.wrapping_add(1);

                    // Re-scan active VPN interface every 15s (or when reset) if not explicitly pinned
                    if vpn_iface_override.is_none()
                        && (tick.is_multiple_of(15) || active_vpn.is_none())
                    {
                        let detected = detect_vpn_iface(None);
                        if detected != active_vpn {
                            active_vpn = detected;
                            prev_vpn = active_vpn.as_deref().and_then(read_iface_packets);
                            vpn_stall_secs = 0;
                            vpn_unanswered_tx = 0;
                        }
                    }

                    {
                        let mut st = state_bg.lock().unwrap();
                        if st.paused || st.reset_requested {
                            st.reset_requested = false;
                            vpn_stall_secs = 0;
                            vpn_unanswered_tx = 0;
                            tcp_stall_secs = 0;
                            tcp_retrans = 0;
                            active_vpn = detect_vpn_iface(vpn_iface_override.as_deref());
                            prev_vpn = active_vpn.as_deref().and_then(read_iface_packets);
                            prev_tcp = read_tcp_counters();
                            continue;
                        }
                    }

                    // Signal A: VPN tunnel TX packets with 0 RX replies (no LAN broadcast noise)
                    let cur_vpn = active_vpn.as_deref().and_then(read_iface_packets);
                    if let (Some((rx, tx)), Some((prx, ptx)), Some(ref vpn_name)) =
                        (cur_vpn, prev_vpn, &active_vpn)
                    {
                        let rx_delta = rx.saturating_sub(prx);
                        let tx_delta = tx.saturating_sub(ptx);
                        if rx_delta > 0 {
                            vpn_stall_secs = 0;
                            vpn_unanswered_tx = 0;
                        } else if tx_delta > 0 {
                            vpn_stall_secs += 1;
                            vpn_unanswered_tx += tx_delta;
                            if vpn_stall_secs >= stall_target && vpn_unanswered_tx >= min_pkts {
                                trigger_stall(
                                    &state_bg,
                                    &wake,
                                    min_trigger_gap,
                                    format!(
                                        "unanswered packets on {vpn_name} ({vpn_unanswered_tx} TX / 0 RX over {vpn_stall_secs}s)"
                                    ),
                                );
                                vpn_stall_secs = 0;
                                vpn_unanswered_tx = 0;
                            }
                        }
                    } else {
                        vpn_stall_secs = 0;
                        vpn_unanswered_tx = 0;
                    }
                    prev_vpn = cur_vpn;

                    // Signal B: TCP retransmissions with 0 incoming segments (works even without VPN)
                    let cur_tcp = read_tcp_counters();
                    if let (Some((in_s, ret_s)), Some((pin_s, pret_s))) = (cur_tcp, prev_tcp) {
                        let in_delta = in_s.saturating_sub(pin_s);
                        let ret_delta = ret_s.saturating_sub(pret_s);
                        if in_delta > 0 {
                            tcp_stall_secs = 0;
                            tcp_retrans = 0;
                        } else if ret_delta > 0 {
                            tcp_stall_secs += 1;
                            tcp_retrans += ret_delta;
                            if tcp_stall_secs >= stall_target && tcp_retrans >= min_pkts {
                                trigger_stall(
                                    &state_bg,
                                    &wake,
                                    min_trigger_gap,
                                    format!(
                                        "TCP retransmissions without replies ({tcp_retrans} retrans / 0 in over {tcp_stall_secs}s)"
                                    ),
                                );
                                tcp_stall_secs = 0;
                                tcp_retrans = 0;
                            }
                        }
                    } else {
                        tcp_stall_secs = 0;
                        tcp_retrans = 0;
                    }
                    prev_tcp = cur_tcp;
                }
            })
            .ok();

        Self { stop, state }
    }

    pub fn set_paused(&self, paused: bool) {
        let mut st = self.state.lock().unwrap();
        st.paused = paused;
        if !paused {
            st.reset_requested = true;
        }
    }

    pub fn reset(&self) {
        let mut st = self.state.lock().unwrap();
        st.reset_requested = true;
    }

    pub fn consume_reason(&self) -> String {
        let mut st = self.state.lock().unwrap();
        std::mem::take(&mut st.last_reason)
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn trigger_stall(state: &Mutex<StallState>, wake: &WakeSignal, min_gap: Duration, reason: String) {
    let now = Instant::now();
    let mut st = state.lock().unwrap();
    if let Some(prev) = st.last_trigger {
        if now.duration_since(prev) < min_gap {
            return;
        }
    }
    st.last_trigger = Some(now);
    st.last_reason = reason;
    drop(st);
    wake.notify();
}

/// Direct Unix-socket listener for /run/tailscale/tailscaled.sock IPN events (zero Go subprocess!).
pub struct TailscaleMonitor {
    stop: Arc<AtomicBool>,
    reason: Arc<Mutex<(String, Option<Instant>)>>,
}

impl TailscaleMonitor {
    pub fn start(wake: Arc<WakeSignal>, min_trigger_gap: Duration) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let reason = Arc::new(Mutex::new((String::new(), None)));

        let stop_bg = stop.clone();
        let reason_bg = reason.clone();

        thread::Builder::new()
            .name("tailscaled-ipn".into())
            .spawn(move || {
                while !stop_bg.load(Ordering::Relaxed) {
                    let Ok(mut stream) = UnixStream::connect("/run/tailscale/tailscaled.sock")
                    else {
                        thread::sleep(Duration::from_secs(10));
                        continue;
                    };
                    let req = b"GET /localapi/v0/watch-ipn-bus?mask=1 HTTP/1.1\r\nHost: local-tailscaled.sock\r\n\r\n";
                    if stream.write_all(req).is_err() {
                        thread::sleep(Duration::from_secs(5));
                        continue;
                    }
                    let mut reader = BufReader::new(stream);
                    // Skip HTTP headers
                    let mut line = String::new();
                    let mut headers_ok = false;
                    loop {
                        line.clear();
                        match reader.read_line(&mut line) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                if line == "\r\n" || line == "\n" {
                                    headers_ok = true;
                                    break;
                                }
                            }
                        }
                    }
                    if !headers_ok {
                        thread::sleep(Duration::from_secs(5));
                        continue;
                    }

                    // Read HTTP chunked JSON notifications
                    while !stop_bg.load(Ordering::Relaxed) {
                        line.clear();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            break;
                        }
                        let size_hex = line.trim().split(';').next().unwrap_or("");
                        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
                            continue;
                        };
                        if chunk_len == 0 {
                            break;
                        }
                        let mut chunk = vec![0u8; chunk_len];
                        if reader.read_exact(&mut chunk).is_err() {
                            break;
                        }
                        // Consume trailing CRLF after chunk
                        let mut crlf = [0u8; 2];
                        let _ = reader.read_exact(&mut crlf);

                        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&chunk) {
                            if let Some(health) = val.get("Health") {
                                let has_warn = health
                                    .get("Warnings")
                                    .and_then(|w| w.as_object())
                                    .map(|m| !m.is_empty())
                                    .unwrap_or(false)
                                    || health
                                        .as_array()
                                        .map(|a| !a.is_empty())
                                        .unwrap_or(false);
                                if has_warn {
                                    let keys = health
                                        .get("Warnings")
                                        .and_then(|w| w.as_object())
                                        .map(|m| {
                                            m.keys()
                                                .take(3)
                                                .cloned()
                                                .collect::<Vec<_>>()
                                                .join(", ")
                                        })
                                        .unwrap_or_else(|| "alert".into());
                                    let now = Instant::now();
                                    let mut guard = reason_bg.lock().unwrap();
                                    let ok = guard
                                        .1
                                        .map(|t| now.duration_since(t) >= min_trigger_gap)
                                        .unwrap_or(true);
                                    if ok {
                                        guard.0 = format!("Tailscale health warning ({keys})");
                                        guard.1 = Some(now);
                                        drop(guard);
                                        wake.notify();
                                    }
                                }
                            }
                        }
                    }

                    if !stop_bg.load(Ordering::Relaxed) {
                        thread::sleep(Duration::from_secs(5));
                    }
                }
            })
            .ok();

        Self { stop, reason }
    }

    pub fn consume_reason(&self) -> String {
        let mut guard = self.reason.lock().unwrap();
        std::mem::take(&mut guard.0)
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_dns_and_parses_urls() {
        let encoded = encode_dns_name("connectivitycheck.gstatic.com").unwrap();
        assert_eq!(encoded[0], 17);
        assert_eq!(*encoded.last().unwrap(), 0);

        let (h, p, path) = split_http_url("http://example.com:8080/portal?a=1").unwrap();
        assert_eq!(h, "example.com");
        assert_eq!(p, 8080);
        assert_eq!(path, "/portal?a=1");

        let body =
            b"<html><meta http-equiv=\"refresh\" content=\"0; url=http://10.0.0.1/login\"></html>";
        assert_eq!(
            extract_html_redirect(body).as_deref(),
            Some("http://10.0.0.1/login")
        );
    }

    #[test]
    fn reads_proc_counters() {
        assert!(read_tcp_counters().is_some());
        assert!(read_iface_packets("lo").is_some());
    }
}
