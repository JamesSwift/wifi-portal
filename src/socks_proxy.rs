//! Local RFC 1928 SOCKS5 proxy binding upstream DNS + TCP directly to the Wi-Fi interface.
//!
//! Includes a short-lived in-memory DNS cache (60s) and fast per-IP failover so lossy
//! cellular/ferry links and DNS-snooping walled gardens (like Cisco Meraki) stay reliable.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::network::{connect_tcp_via_iface, resolve_via_wifi};

const DNS_CACHE_TTL: Duration = Duration::from_secs(60);

type DnsCache = Arc<Mutex<HashMap<String, (Vec<IpAddr>, Instant)>>>;

pub struct WifiSocksProxy {
    pub port: u16,
    stop: Arc<AtomicBool>,
}

impl WifiSocksProxy {
    pub fn start(
        iface: Option<String>,
        dns_servers: Vec<String>,
        search_domains: Vec<String>,
        allow_loopback: bool,
        timeout: Duration,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let dns_cache: DnsCache = Arc::new(Mutex::new(HashMap::new()));

        thread::Builder::new()
            .name("wifi-socks5".into())
            .spawn(move || {
                while !stop_bg.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((client, _)) => {
                            let iface = iface.clone();
                            let dns = dns_servers.clone();
                            let domains = search_domains.clone();
                            let cache = dns_cache.clone();
                            thread::spawn(move || {
                                let _ = handle_client(
                                    client,
                                    iface.as_deref(),
                                    &dns,
                                    &domains,
                                    &cache,
                                    allow_loopback,
                                    timeout,
                                );
                            });
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => break,
                    }
                }
            })?;

        Ok(Self { port, stop })
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Drop for WifiSocksProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle_client(
    mut client: TcpStream,
    iface: Option<&str>,
    dns_servers: &[String],
    search_domains: &[String],
    dns_cache: &DnsCache,
    allow_loopback: bool,
    timeout: Duration,
) -> std::io::Result<()> {
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(timeout))?;
    client.set_write_timeout(Some(timeout))?;

    // 1. SOCKS5 Greeting
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr)?;
    if hdr[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    client.read_exact(&mut methods)?;
    if !methods.contains(&0) {
        let _ = client.write_all(&[5, 0xFF]);
        return Ok(());
    }
    client.write_all(&[5, 0])?;

    // 2. SOCKS5 Request
    let mut req = [0u8; 4];
    client.read_exact(&mut req)?;
    if req[0] != 5 || req[1] != 1 {
        let _ = client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]);
        return Ok(());
    }

    let host = match req[3] {
        1 => {
            let mut b = [0u8; 4];
            client.read_exact(&mut b)?;
            IpAddr::V4(Ipv4Addr::from(b)).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len)?;
            let mut b = vec![0u8; len[0] as usize];
            client.read_exact(&mut b)?;
            String::from_utf8_lossy(&b).into_owned()
        }
        4 => {
            let mut b = [0u8; 16];
            client.read_exact(&mut b)?;
            IpAddr::V6(Ipv6Addr::from(b)).to_string()
        }
        _ => {
            let _ = client.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]);
            return Ok(());
        }
    };

    let mut port_bytes = [0u8; 2];
    client.read_exact(&mut port_bytes)?;
    let port = u16::from_be_bytes(port_bytes);

    let upstream = match connect_upstream(
        &host,
        port,
        iface,
        dns_servers,
        search_domains,
        dns_cache,
        allow_loopback,
        timeout,
    ) {
        Ok(s) => s,
        Err(_) => {
            let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]);
            return Ok(());
        }
    };

    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;

    // 3. Bidirectional relay
    let _ = client.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(60)));

    let mut c_read = client.try_clone()?;
    let mut u_write = upstream.try_clone()?;
    let mut u_read = upstream;
    let mut c_write = client;

    let t = thread::spawn(move || {
        let _ = std::io::copy(&mut c_read, &mut u_write);
        let _ = u_write.shutdown(Shutdown::Write);
    });
    let _ = std::io::copy(&mut u_read, &mut c_write);
    let _ = c_write.shutdown(Shutdown::Write);
    let _ = t.join();
    Ok(())
}

fn resolve_cached(
    host: &str,
    iface: &str,
    dns_servers: &[String],
    search_domains: &[String],
    dns_cache: &DnsCache,
    timeout: Duration,
) -> Result<Vec<IpAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }

    let key = host.to_ascii_lowercase();
    {
        let cache = dns_cache.lock().unwrap();
        if let Some((ips, ts)) = cache.get(&key) {
            if ts.elapsed() < DNS_CACHE_TTL && !ips.is_empty() {
                return Ok(ips.clone());
            }
        }
    }

    let (ips, _) = resolve_via_wifi(
        host,
        iface,
        dns_servers,
        timeout.min(Duration::from_secs(4)),
        search_domains,
    )?;
    dns_cache
        .lock()
        .unwrap()
        .insert(key, (ips.clone(), Instant::now()));
    Ok(ips)
}

#[allow(clippy::too_many_arguments)]
fn connect_upstream(
    host: &str,
    port: u16,
    iface: Option<&str>,
    dns_servers: &[String],
    search_domains: &[String],
    dns_cache: &DnsCache,
    allow_loopback: bool,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let is_loopback = matches!(host, "localhost" | "127.0.0.1" | "::1");
    if is_loopback && allow_loopback {
        let ip: IpAddr = if host == "::1" {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        return connect_tcp_via_iface(SocketAddr::new(ip, port), None, timeout)
            .map_err(|e| e.to_string());
    }

    let Some(ifname) = iface.filter(|s| !s.is_empty()) else {
        return TcpStream::connect((host, port)).map_err(|e| e.to_string());
    };

    let ips = resolve_cached(
        host,
        ifname,
        dns_servers,
        search_domains,
        dns_cache,
        timeout,
    )?;

    // Use a snappier per-IP connect timeout when multiple IPs exist so one dropped SYN
    // doesn't stall for 10s before failing over to the next IP.
    let per_ip_timeout = if ips.len() > 1 {
        timeout.min(Duration::from_millis(3500))
    } else {
        timeout.min(Duration::from_secs(6))
    };

    let mut last_err = String::from("connect failed");
    for _pass in 0..2 {
        for &ip in &ips {
            match connect_tcp_via_iface(SocketAddr::new(ip, port), Some(ifname), per_ip_timeout) {
                Ok(s) => return Ok(s),
                Err(e) => last_err = e.to_string(),
            }
        }
    }
    Err(format!(
        "Upstream connect failed for {host}:{port}: {last_err}"
    ))
}
