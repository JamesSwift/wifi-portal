//! Pure-Rust RFC 6455 WebSocket + Chrome DevTools Protocol (CDP) client & Chrome launcher.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde_json::{json, Value};
use sha1::{Digest, Sha1};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const CHROMIUM_CANDIDATES: &[&str] = &[
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "brave-browser",
    "brave",
    "vivaldi",
    "vivaldi-stable",
    "microsoft-edge",
    "microsoft-edge-stable",
    "ungoogled-chromium",
    "opera",
];

pub fn find_chrome_binary(override_bin: Option<&str>) -> Result<PathBuf, String> {
    let env_bin = env::var("WIFI_PORTAL_BROWSER").ok();
    let requested = override_bin
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env_bin.as_deref().filter(|s| !s.trim().is_empty()));

    let path_var = env::var_os("PATH").unwrap_or_default();

    if let Some(req) = requested {
        let p = PathBuf::from(req);
        if p.is_file() {
            return Ok(p);
        }
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(req);
            if cand.is_file() {
                return Ok(cand);
            }
        }
        return Err(format!(
            "Configured browser {req:?} not found on disk or in PATH"
        ));
    }

    for name in CHROMIUM_CANDIDATES {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(name);
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    Err(format!(
        "No Chromium-based browser found in PATH (checked: {}). Pass --browser <path> or set WIFI_PORTAL_BROWSER.",
        CHROMIUM_CANDIDATES.join(", ")
    ))
}

pub struct SimpleWebSocket {
    writer: Mutex<TcpStream>,
    reader: Mutex<WsReader>,
    closed: AtomicBool,
}

struct WsReader {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl WsReader {
    fn read_exact_bytes(&mut self, n: usize, closed: &AtomicBool) -> std::io::Result<Vec<u8>> {
        while self.buf.len() < n {
            if closed.load(Ordering::Relaxed) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "WebSocket closed",
                ));
            }
            let mut tmp = [0u8; 65536];
            match self.stream.read(&mut tmp) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "WebSocket EOF",
                    ));
                }
                Ok(k) => self.buf.extend_from_slice(&tmp[..k]),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        let rest = self.buf.split_off(n);
        let out = std::mem::replace(&mut self.buf, rest);
        Ok(out)
    }
}

impl SimpleWebSocket {
    pub fn connect(ws_url: &str, timeout: Duration) -> Result<Arc<Self>, String> {
        let rest = ws_url
            .strip_prefix("ws://")
            .ok_or_else(|| format!("Only ws:// supported, got {ws_url}"))?;
        let (host_port, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };

        let mut stream = TcpStream::connect(host_port)
            .map_err(|e| format!("WebSocket TCP connect failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        let mut key_raw = [0u8; 16];
        getrandom::getrandom(&mut key_raw).map_err(|e| e.to_string())?;
        let key = BASE64.encode(key_raw);

        let handshake = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host_port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(handshake.as_bytes())
            .map_err(|e| format!("WebSocket handshake write failed: {e}"))?;

        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        let sep = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            let n = stream
                .read(&mut tmp)
                .map_err(|e| format!("WebSocket handshake read failed: {e}"))?;
            if n == 0 {
                return Err("WebSocket closed during handshake".into());
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let header_str = String::from_utf8_lossy(&buf[..sep]).into_owned();
        let leftover = buf[sep + 4..].to_vec();

        let status_line = header_str.split("\r\n").next().unwrap_or("");
        if !status_line.contains("101") {
            return Err(format!("WebSocket handshake failed: {status_line}"));
        }

        let mut hasher = Sha1::new();
        hasher.update(key.as_bytes());
        hasher.update(WS_GUID.as_bytes());
        let expected_accept = BASE64.encode(hasher.finalize());
        if !header_str.contains(&expected_accept) {
            return Err("WebSocket Sec-WebSocket-Accept mismatch".into());
        }

        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let writer_stream = stream.try_clone().map_err(|e| e.to_string())?;

        Ok(Arc::new(Self {
            writer: Mutex::new(writer_stream),
            reader: Mutex::new(WsReader {
                stream,
                buf: leftover,
            }),
            closed: AtomicBool::new(false),
        }))
    }

    fn send_frame(&self, opcode: u8, payload: &[u8]) -> std::io::Result<()> {
        if self.closed.load(Ordering::Relaxed) {
            return Ok(());
        }
        let mut mask_key = [0u8; 4];
        let _ = getrandom::getrandom(&mut mask_key);

        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode & 0x0F));
        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | (len as u8));
        } else if len < 65536 {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask_key);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask_key[i & 3]);
        }

        let mut w = self.writer.lock().unwrap();
        if self.closed.load(Ordering::Relaxed) {
            return Ok(());
        }
        w.write_all(&frame)
    }

    pub fn send_text(&self, text: &str) -> std::io::Result<()> {
        self.send_frame(0x1, text.as_bytes())
    }

    pub fn recv_text(&self) -> std::io::Result<String> {
        let mut fragments = Vec::new();
        let mut r = self.reader.lock().unwrap();
        loop {
            let hdr = r.read_exact_bytes(2, &self.closed)?;
            let fin = (hdr[0] & 0x80) != 0;
            let opcode = hdr[0] & 0x0F;
            let masked = (hdr[1] & 0x80) != 0;
            let mut len = (hdr[1] & 0x7F) as usize;
            if len == 126 {
                let b = r.read_exact_bytes(2, &self.closed)?;
                len = u16::from_be_bytes([b[0], b[1]]) as usize;
            } else if len == 127 {
                let b = r.read_exact_bytes(8, &self.closed)?;
                len = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]) as usize;
            }

            let mask = if masked {
                r.read_exact_bytes(4, &self.closed)?
            } else {
                Vec::new()
            };
            let mut payload = r.read_exact_bytes(len, &self.closed)?;
            if masked {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask[i & 3];
                }
            }

            match opcode {
                0x8 => {
                    drop(r);
                    self.close();
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "WebSocket closed by peer",
                    ));
                }
                0x9 => {
                    let _ = self.send_frame(0xA, &payload);
                }
                0xA => {}
                0x0..=0x2 => {
                    fragments.extend_from_slice(&payload);
                    if fin {
                        return Ok(String::from_utf8_lossy(&fragments).into_owned());
                    }
                }
                _ => {}
            }
        }
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        if let Ok(w) = self.writer.lock() {
            let _ = w.shutdown(Shutdown::Both);
        }
    }
}

fn http_get_local_json(port: u16, path: &str) -> Result<Value, String> {
    let mut stream =
        TcpStream::connect(("127.0.0.1", port)).map_err(|e| format!("CDP HTTP connect: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;

    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    let sep = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("EOF reading Chrome DevTools headers".into());
        }
        raw.extend_from_slice(&buf[..n]);
    };

    let header_str = String::from_utf8_lossy(&raw[..sep]);
    let mut content_len: Option<usize> = None;
    for line in header_str.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().ok();
            }
        }
    }

    let body_start = sep + 4;
    if let Some(len) = content_len {
        while raw.len() < body_start + len {
            let n = stream.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
        }
        let end = (body_start + len).min(raw.len());
        serde_json::from_slice(&raw[body_start..end]).map_err(|e| format!("Invalid CDP JSON: {e}"))
    } else {
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => raw.extend_from_slice(&buf[..n]),
                Err(_) => break,
            }
        }
        serde_json::from_slice(&raw[body_start..]).map_err(|e| format!("Invalid CDP JSON: {e}"))
    }
}

fn make_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let mut rnd = [0u8; 8];
    getrandom::getrandom(&mut rnd).map_err(|e| e.to_string())?;
    let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let dir = env::temp_dir().join(format!("{prefix}{hex}"));
    fs::create_dir_all(&dir).map_err(|e| format!("Failed creating temp dir: {e}"))?;
    Ok(dir)
}

type EventCallback = Box<dyn Fn(&Value) + Send + Sync>;

struct PendingReply {
    done: Mutex<Option<Value>>,
    cvar: Condvar,
}

pub struct CDPBrowser {
    user_data_dir: PathBuf,
    child: Mutex<Option<Child>>,
    ws: Arc<SimpleWebSocket>,
    next_id: AtomicU64,
    pending: Arc<Mutex<HashMap<u64, Arc<PendingReply>>>>,
    handlers: Arc<Mutex<HashMap<String, Vec<EventCallback>>>>,
    closed: Arc<AtomicBool>,
}

impl CDPBrowser {
    pub fn launch(
        headless: bool,
        app_mode: bool,
        proxy_port: Option<u16>,
        initial_url: &str,
        browser_override: Option<&str>,
        startup_timeout: Duration,
    ) -> Result<Self, String> {
        let chrome_bin = find_chrome_binary(browser_override)?;
        let user_data_dir = make_temp_dir("wifi-portal-chrome-")?;

        let mut cmd = Command::new(&chrome_bin);
        cmd.arg(format!("--user-data-dir={}", user_data_dir.display()))
            .arg("--remote-debugging-port=0")
            .arg("--remote-debugging-address=127.0.0.1")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-default-apps")
            .arg("--disable-extensions")
            .arg("--disable-sync")
            .arg("--disable-background-networking")
            .arg("--disable-component-update")
            .arg("--disable-features=Translate,OptimizationHints,MediaRouter,HttpsUpgrades,HttpsFirstBalancedModeAutoEnable")
            .arg("--metrics-recording-only")
            .arg("--password-store=basic")
            .arg("--use-mock-keychain")
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        if let Some(p) = proxy_port {
            cmd.arg(format!("--proxy-server=socks5://127.0.0.1:{p}"));
        }

        if headless {
            cmd.arg("--headless=new")
                .arg("--window-size=1280,800")
                .arg(initial_url);
        } else if app_mode {
            cmd.arg(format!("--app={initial_url}"))
                .arg("--window-size=820,680");
        } else {
            cmd.arg("--new-window")
                .arg("--window-size=920,740")
                .arg(initial_url);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to spawn Chrome ({}): {e}", chrome_bin.display()))?;

        let port_file = user_data_dir.join("DevToolsActivePort");
        let deadline = Instant::now() + startup_timeout;
        let mut debug_port: Option<u16> = None;

        while Instant::now() < deadline {
            if let Ok(Some(status)) = child.try_wait() {
                let _ = fs::remove_dir_all(&user_data_dir);
                return Err(format!("Chrome exited early with status {status}"));
            }
            if port_file.exists() {
                if let Ok(text) = fs::read_to_string(&port_file) {
                    if let Some(first) = text.lines().next() {
                        if let Ok(p) = first.trim().parse::<u16>() {
                            debug_port = Some(p);
                            break;
                        }
                    }
                }
            }
            thread::sleep(Duration::from_millis(50));
        }

        let Some(debug_port) = debug_port else {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_dir_all(&user_data_dir);
            return Err("Timed out waiting for Chrome DevToolsActivePort".into());
        };

        let mut ws_url: Option<String> = None;
        while Instant::now() < deadline {
            if let Ok(Value::Array(targets)) = http_get_local_json(debug_port, "/json/list") {
                for t in targets {
                    let typ = t.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    if matches!(typ, "page" | "app") {
                        if let Some(u) = t.get("webSocketDebuggerUrl").and_then(|v| v.as_str()) {
                            ws_url = Some(u.to_string());
                            break;
                        }
                    }
                }
                if ws_url.is_some() {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(50));
        }

        let Some(ws_url) = ws_url else {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_dir_all(&user_data_dir);
            return Err("Timed out finding Chrome page target".into());
        };

        let ws = match SimpleWebSocket::connect(&ws_url, Duration::from_secs(10)) {
            Ok(w) => w,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_dir_all(&user_data_dir);
                return Err(e);
            }
        };

        let pending: Arc<Mutex<HashMap<u64, Arc<PendingReply>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let handlers: Arc<Mutex<HashMap<String, Vec<EventCallback>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));

        let ws_bg = ws.clone();
        let pending_bg = pending.clone();
        let handlers_bg = handlers.clone();
        let closed_bg = closed.clone();

        thread::Builder::new()
            .name("cdp-reader".into())
            .spawn(move || {
                while !closed_bg.load(Ordering::Relaxed) {
                    let raw = match ws_bg.recv_text() {
                        Ok(t) => t,
                        Err(_) => {
                            closed_bg.store(true, Ordering::Relaxed);
                            break;
                        }
                    };
                    let Ok(msg) = serde_json::from_str::<Value>(&raw) else {
                        continue;
                    };
                    if let Some(id) = msg.get("id").and_then(|v| v.as_u64()) {
                        let entry = pending_bg.lock().unwrap().remove(&id);
                        if let Some(reply) = entry {
                            let mut d = reply.done.lock().unwrap();
                            *d = Some(msg);
                            reply.cvar.notify_all();
                        }
                    } else if let Some(method) = msg.get("method").and_then(|v| v.as_str()) {
                        let params = msg.get("params").cloned().unwrap_or(Value::Null);
                        let h = handlers_bg.lock().unwrap();
                        if let Some(cbs) = h.get(method) {
                            for cb in cbs {
                                cb(&params);
                            }
                        }
                    }
                }
                // Wake any pending command waiters
                let mut map = pending_bg.lock().unwrap();
                for (_, reply) in map.drain() {
                    let mut d = reply.done.lock().unwrap();
                    *d = Some(json!({"error": {"message": "CDP connection closed"}}));
                    reply.cvar.notify_all();
                }
            })
            .ok();

        Ok(Self {
            user_data_dir,
            child: Mutex::new(Some(child)),
            ws,
            next_id: AtomicU64::new(1),
            pending,
            handlers,
            closed,
        })
    }

    pub fn is_alive(&self) -> bool {
        if self.closed.load(Ordering::Relaxed) {
            return false;
        }
        let mut guard = self.child.lock().unwrap();
        match guard.as_mut() {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        }
    }

    pub fn on<F>(&self, event_name: &str, cb: F)
    where
        F: Fn(&Value) + Send + Sync + 'static,
    {
        self.handlers
            .lock()
            .unwrap()
            .entry(event_name.to_string())
            .or_default()
            .push(Box::new(cb));
    }

    pub fn send(
        &self,
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, String> {
        if self.closed.load(Ordering::Relaxed) {
            return Err("CDP session is closed".into());
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let reply = Arc::new(PendingReply {
            done: Mutex::new(None),
            cvar: Condvar::new(),
        });
        self.pending.lock().unwrap().insert(id, reply.clone());

        let mut payload = json!({"id": id, "method": method});
        if let Some(p) = params {
            payload["params"] = p;
        }
        self.ws
            .send_text(&payload.to_string())
            .map_err(|e| format!("CDP send {method} failed: {e}"))?;

        let mut guard = reply.done.lock().unwrap();
        let deadline = Instant::now() + timeout;
        while guard.is_none() {
            let now = Instant::now();
            if now >= deadline {
                self.pending.lock().unwrap().remove(&id);
                return Err(format!("CDP command {method} timed out"));
            }
            let (g, _) = reply.cvar.wait_timeout(guard, deadline - now).unwrap();
            guard = g;
        }
        let msg = guard.take().unwrap();
        if let Some(err) = msg.get("error") {
            return Err(format!("CDP {method} error: {err}"));
        }
        Ok(msg.get("result").cloned().unwrap_or(Value::Null))
    }

    pub fn evaluate(&self, expr: &str, timeout: Duration) -> Result<Value, String> {
        let res = self.send(
            "Runtime.evaluate",
            Some(json!({
                "expression": expr,
                "returnByValue": true,
                "awaitPromise": false,
            })),
            timeout,
        )?;
        if let Some(ex) = res.get("exceptionDetails") {
            return Err(format!("JS exception: {ex}"));
        }
        Ok(res
            .get("result")
            .and_then(|r| r.get("value"))
            .cloned()
            .unwrap_or(Value::Null))
    }

    pub fn click_point(&self, x: f64, y: f64) -> Result<(), String> {
        let t = Duration::from_secs(5);
        self.send(
            "Input.dispatchMouseEvent",
            Some(json!({"type": "mouseMoved", "x": x, "y": y})),
            t,
        )?;
        self.send(
            "Input.dispatchMouseEvent",
            Some(
                json!({"type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1}),
            ),
            t,
        )?;
        self.send(
            "Input.dispatchMouseEvent",
            Some(
                json!({"type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1}),
            ),
            t,
        )?;
        Ok(())
    }

    pub fn navigate(&self, url: &str) -> Result<(), String> {
        self.send(
            "Page.navigate",
            Some(json!({"url": url})),
            Duration::from_secs(10),
        )?;
        Ok(())
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.ws.close();
        if let Some(mut child) = self.child.lock().unwrap().take() {
            let pid = child.id() as i32;
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        if Path::new(&self.user_data_dir).exists() {
            let _ = fs::remove_dir_all(&self.user_data_dir);
        }
    }
}

impl Drop for CDPBrowser {
    fn drop(&mut self) {
        self.close();
    }
}
