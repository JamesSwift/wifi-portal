//! FreeDesktop Desktop Notifications (org.freedesktop.Notifications) over session D-Bus.
//!
//! Keeps a single persistent session D-Bus connection alive so KDE Plasma / GNOME
//! preserve clickable action buttons ("Log In" / "Dismiss") and deliver `ActionInvoked`
//! signals back to this process.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use zbus::blocking::{Connection, MessageIterator, Proxy};
use zbus::zvariant::Value;
use zbus::MatchRule;

use crate::network::WakeSignal;

const NOTIF_DEST: &str = "org.freedesktop.Notifications";
const NOTIF_PATH: &str = "/org/freedesktop/Notifications";
const NOTIF_IFACE: &str = "org.freedesktop.Notifications";

/// Send a standard transient desktop notification (no action buttons needed).
pub fn notify_info(title: &str, body: &str) -> Option<u32> {
    let conn = Connection::session().ok()?;
    send_notification_on(&conn, 0, title, body, &[], false, 6000)
}

fn send_notification_on(
    conn: &Connection,
    replaces_id: u32,
    title: &str,
    body: &str,
    actions: &[&str],
    resident: bool,
    timeout_ms: i32,
) -> Option<u32> {
    let proxy = Proxy::new(conn, NOTIF_DEST, NOTIF_PATH, NOTIF_IFACE).ok()?;
    let mut hints: HashMap<&str, Value<'_>> = HashMap::new();
    hints.insert("urgency", Value::U8(1));
    if resident {
        hints.insert("resident", Value::Bool(true));
    }

    let id: u32 = proxy
        .call(
            "Notify",
            &(
                "wifi-portal",
                replaces_id,
                "network-wireless",
                title,
                body,
                actions,
                hints,
                timeout_ms,
            ),
        )
        .ok()?;
    Some(id)
}

fn close_notification_on(conn: &Connection, id: u32) {
    if id == 0 {
        return;
    }
    if let Ok(proxy) = Proxy::new(conn, NOTIF_DEST, NOTIF_PATH, NOTIF_IFACE) {
        let _: Result<(), _> = proxy.call("CloseNotification", &(id,));
    }
}

/// Persistent session D-Bus notification manager & `ActionInvoked` signal listener.
///
/// Crucially, `Notify` calls and the `ActionInvoked` signal subscription share the
/// exact same D-Bus `Connection` so desktop notification daemons (like KDE Plasma)
/// keep the action buttons visible and route clicks back to us.
pub struct NotificationMonitor {
    conn: Option<Arc<Mutex<Connection>>>,
    stop: Arc<AtomicBool>,
    active_login_notif: Arc<AtomicU32>,
    reopen_requested: Arc<AtomicBool>,
}

impl NotificationMonitor {
    pub fn start(wake: Arc<WakeSignal>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let active_login_notif = Arc::new(AtomicU32::new(0));
        let reopen_requested = Arc::new(AtomicBool::new(false));

        let Ok(conn) = Connection::session() else {
            return Self {
                conn: None,
                stop,
                active_login_notif,
                reopen_requested,
            };
        };

        // zbus::blocking::Connection is cheaply cloneable (Arc internally) and shares
        // the exact same underlying D-Bus unique name & socket.
        let listener_conn = conn.clone();
        let conn_arc = Arc::new(Mutex::new(conn));

        let stop_bg = stop.clone();
        let active_bg = active_login_notif.clone();
        let reopen_bg = reopen_requested.clone();
        let close_conn = conn_arc.clone();

        thread::Builder::new()
            .name("notif-action-monitor".into())
            .spawn(move || {
                let Ok(rule) = MatchRule::builder()
                    .msg_type(zbus::message::Type::Signal)
                    .interface(NOTIF_IFACE)
                    .map(|b| b.build())
                else {
                    return;
                };
                let Ok(iter) = MessageIterator::for_match_rule(rule, &listener_conn, Some(32))
                else {
                    return;
                };
                for msg in iter {
                    if stop_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok(msg) = msg else { continue };
                    let hdr = msg.header();
                    let member = hdr.member().map(|m| m.as_str()).unwrap_or("");
                    match member {
                        "ActionInvoked" => {
                            let Ok((id, action_key)) = msg.body().deserialize::<(u32, String)>()
                            else {
                                continue;
                            };
                            let expected = active_bg.load(Ordering::SeqCst);
                            if expected == 0 || id != expected {
                                continue;
                            }
                            if action_key == "login" || action_key == "default" {
                                active_bg.store(0, Ordering::SeqCst);
                                if let Ok(c) = close_conn.lock() {
                                    close_notification_on(&c, id);
                                }
                                reopen_bg.store(true, Ordering::SeqCst);
                                wake.notify();
                            } else if action_key == "dismiss" {
                                active_bg.store(0, Ordering::SeqCst);
                                if let Ok(c) = close_conn.lock() {
                                    close_notification_on(&c, id);
                                }
                            }
                        }
                        "NotificationClosed" => {
                            if let Ok((id, _reason)) = msg.body().deserialize::<(u32, u32)>() {
                                let _ = active_bg.compare_exchange(
                                    id,
                                    0,
                                    Ordering::SeqCst,
                                    Ordering::Relaxed,
                                );
                            }
                        }
                        _ => {}
                    }
                }
            })
            .ok();

        Self {
            conn: Some(conn_arc),
            stop,
            active_login_notif,
            reopen_requested,
        }
    }

    pub fn show_login_prompt(&self, ssid: &str) {
        let Some(ref conn_arc) = self.conn else {
            return;
        };
        let prev = self.active_login_notif.load(Ordering::SeqCst);
        let title = format!("Wi-Fi Login Needed: {ssid}");
        let body =
            "Login window was closed before internet was restored. Click Log In to reopen it.";
        let actions = ["login", "Log In", "dismiss", "Dismiss"];
        if let Ok(conn) = conn_arc.lock() {
            if let Some(id) = send_notification_on(&conn, prev, &title, body, &actions, true, 0) {
                self.active_login_notif.store(id, Ordering::SeqCst);
            }
        }
    }

    pub fn clear_login_prompt(&self) {
        let prev = self.active_login_notif.swap(0, Ordering::SeqCst);
        if prev != 0 {
            if let Some(ref conn_arc) = self.conn {
                if let Ok(conn) = conn_arc.lock() {
                    close_notification_on(&conn, prev);
                }
            }
        }
    }

    pub fn take_reopen_requested(&self) -> bool {
        self.reopen_requested.swap(false, Ordering::SeqCst)
    }

    pub fn stop(&self) {
        self.clear_login_prompt();
        self.stop.store(true, Ordering::Relaxed);
    }
}
