//! FreeDesktop Desktop Notifications (org.freedesktop.Notifications) over session D-Bus.
//!
//! Supports clickable action buttons ("Log In" / "Dismiss") so if the user closes
//! a captive portal login window, they can re-open it from the notification tray.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::thread;

use zbus::blocking::{Connection, MessageIterator, Proxy};
use zbus::zvariant::Value;
use zbus::MatchRule;

use crate::network::WakeSignal;

const NOTIF_DEST: &str = "org.freedesktop.Notifications";
const NOTIF_PATH: &str = "/org/freedesktop/Notifications";
const NOTIF_IFACE: &str = "org.freedesktop.Notifications";

/// Send a standard transient desktop notification. Returns its notification ID if successful.
pub fn notify_info(title: &str, body: &str) -> Option<u32> {
    send_notification(0, title, body, &[], false, 6000)
}

/// Send a persistent interactive notification with "Log In" and "Dismiss" action buttons.
pub fn notify_login_action(ssid: &str, replaces_id: u32) -> Option<u32> {
    let title = format!("Wi-Fi Login Needed: {ssid}");
    let body = "Login window was closed before internet was restored. Click Log In to reopen it.";
    let actions = ["login", "Log In", "dismiss", "Dismiss"];
    send_notification(replaces_id, &title, body, &actions, true, 0)
}

/// Close an existing notification by ID.
pub fn close_notification(id: u32) {
    if id == 0 {
        return;
    }
    let Ok(conn) = Connection::session() else {
        return;
    };
    let Ok(proxy) = Proxy::new(&conn, NOTIF_DEST, NOTIF_PATH, NOTIF_IFACE) else {
        return;
    };
    let _: Result<(), _> = proxy.call("CloseNotification", &(id,));
}

fn send_notification(
    replaces_id: u32,
    title: &str,
    body: &str,
    actions: &[&str],
    resident: bool,
    timeout_ms: i32,
) -> Option<u32> {
    let conn = Connection::session().ok()?;
    let proxy = Proxy::new(&conn, NOTIF_DEST, NOTIF_PATH, NOTIF_IFACE).ok()?;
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

/// Background D-Bus listener for `ActionInvoked` signals from org.freedesktop.Notifications.
pub struct NotificationMonitor {
    stop: Arc<AtomicBool>,
    active_login_notif: Arc<AtomicU32>,
    reopen_requested: Arc<AtomicBool>,
}

impl NotificationMonitor {
    pub fn start(wake: Arc<WakeSignal>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let active_login_notif = Arc::new(AtomicU32::new(0));
        let reopen_requested = Arc::new(AtomicBool::new(false));

        let stop_bg = stop.clone();
        let active_bg = active_login_notif.clone();
        let reopen_bg = reopen_requested.clone();

        thread::Builder::new()
            .name("notif-action-monitor".into())
            .spawn(move || {
                let Ok(conn) = Connection::session() else {
                    return;
                };
                let Ok(rule) = MatchRule::builder()
                    .msg_type(zbus::message::Type::Signal)
                    .interface(NOTIF_IFACE)
                    .and_then(|b| b.member("ActionInvoked"))
                    .map(|b| b.build())
                else {
                    return;
                };
                let Ok(iter) = MessageIterator::for_match_rule(rule, &conn, Some(32)) else {
                    return;
                };
                for msg in iter {
                    if stop_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok(msg) = msg else { continue };
                    let Ok((id, action_key)) = msg.body().deserialize::<(u32, String)>() else {
                        continue;
                    };
                    let expected = active_bg.load(Ordering::SeqCst);
                    if expected == 0 || id != expected {
                        continue;
                    }
                    if action_key == "login" || action_key == "default" {
                        active_bg.store(0, Ordering::SeqCst);
                        close_notification(id);
                        reopen_bg.store(true, Ordering::SeqCst);
                        wake.notify();
                    } else if action_key == "dismiss" {
                        active_bg.store(0, Ordering::SeqCst);
                        close_notification(id);
                    }
                }
            })
            .ok();

        Self {
            stop,
            active_login_notif,
            reopen_requested,
        }
    }

    pub fn show_login_prompt(&self, ssid: &str) {
        let prev = self.active_login_notif.load(Ordering::SeqCst);
        if let Some(id) = notify_login_action(ssid, prev) {
            self.active_login_notif.store(id, Ordering::SeqCst);
        }
    }

    pub fn clear_login_prompt(&self) {
        let prev = self.active_login_notif.swap(0, Ordering::SeqCst);
        if prev != 0 {
            close_notification(prev);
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
