//! Pure-Rust FreeDesktop Secret Service (org.freedesktop.secrets) keyring client via zbus.
//!
//! Stores captive portal passwords in the user's desktop keyring (KWallet / ksecretd,
//! GNOME Keyring, KeePassXC, etc.) so passwords are never persisted in plaintext JSON.

use std::collections::HashMap;

use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

const SECRETS_DEST: &str = "org.freedesktop.secrets";
const SECRETS_PATH: &str = "/org/freedesktop/secrets";
const SERVICE_IFACE: &str = "org.freedesktop.Secret.Service";
const COLLECTION_IFACE: &str = "org.freedesktop.Secret.Collection";
const ITEM_IFACE: &str = "org.freedesktop.Secret.Item";
const SESSION_IFACE: &str = "org.freedesktop.Secret.Session";

const APP_TAG: &str = "wifi-portal";

/// Secret Service wire tuple: (session_path, parameters, secret_bytes, content_type).
type SecretStruct = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

struct SessionGuard<'a> {
    conn: &'a Connection,
    path: OwnedObjectPath,
}

impl<'a> SessionGuard<'a> {
    fn open(conn: &'a Connection, service: &Proxy<'a>) -> Result<Self, String> {
        let empty = Value::from("");
        let (_out, path): (OwnedValue, OwnedObjectPath) = service
            .call("OpenSession", &("plain", empty))
            .map_err(|e| format!("Secret Service OpenSession failed: {e}"))?;
        Ok(Self { conn, path })
    }
}

impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        if let Ok(sess) = Proxy::new(self.conn, SECRETS_DEST, self.path.as_str(), SESSION_IFACE) {
            let _: Result<(), _> = sess.call("Close", &());
        }
    }
}

fn default_collection_path(service: &Proxy<'_>) -> Result<OwnedObjectPath, String> {
    let col: OwnedObjectPath = service
        .call("ReadAlias", &("default",))
        .map_err(|e| format!("Secret Service ReadAlias(default) failed: {e}"))?;
    if col.as_str() == "/" {
        return Err("No default Secret Service collection is configured".into());
    }
    Ok(col)
}

fn ensure_unlocked(service: &Proxy<'_>, objects: &[OwnedObjectPath]) -> Result<(), String> {
    if objects.is_empty() {
        return Ok(());
    }
    let (_unlocked, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = service
        .call("Unlock", &(objects,))
        .map_err(|e| format!("Secret Service Unlock failed: {e}"))?;
    if prompt.as_str() != "/" {
        return Err("Keyring is locked and requires interactive unlock".into());
    }
    Ok(())
}

/// Store (or replace) a password in the desktop keyring under (application, ssid, secret_id).
pub fn store_secret(ssid: &str, secret_id: &str, value: &str) -> Result<(), String> {
    let conn = Connection::session().map_err(|e| format!("Session D-Bus unavailable: {e}"))?;
    let service = Proxy::new(&conn, SECRETS_DEST, SECRETS_PATH, SERVICE_IFACE)
        .map_err(|e| format!("Secret Service proxy failed: {e}"))?;

    let session = SessionGuard::open(&conn, &service)?;
    let col_path = default_collection_path(&service)?;
    ensure_unlocked(&service, std::slice::from_ref(&col_path))?;

    let collection = Proxy::new(&conn, SECRETS_DEST, col_path.as_str(), COLLECTION_IFACE)
        .map_err(|e| format!("Collection proxy failed: {e}"))?;

    let mut attrs: HashMap<&str, &str> = HashMap::new();
    attrs.insert("application", APP_TAG);
    attrs.insert("ssid", ssid);
    attrs.insert("secret_id", secret_id);

    let label = format!("wifi-portal: {ssid}");
    let mut props: HashMap<&str, Value<'_>> = HashMap::new();
    props.insert(
        "org.freedesktop.Secret.Item.Label",
        Value::from(label.as_str()),
    );
    props.insert("org.freedesktop.Secret.Item.Attributes", Value::from(attrs));

    let secret: SecretStruct = (
        session.path.clone(),
        Vec::new(),
        value.as_bytes().to_vec(),
        "text/plain".to_string(),
    );

    let (item_path, prompt): (OwnedObjectPath, OwnedObjectPath) = collection
        .call("CreateItem", &(props, secret, true))
        .map_err(|e| format!("Secret Service CreateItem failed: {e}"))?;

    if item_path.as_str() == "/" && prompt.as_str() != "/" {
        return Err("Keyring prompted interactively while creating secret".into());
    }
    Ok(())
}

/// Retrieve a previously stored password from the desktop keyring.
pub fn get_secret(ssid: &str, secret_id: &str) -> Result<Option<String>, String> {
    let conn = Connection::session().map_err(|e| format!("Session D-Bus unavailable: {e}"))?;
    let service = Proxy::new(&conn, SECRETS_DEST, SECRETS_PATH, SERVICE_IFACE)
        .map_err(|e| format!("Secret Service proxy failed: {e}"))?;

    let session = SessionGuard::open(&conn, &service)?;

    let mut attrs: HashMap<&str, &str> = HashMap::new();
    attrs.insert("application", APP_TAG);
    attrs.insert("ssid", ssid);
    attrs.insert("secret_id", secret_id);

    let (unlocked, locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) = service
        .call("SearchItems", &(attrs,))
        .map_err(|e| format!("Secret Service SearchItems failed: {e}"))?;

    let item = if let Some(first) = unlocked.into_iter().next() {
        first
    } else if let Some(first) = locked.into_iter().next() {
        ensure_unlocked(&service, std::slice::from_ref(&first))?;
        first
    } else {
        return Ok(None);
    };

    let secrets: HashMap<OwnedObjectPath, SecretStruct> = service
        .call("GetSecrets", &(vec![item.clone()], session.path.clone()))
        .map_err(|e| format!("Secret Service GetSecrets failed: {e}"))?;

    if let Some((_sess, _params, bytes, _ct)) = secrets.get(&item) {
        let s = String::from_utf8(bytes.clone())
            .map_err(|e| format!("Keyring secret is not valid UTF-8: {e}"))?;
        return Ok(Some(s));
    }
    Ok(None)
}

/// Delete all keyring entries belonging to `ssid`. Returns count deleted.
pub fn delete_secrets_for_ssid(ssid: &str) -> usize {
    let Ok(conn) = Connection::session() else {
        return 0;
    };
    let Ok(service) = Proxy::new(&conn, SECRETS_DEST, SECRETS_PATH, SERVICE_IFACE) else {
        return 0;
    };

    let mut attrs: HashMap<&str, &str> = HashMap::new();
    attrs.insert("application", APP_TAG);
    attrs.insert("ssid", ssid);

    let Ok((unlocked, locked)) = service
        .call::<_, _, (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>)>("SearchItems", &(attrs,))
    else {
        return 0;
    };

    let mut count = 0;
    for item_path in unlocked.into_iter().chain(locked) {
        if let Ok(item) = Proxy::new(&conn, SECRETS_DEST, item_path.as_str(), ITEM_IFACE) {
            if item.call::<_, _, OwnedObjectPath>("Delete", &()).is_ok() {
                count += 1;
            }
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyring_roundtrip_if_available() {
        let ssid = "__wifi_portal_unit_test_ssid__";
        let secret_id = "test-secret-01";
        match store_secret(ssid, secret_id, "s3cr3t-hotel-pass") {
            Ok(()) => {
                let got = get_secret(ssid, secret_id).expect("get_secret");
                assert_eq!(got.as_deref(), Some("s3cr3t-hotel-pass"));
                let deleted = delete_secrets_for_ssid(ssid);
                assert!(deleted >= 1);
                let after = get_secret(ssid, secret_id).expect("get_secret after delete");
                assert_eq!(after, None);
            }
            Err(e) => {
                // Headless CI without a running Secret Service daemon skips cleanly
                println!("Skipping keyring test (Secret Service unavailable: {e})");
            }
        }
    }
}
