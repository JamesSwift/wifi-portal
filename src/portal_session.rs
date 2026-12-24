//! Captive portal profile storage, user-action recording, headless replay, and DHCP browse mode.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::cdp::{BrowserKind, BrowserSession};
use crate::keyring;
use crate::network::{
    check_connectivity, get_dhcp_config, ConnectivityStatus, WakeSignal, WifiInfo,
};
use crate::notify;
use crate::socks_proxy::WifiSocksProxy;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TargetDescriptor {
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub r#type: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub aria_label: String,
    #[serde(default)]
    pub placeholder: String,
    #[serde(default)]
    pub value_attr: String,
    #[serde(default)]
    pub href_path: String,
    #[serde(default)]
    pub css: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordedAction {
    pub kind: String,
    #[serde(default)]
    pub delay_ms: u64,
    #[serde(default)]
    pub page_host: String,
    #[serde(default)]
    pub page_path: String,
    #[serde(default)]
    pub target: TargetDescriptor,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortalProfile {
    pub ssid: String,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub portal_url: String,
    pub actions: Vec<RecordedAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logout_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logout_actions: Vec<RecordedAction>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawEvent {
    kind: String,
    #[serde(default)]
    ts: u64,
    #[serde(default)]
    page_host: String,
    #[serde(default)]
    page_path: String,
    #[serde(default)]
    target: TargetDescriptor,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    checked: Option<bool>,
}

fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false)
}

pub fn profiles_dir() -> PathBuf {
    let home = env::var_os("HOME").unwrap_or_default();
    PathBuf::from(home)
        .join(".config")
        .join("wifi-portal")
        .join("profiles")
}

/// Matches Python's profile filename scheme so existing profiles work seamlessly.
pub fn profile_path_for_ssid(ssid: &str) -> PathBuf {
    let mut slug = String::new();
    let mut prev_us = false;
    for ch in ssid.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            slug.push(ch);
            prev_us = false;
        } else if !prev_us {
            slug.push('_');
            prev_us = true;
        }
    }
    let slug = slug.trim_matches('_');
    let slug = if slug.is_empty() { "wifi" } else { slug };

    let mut hasher = Sha256::new();
    hasher.update(ssid.as_bytes());
    let digest = hasher.finalize();
    let hex8: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
    profiles_dir().join(format!("{slug}-{hex8}.json"))
}

pub fn load_profile(ssid: &str) -> Option<PortalProfile> {
    let path = profile_path_for_ssid(ssid);
    let data = fs::read_to_string(path).ok()?;
    serde_json::from_str(&data).ok()
}

fn random_secret_id() -> String {
    let mut rnd = [0u8; 8];
    let _ = getrandom::getrandom(&mut rnd);
    rnd.iter().map(|b| format!("{b:02x}")).collect()
}

/// Move any password action values out of the JSON profile and into the system keyring.
fn offload_passwords_to_keyring<L: Fn(&str)>(ssid: &str, actions: &mut [RecordedAction], log: &L) {
    let has_passwords = actions
        .iter()
        .any(|a| a.kind == "input" && a.target.r#type == "password" && a.value.is_some());
    if !has_passwords {
        return;
    }

    // Clear stale keyring entries for this SSID before writing fresh ones
    keyring::delete_secrets_for_ssid(ssid);

    for action in actions.iter_mut() {
        if action.kind == "input" && action.target.r#type == "password" {
            if let Some(pw) = action.value.take() {
                if pw.is_empty() {
                    continue;
                }
                let secret_id = random_secret_id();
                match keyring::store_secret(ssid, &secret_id, &pw) {
                    Ok(()) => {
                        action.secret_ref = Some(secret_id);
                    }
                    Err(e) => {
                        log(&format!(
                            "Warning: could not store password in system keyring ({e}); omitting password from saved profile."
                        ));
                    }
                }
            }
        }
    }
}

pub fn save_profile<L: Fn(&str)>(
    ssid: &str,
    mut actions: Vec<RecordedAction>,
    portal_url: &str,
    log: &L,
) -> Result<PathBuf, String> {
    let dir = profiles_dir();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("Failed creating profiles dir: {e}"))?;

    offload_passwords_to_keyring(ssid, &mut actions, log);

    let path = profile_path_for_ssid(ssid);
    let existing = load_profile(ssid);
    let now = now_iso();
    let profile = PortalProfile {
        ssid: ssid.to_string(),
        created_at: existing
            .as_ref()
            .map(|p| p.created_at.clone())
            .unwrap_or_else(|| now.clone()),
        updated_at: now,
        portal_url: portal_url.to_string(),
        actions,
        logout_url: existing.as_ref().and_then(|p| p.logout_url.clone()),
        logout_actions: existing.map(|p| p.logout_actions).unwrap_or_default(),
    };

    write_profile_file(&path, &profile)?;
    Ok(path)
}

pub fn save_logout_profile(
    ssid: &str,
    logout_url: &str,
    logout_actions: Vec<RecordedAction>,
) -> Result<PathBuf, String> {
    let dir = profiles_dir();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("Failed creating profiles dir: {e}"))?;

    let path = profile_path_for_ssid(ssid);
    let existing = load_profile(ssid);
    let now = now_iso();
    let profile = PortalProfile {
        ssid: ssid.to_string(),
        created_at: existing
            .as_ref()
            .map(|p| p.created_at.clone())
            .unwrap_or_else(|| now.clone()),
        updated_at: now,
        portal_url: existing
            .as_ref()
            .map(|p| p.portal_url.clone())
            .unwrap_or_default(),
        actions: existing.map(|p| p.actions).unwrap_or_default(),
        logout_url: Some(logout_url.to_string()),
        logout_actions,
    };

    write_profile_file(&path, &profile)?;
    Ok(path)
}

fn write_profile_file(path: &PathBuf, profile: &PortalProfile) -> Result<(), String> {
    let tmp_path = path.with_extension("json.tmp");
    let json_text = serde_json::to_string_pretty(profile).map_err(|e| e.to_string())?;
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| format!("Failed writing profile: {e}"))?;
    f.write_all(json_text.as_bytes())
        .map_err(|e| e.to_string())?;
    drop(f);

    fs::rename(&tmp_path, path).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(())
}

pub fn list_profiles() -> Vec<PortalProfile> {
    let dir = profiles_dir();
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    paths.sort();

    paths
        .into_iter()
        .filter_map(|p| fs::read_to_string(p).ok())
        .filter_map(|s| serde_json::from_str::<PortalProfile>(&s).ok())
        .collect()
}

pub fn delete_profile(ssid: &str) -> bool {
    keyring::delete_secrets_for_ssid(ssid);
    let path = profile_path_for_ssid(ssid);
    fs::remove_file(path).is_ok()
}

pub fn profile_has_passwords(profile: &PortalProfile) -> bool {
    profile
        .actions
        .iter()
        .any(|a| a.secret_ref.is_some() || a.target.r#type.eq_ignore_ascii_case("password"))
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    if a_chars.is_empty() {
        return b_chars.len();
    }
    if b_chars.is_empty() {
        return a_chars.len();
    }
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];
    for (i, &ca) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

fn common_prefix_len(a: &str, b: &str) -> usize {
    a.chars()
        .zip(b.chars())
        .take_while(|(ca, cb)| ca == cb)
        .count()
}

fn is_generic_ssid_token(tok: &str) -> bool {
    matches!(
        tok,
        "wifi"
            | "wi"
            | "fi"
            | "wlan"
            | "free"
            | "guest"
            | "public"
            | "hotspot"
            | "internet"
            | "open"
            | "access"
            | "visitor"
            | "portal"
            | "the"
            | "5g"
            | "2g"
    )
}

fn ssid_tokens(ssid: &str) -> Vec<String> {
    ssid.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| s.len() >= 3 && !is_generic_ssid_token(s))
        .map(String::from)
        .collect()
}

fn registrable_domain(url_or_host: &str) -> Option<String> {
    let host = if let Some(rest) = url_or_host
        .strip_prefix("http://")
        .or_else(|| url_or_host.strip_prefix("https://"))
    {
        rest.split('/').next().unwrap_or("")
    } else {
        url_or_host
    };
    let host = host
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    // Ignore connectivitycheck hosts (not actual portal domains)
    if host.contains("gstatic.com") || host.contains("kde.org") || host.contains("neverssl.com") {
        return None;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() >= 2 {
        Some(format!(
            "{}.{}",
            parts[parts.len() - 2],
            parts[parts.len() - 1]
        ))
    } else {
        Some(host)
    }
}

/// Score similarity in [0.0, 1.0] between a new SSID (+ optional detected portal URL)
/// and an existing saved profile. Returns 0.0 if the candidate uses passwords or is unrelated.
pub fn score_similar_profile(
    target_ssid: &str,
    target_portal_url: Option<&str>,
    candidate: &PortalProfile,
) -> f64 {
    if candidate.actions.is_empty() || profile_has_passwords(candidate) {
        return 0.0;
    }
    if candidate.ssid.eq_ignore_ascii_case(target_ssid) {
        return 1.0;
    }

    let a = target_ssid.to_ascii_lowercase();
    let b = candidate.ssid.to_ascii_lowercase();
    let min_len = a.chars().count().min(b.chars().count());
    let max_len = a.chars().count().max(b.chars().count());
    if min_len < 4 || max_len == 0 {
        return 0.0;
    }

    let lcp = common_prefix_len(&a, &b);
    let lcp_ratio = (lcp as f64) / (min_len as f64);

    let dist = levenshtein(&a, &b);
    let lev_sim = 1.0 - (dist as f64) / (max_len as f64);

    let ta = ssid_tokens(&a);
    let tb = ssid_tokens(&b);
    let shared_tokens = ta.iter().filter(|t| tb.contains(t)).count();
    let token_sim = if ta.is_empty() || tb.is_empty() {
        0.0
    } else {
        let union = ta.len() + tb.len() - shared_tokens;
        (shared_tokens as f64) / (union as f64)
    };

    // Portal domain match bonus (e.g. both hotspots redirect to *.network-auth.com)
    let cur_dom = target_portal_url.and_then(registrable_domain);
    let cand_dom = registrable_domain(&candidate.portal_url).or_else(|| {
        candidate
            .actions
            .first()
            .and_then(|act| registrable_domain(&act.page_host))
    });
    let same_portal_domain = cur_dom.is_some() && cur_dom == cand_dom;

    // Require at least one concrete non-generic signal so "Patient_WiFi" vs "Guest_WiFi" never match
    let has_concrete_signal = lcp >= 6 || shared_tokens >= 1 || (lev_sim >= 0.65 && lcp >= 4);
    if !has_concrete_signal {
        return 0.0;
    }

    let mut base = lcp_ratio.max(lev_sim).max(token_sim);
    if same_portal_domain {
        base = (base + 0.20).min(0.99);
    }
    base
}

/// Find the best non-password saved profile similar to `ssid` (minimum similarity 0.55).
pub fn find_similar_profile(ssid: &str, portal_url: Option<&str>) -> Option<(PortalProfile, f64)> {
    const MIN_SCORE: f64 = 0.55;
    let profiles = list_profiles();
    find_similar_in_list(ssid, portal_url, &profiles, MIN_SCORE)
}

fn find_similar_in_list(
    ssid: &str,
    portal_url: Option<&str>,
    profiles: &[PortalProfile],
    min_score: f64,
) -> Option<(PortalProfile, f64)> {
    let mut best: Option<(PortalProfile, f64)> = None;
    for p in profiles {
        let score = score_similar_profile(ssid, portal_url, p);
        if score >= min_score && best.as_ref().is_none_or(|(_, bs)| score > *bs) {
            best = Some((p.clone(), score));
        }
    }
    best
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH").unwrap_or_default();
    env::split_paths(&path_var)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// Non-blocking desktop notification via FreeDesktop D-Bus (with kdialog/notify-send fallback).
pub fn notify_user(title: &str, message: &str) {
    if notify::notify_info(title, message).is_some() {
        return;
    }
    let title = title.to_string();
    let message = message.to_string();
    thread::spawn(move || {
        let child = if let Some(bin) = find_in_path("notify-send") {
            Command::new(bin)
                .args(["-a", "wifi-portal", &title, &message])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .ok()
        } else if let Some(bin) = find_in_path("kdialog") {
            Command::new(bin)
                .args(["--title", &title, "--passivepopup", &message, "6"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .ok()
        } else {
            None
        };
        if let Some(mut c) = child {
            let _ = c.wait();
        }
    });
}

const RECORDER_JS: &str = r##"
(() => {
  if (window.__wifiPortalRecorderInstalled) return;
  window.__wifiPortalRecorderInstalled = true;

  const RECORD_PASSWORDS = __RECORD_PASSWORDS__;

  function normText(s) {
    return (s || "").replace(/\s+/g, " ").trim().slice(0, 80);
  }

  function looksDynamicId(id) {
    if (!id || id.length > 48) return true;
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(id)) return true;
    if (/\d{6,}/.test(id)) return true;
    return false;
  }

  function buildCss(el) {
    if (!el || el.nodeType !== 1) return "";
    if (el.id && !looksDynamicId(el.id)) {
      return "#" + CSS.escape(el.id);
    }
    const parts = [];
    let cur = el;
    for (let depth = 0; cur && cur.nodeType === 1 && depth < 5; depth++) {
      let seg = cur.tagName.toLowerCase();
      if (cur.id && !looksDynamicId(cur.id)) {
        parts.unshift("#" + CSS.escape(cur.id));
        break;
      }
      if (cur.name && cur.tagName.toLowerCase() !== "div") {
        seg += `[name="${CSS.escape(cur.name)}"]`;
        parts.unshift(seg);
        break;
      }
      const parent = cur.parentElement;
      if (parent) {
        const siblings = Array.from(parent.children).filter(c => c.tagName === cur.tagName);
        if (siblings.length > 1) {
          seg += `:nth-of-type(${siblings.indexOf(cur) + 1})`;
        }
      }
      parts.unshift(seg);
      cur = parent;
    }
    return parts.join(" > ");
  }

  function interactiveTarget(raw) {
    if (!raw || raw.nodeType !== 1) return null;
    if (raw.tagName === "LABEL" && raw.control) {
      return raw.control;
    }
    const closest = raw.closest(
      'button, a, input, select, textarea, [role="button"], [role="checkbox"], [role="link"], [onclick], label'
    );
    if (closest) {
      if (closest.tagName === "LABEL" && closest.control) {
        return closest.control;
      }
      return closest;
    }
    return raw;
  }

  function describe(el) {
    const tag = (el.tagName || "").toLowerCase();
    const type = (el.getAttribute("type") || "").toLowerCase();
    let text = "";
    if (tag === "input" && (type === "submit" || type === "button" || type === "reset")) {
      text = normText(el.value);
    } else if (tag !== "input" && tag !== "textarea" && tag !== "select") {
      text = normText(el.innerText || el.textContent);
    }
    let hrefPath = "";
    if (tag === "a" && el.getAttribute("href")) {
      try {
        const u = new URL(el.href, location.href);
        hrefPath = u.pathname;
      } catch (_) {
        hrefPath = el.getAttribute("href") || "";
      }
    }
    return {
      tag,
      id: el.id && !looksDynamicId(el.id) ? el.id : "",
      name: el.getAttribute("name") || "",
      type,
      text,
      aria_label: normText(el.getAttribute("aria-label") || ""),
      placeholder: normText(el.getAttribute("placeholder") || ""),
      value_attr:
        tag === "input" && (type === "submit" || type === "button" || type === "radio" || type === "checkbox")
          ? normText(el.getAttribute("value") || el.value || "")
          : "",
      href_path: hrefPath,
      css: buildCss(el),
    };
  }

  function emit(payload) {
    try {
      if (location.protocol !== "http:" && location.protocol !== "https:") return;
      if (typeof window.__wifiPortalRecord === "function") {
        payload.page_host = location.host;
        payload.page_path = location.pathname;
        payload.ts = Date.now();
        window.__wifiPortalRecord(JSON.stringify(payload));
      }
    } catch (_) {}
  }

  let lastClickEl = null;
  let lastClickTs = 0;

  document.addEventListener(
    "click",
    (ev) => {
      if (!ev.isTrusted) return;
      const el = interactiveTarget(ev.target);
      if (!el) return;
      const tag = el.tagName.toLowerCase();
      const type = (el.getAttribute("type") || "").toLowerCase();

      const now = Date.now();
      if (el === lastClickEl && now - lastClickTs < 120) {
        return;
      }
      lastClickEl = el;
      lastClickTs = now;

      if (tag === "input" && (type === "checkbox" || type === "radio")) {
        setTimeout(() => {
          emit({
            kind: "check",
            checked: !!el.checked,
            target: describe(el),
          });
        }, 10);
        return;
      }

      if (tag === "select") return;

      emit({
        kind: "click",
        target: describe(el),
      });
    },
    true
  );

  function handleTextOrSelect(ev) {
    const el = ev.target;
    if (!el || el.nodeType !== 1) return;
    const tag = el.tagName.toLowerCase();
    const type = (el.getAttribute("type") || "").toLowerCase();
    if (tag === "input" && (type === "checkbox" || type === "radio" || type === "submit" || type === "button")) {
      return;
    }
    if (tag === "input" && type === "password" && !RECORD_PASSWORDS) {
      return;
    }
    if (tag === "select") {
      emit({ kind: "select", value: el.value, target: describe(el) });
      return;
    }
    if (tag === "input" || tag === "textarea") {
      emit({ kind: "input", value: el.value, target: describe(el) });
    }
  }

  document.addEventListener("input", handleTextOrSelect, true);
  document.addEventListener("change", handleTextOrSelect, true);
})();
"##;

const CAPTCHA_CHECK_JS: &str = r#"
(() => {
  const indicators = [
    'iframe[src*="recaptcha"]',
    'iframe[src*="hcaptcha"]',
    'iframe[src*="challenges.cloudflare.com"]',
    'iframe[src*="turnstile"]',
    '.g-recaptcha',
    '.h-captcha',
    '.cf-turnstile',
    'altcha-widget',
  ];
  for (const sel of indicators) {
    if (document.querySelector(sel)) return sel;
  }
  return "";
})()
"#;

fn build_action_js(action: &RecordedAction) -> String {
    let action_json = serde_json::to_string(action).unwrap_or_else(|_| "{}".into());
    format!(
        r#"
(() => {{
  const action = {action_json};
  const tgt = action.target || {{}};

  function normText(s) {{
    return (s || "").replace(/\s+/g, " ").trim().toLowerCase();
  }}

  function isVisible(el) {{
    if (!el || el.nodeType !== 1) return false;
    if (el.disabled) return false;
    const style = window.getComputedStyle(el);
    if (!style || style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity) === 0) {{
      return false;
    }}
    const r = el.getBoundingClientRect();
    return r.width > 1 && r.height > 1;
  }}

  function allDocs(rootDoc) {{
    const docs = [{{ doc: rootDoc, ox: 0, oy: 0 }}];
    for (const f of Array.from(rootDoc.querySelectorAll("iframe"))) {{
      try {{
        if (f.contentDocument) {{
          const fr = f.getBoundingClientRect();
          docs.push({{ doc: f.contentDocument, ox: fr.left, oy: fr.top }});
        }}
      }} catch (_) {{}}
    }}
    return docs;
  }}

  function scoreElement(el, doc) {{
    let score = 0;
    const tag = el.tagName.toLowerCase();
    const type = (el.getAttribute("type") || "").toLowerCase();

    if (tgt.id && el.id === tgt.id) score += 100;
    if (tgt.css) {{
      try {{ if (el.matches(tgt.css)) score += 80; }} catch (_) {{}}
    }}
    if (tgt.name && el.getAttribute("name") === tgt.name) {{
      score += 70;
      if (tgt.tag && tag === tgt.tag) score += 10;
    }}
    if (tgt.tag && tag === tgt.tag) score += 15;
    if (tgt.type && type === tgt.type) score += 20;

    let elText = "";
    if (tag === "input" && (type === "submit" || type === "button" || type === "reset")) {{
      elText = normText(el.value);
    }} else if (tag !== "input" && tag !== "textarea" && tag !== "select") {{
      elText = normText(el.innerText || el.textContent);
    }}
    const wantText = normText(tgt.text);
    if (wantText && elText) {{
      if (elText === wantText) score += 65;
      else if (elText.includes(wantText) || wantText.includes(elText)) score += 30;
    }}

    const wantAria = normText(tgt.aria_label);
    const elAria = normText(el.getAttribute("aria-label"));
    if (wantAria && elAria && wantAria === elAria) score += 55;

    const wantPlaceholder = normText(tgt.placeholder);
    const elPlaceholder = normText(el.getAttribute("placeholder"));
    if (wantPlaceholder && elPlaceholder && wantPlaceholder === elPlaceholder) score += 45;

    const wantVal = normText(tgt.value_attr);
    const elVal = normText(el.getAttribute("value") || el.value || "");
    if (wantVal && elVal && wantVal === elVal) score += 45;

    if (tgt.href_path && tag === "a" && el.getAttribute("href")) {{
      try {{
        const u = new URL(el.href, doc.location.href);
        if (u.pathname === tgt.href_path) score += 35;
      }} catch (_) {{}}
    }}
    return score;
  }}

  let best = null;
  let bestScore = 0;
  let bestOx = 0;
  let bestOy = 0;

  for (const {{ doc, ox, oy }} of allDocs(document)) {{
    if (tgt.css) {{
      try {{
        for (const el of Array.from(doc.querySelectorAll(tgt.css))) {{
          if (!isVisible(el)) continue;
          const sc = scoreElement(el, doc);
          if (sc > bestScore) {{ bestScore = sc; best = el; bestOx = ox; bestOy = oy; }}
        }}
      }} catch (_) {{}}
    }}
    const candidates = doc.querySelectorAll(
      'button, a, input, select, textarea, [role="button"], [role="checkbox"], [onclick], label'
    );
    for (const el of Array.from(candidates)) {{
      if (!isVisible(el)) continue;
      const sc = scoreElement(el, doc);
      if (sc > bestScore) {{ bestScore = sc; best = el; bestOx = ox; bestOy = oy; }}
    }}
  }}

  if (!best || bestScore < 45) {{
    return {{ found: false, score: bestScore }};
  }}

  best.scrollIntoView({{ block: "center", inline: "center", behavior: "instant" }});

  function setNativeValue(el, val) {{
    const proto =
      el.tagName === "TEXTAREA"
        ? HTMLTextAreaElement.prototype
        : el.tagName === "SELECT"
        ? HTMLSelectElement.prototype
        : HTMLInputElement.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, "value");
    if (desc && desc.set) desc.set.call(el, val);
    else el.value = val;
  }}

  if (action.kind === "input") {{
    best.focus();
    setNativeValue(best, action.value ?? "");
    best.dispatchEvent(new Event("input", {{ bubbles: true }}));
    best.dispatchEvent(new Event("change", {{ bubbles: true }}));
    return {{ found: true, done: true, score: bestScore }};
  }}

  if (action.kind === "select") {{
    best.focus();
    setNativeValue(best, action.value ?? "");
    best.dispatchEvent(new Event("change", {{ bubbles: true }}));
    return {{ found: true, done: true, score: bestScore }};
  }}

  if (action.kind === "check") {{
    const want = !!action.checked;
    if (!!best.checked !== want) {{
      const r = best.getBoundingClientRect();
      return {{ found: true, needClick: true, x: bestOx + r.left + r.width / 2, y: bestOy + r.top + r.height / 2, score: bestScore }};
    }}
    return {{ found: true, done: true, score: bestScore }};
  }}

  const r = best.getBoundingClientRect();
  return {{ found: true, needClick: true, x: bestOx + r.left + r.width / 2, y: bestOy + r.top + r.height / 2, score: bestScore }};
}})()
"#
    )
}

fn same_field(a: &RecordedAction, b: &RawEvent) -> bool {
    if a.page_host != b.page_host || a.page_path != b.page_path {
        return false;
    }
    if !a.target.id.is_empty() && a.target.id == b.target.id {
        return true;
    }
    if !a.target.name.is_empty() && a.target.name == b.target.name && a.target.tag == b.target.tag {
        return true;
    }
    !a.target.css.is_empty() && a.target.css == b.target.css
}

fn normalize_recorded_actions(raw_events: &[RawEvent]) -> Vec<RecordedAction> {
    let mut actions: Vec<RecordedAction> = Vec::new();
    let mut last_ts: Option<u64> = None;

    for ev in raw_events {
        if !matches!(ev.kind.as_str(), "click" | "input" | "check" | "select") {
            continue;
        }
        let delay_ms = last_ts.map(|p| ev.ts.saturating_sub(p)).unwrap_or(0);

        if ev.kind == "input" {
            if let Some(last) = actions.last_mut() {
                if last.kind == "input" && same_field(last, ev) {
                    last.value = Some(ev.value.clone().unwrap_or_default());
                    last_ts = Some(ev.ts);
                    continue;
                }
            }
            if let Some(last) = actions.last() {
                if last.kind == "click" && same_field(last, ev) {
                    actions.pop();
                }
            }
        }

        if ev.kind == "check" && delay_ms < 250 {
            if let Some(last) = actions.last_mut() {
                if last.kind == "check" && same_field(last, ev) {
                    last.checked = Some(ev.checked.unwrap_or(false));
                    last_ts = Some(ev.ts);
                    continue;
                }
            }
        }

        actions.push(RecordedAction {
            kind: ev.kind.clone(),
            delay_ms: delay_ms.min(5000),
            page_host: ev.page_host.clone(),
            page_path: ev.page_path.clone(),
            target: ev.target.clone(),
            value: if matches!(ev.kind.as_str(), "input" | "select") {
                Some(ev.value.clone().unwrap_or_default())
            } else {
                None
            },
            secret_ref: None,
            checked: if ev.kind == "check" {
                Some(ev.checked.unwrap_or(false))
            } else {
                None
            },
        });
        last_ts = Some(ev.ts);
    }

    actions
}

fn target_desc(t: &TargetDescriptor) -> &str {
    if !t.text.is_empty() {
        &t.text
    } else if !t.name.is_empty() {
        &t.name
    } else if !t.id.is_empty() {
        &t.id
    } else if !t.css.is_empty() {
        &t.css
    } else {
        &t.tag
    }
}

#[allow(clippy::too_many_arguments)]
pub fn record_portal_login<F, L>(
    wifi: &WifiInfo,
    portal_url: &str,
    check_url: &str,
    check_fn: Option<F>,
    browser_override: Option<&str>,
    record_passwords: bool,
    auto_close_on_online: bool,
    save_on_manual_close: bool,
    allow_loopback: bool,
    max_wait: Duration,
    log: L,
) -> (bool, Vec<RecordedAction>)
where
    F: Fn() -> bool,
    L: Fn(&str) + Send + Sync + 'static,
{
    let log = Arc::new(log);
    let dhcp = if wifi.iface.is_empty() {
        None
    } else {
        Some(get_dhcp_config(wifi))
    };
    let dns_servers = dhcp
        .as_ref()
        .map(|d| d.dns_servers.clone())
        .unwrap_or_default();
    let search_domains = dhcp
        .as_ref()
        .map(|d| d.search_domains.clone())
        .unwrap_or_default();

    let is_online = || -> bool {
        if let Some(ref f) = check_fn {
            f()
        } else {
            check_connectivity(wifi, check_url, Duration::from_secs(5), Some(&dns_servers)).status
                == ConnectivityStatus::Online
        }
    };

    log(&format!(
        "Opening isolated Wi-Fi browser for '{}' (recording your login steps)...",
        wifi.ssid
    ));
    if let Some(ref d) = dhcp {
        let dom = if d.search_domains.is_empty() {
            String::new()
        } else {
            format!(", domain={}", d.search_domains.join(","))
        };
        let dns_s = if d.dns_servers.is_empty() {
            "-".to_string()
        } else {
            d.dns_servers.join(",")
        };
        log(&format!("  Using raw DHCP DNS={dns_s}{dom}"));
    }

    notify_user(
        &format!("Wi-Fi Login Required: {}", wifi.ssid),
        "Complete login in the isolated browser window. Your clicks will be saved for automatic replay.",
    );

    let recorder_src = RECORDER_JS.replace(
        "__RECORD_PASSWORDS__",
        if record_passwords { "true" } else { "false" },
    );

    let raw_events: Arc<Mutex<Vec<RawEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let first_portal_url: Arc<Mutex<String>> = Arc::new(Mutex::new(portal_url.to_string()));
    let mut restored = false;

    let iface_opt = if wifi.iface.is_empty() {
        None
    } else {
        Some(wifi.iface.clone())
    };

    let Ok(proxy) = WifiSocksProxy::start(
        iface_opt,
        dns_servers.clone(),
        search_domains,
        allow_loopback,
        Duration::from_secs(10),
    ) else {
        log("Failed to start local SOCKS5 proxy.");
        return (false, Vec::new());
    };

    let browser = match BrowserSession::launch(
        false,
        true, // bare window (--app=<portal_url> on Chromium, userChrome.css on Firefox)
        Some(proxy.port),
        portal_url,
        browser_override,
        Duration::from_secs(15),
    ) {
        Ok(b) => b,
        Err(e) => {
            log(&format!("Failed to launch browser: {e}"));
            return (false, Vec::new());
        }
    };

    let raw_events_cb = raw_events.clone();
    let log_cb = log.clone();
    if let Err(e) = browser.install_recorder(&recorder_src, move |payload| {
        if let Ok(ev) = serde_json::from_str::<RawEvent>(payload) {
            log_cb(&format!(
                "  [recorded] {} -> {}",
                ev.kind,
                target_desc(&ev.target)
            ));
            raw_events_cb.lock().unwrap().push(ev);
        }
    }) {
        log(&format!("Warning: recorder setup failed: {e}"));
    }

    let first_url_cb = first_portal_url.clone();
    let initial_url_owned = portal_url.to_string();
    browser.on_top_url(move |u| {
        if u.starts_with("http") && !u.contains("generate_204") {
            let mut g = first_url_cb.lock().unwrap();
            if *g == initial_url_owned {
                *g = u.to_string();
            }
        }
    });

    if browser.kind == BrowserKind::Firefox {
        let _ = browser.navigate(portal_url);
    } else if let Ok(Value::String(cur)) = browser.evaluate("location.href", Duration::from_secs(2))
    {
        if cur.starts_with("chrome-error://") || cur == "about:blank" {
            let _ = browser.navigate(portal_url);
        }
    }

    let deadline = Instant::now() + max_wait;
    let mut next_probe = Instant::now() + Duration::from_secs(2);

    while Instant::now() < deadline && browser.is_alive() {
        if auto_close_on_online && Instant::now() >= next_probe {
            next_probe = Instant::now() + Duration::from_secs(2);
            if is_online() {
                restored = true;
                thread::sleep(Duration::from_secs(1));
                break;
            }
        }
        thread::sleep(Duration::from_millis(250));
    }

    drop(browser);
    drop(proxy);

    if !restored {
        restored = is_online();
    }

    let actions = normalize_recorded_actions(&raw_events.lock().unwrap());
    let saved_url = first_portal_url.lock().unwrap().clone();

    if !actions.is_empty() && (restored || save_on_manual_close) {
        match save_profile(&wifi.ssid, actions.clone(), &saved_url, &*log) {
            Ok(path) => {
                let prefix = if restored {
                    "Internet restored!"
                } else {
                    "Browser closed."
                };
                log(&format!(
                    "{prefix} Saved {} step(s) for '{}' -> {}",
                    actions.len(),
                    wifi.ssid,
                    path.display()
                ));
                notify_user(
                    &format!("Wi-Fi Profile Saved: {}", wifi.ssid),
                    &format!(
                        "Saved {} login step(s) for automatic replay next time.",
                        actions.len()
                    ),
                );
            }
            Err(e) => log(&format!("Failed saving profile: {e}")),
        }
    } else if restored {
        log(&format!(
            "Internet restored for '{}' (no clickable steps were recorded).",
            wifi.ssid
        ));
    } else {
        log(&format!(
            "Browser closed before internet was restored on '{}'.",
            wifi.ssid
        ));
    }

    (restored, actions)
}

#[allow(clippy::too_many_arguments)]
pub fn replay_portal_login<F, L>(
    wifi: &WifiInfo,
    profile: &PortalProfile,
    portal_url: &str,
    check_url: &str,
    check_fn: Option<F>,
    browser_override: Option<&str>,
    replay_timeout: Duration,
    allow_loopback: bool,
    log: L,
) -> bool
where
    F: Fn() -> bool,
    L: Fn(&str),
{
    if profile.actions.is_empty() {
        return false;
    }

    let dhcp = if wifi.iface.is_empty() {
        None
    } else {
        Some(get_dhcp_config(wifi))
    };
    let dns_servers = dhcp
        .as_ref()
        .map(|d| d.dns_servers.clone())
        .unwrap_or_default();
    let search_domains = dhcp
        .as_ref()
        .map(|d| d.search_domains.clone())
        .unwrap_or_default();

    let is_online = || -> bool {
        if let Some(ref f) = check_fn {
            f()
        } else {
            check_connectivity(wifi, check_url, Duration::from_secs(5), Some(&dns_servers)).status
                == ConnectivityStatus::Online
        }
    };

    log(&format!(
        "Attempting headless auto-login for '{}' ({} saved step(s), url={portal_url})...",
        wifi.ssid,
        profile.actions.len()
    ));

    let iface_opt = if wifi.iface.is_empty() {
        None
    } else {
        Some(wifi.iface.clone())
    };

    let Ok(proxy) = WifiSocksProxy::start(
        iface_opt,
        dns_servers.clone(),
        search_domains,
        allow_loopback,
        Duration::from_secs(10),
    ) else {
        log("Failed to start local SOCKS5 proxy.");
        return false;
    };

    let browser = match BrowserSession::launch(
        true,
        false,
        Some(proxy.port),
        "about:blank",
        browser_override,
        Duration::from_secs(15),
    ) {
        Ok(b) => b,
        Err(e) => {
            log(&format!("Failed to launch headless browser: {e}"));
            return false;
        }
    };

    let load_sig = WakeSignal::new();
    let nav_sig = WakeSignal::new();
    let load_cb = load_sig.clone();
    let nav_cb = nav_sig.clone();

    browser.on_load(move || load_cb.notify());
    browser.on_nav_started(move || nav_cb.notify());

    load_sig.clear();
    let _ = browser.navigate(portal_url);
    load_sig.wait(Some(Duration::from_secs(8)));
    thread::sleep(Duration::from_millis(600));

    let total = profile.actions.len();
    for (i, action) in profile.actions.iter().enumerate() {
        let idx = i + 1;
        if is_online() {
            log(&format!(
                "Internet already restored before step {idx}; headless auto-login succeeded for '{}'!",
                wifi.ssid
            ));
            notify_user(
                &format!("Wi-Fi Reconnected: {}", wifi.ssid),
                "Automatically completed captive portal login.",
            );
            return true;
        }

        if let Ok(Value::String(cap)) = browser.evaluate(CAPTCHA_CHECK_JS, Duration::from_secs(3)) {
            if !cap.is_empty() {
                log(&format!(
                    "CAPTCHA detected ({cap}); switching to interactive window."
                ));
                return false;
            }
        }

        if idx > 1 {
            // Form inputs/selects/checkboxes fire immediately; only pause briefly before a subsequent click
            // when the previous action did not already trigger a full page reload.
            let pause_ms = if action.kind == "click" {
                action.delay_ms.clamp(250, 1000)
            } else {
                50
            };
            thread::sleep(Duration::from_millis(pause_ms));
            if is_online() {
                log(&format!(
                    "Internet restored after step {}; skipping remaining step(s) for '{}'!",
                    idx - 1,
                    wifi.ssid
                ));
                notify_user(
                    &format!("Wi-Fi Reconnected: {}", wifi.ssid),
                    "Automatically completed captive portal login.",
                );
                return true;
            }
        }

        let mut resolved_action = action.clone();
        if let Some(ref secret_id) = action.secret_ref {
            match keyring::get_secret(&wifi.ssid, secret_id) {
                Ok(Some(secret)) => resolved_action.value = Some(secret),
                Ok(None) => {
                    log(&format!(
                        "  [replay {idx}/{total}] Keyring secret '{secret_id}' missing; aborting replay."
                    ));
                    return false;
                }
                Err(e) => {
                    log(&format!(
                        "  [replay {idx}/{total}] Keyring lookup failed ({e}); aborting replay."
                    ));
                    return false;
                }
            }
        }

        let step_deadline = Instant::now() + Duration::from_secs(8);
        let mut next_online_check = Instant::now() + Duration::from_millis(1200);
        let js = build_action_js(&resolved_action);
        let mut acted = false;

        while Instant::now() < step_deadline && browser.is_alive() {
            if let Ok(res) = browser.evaluate(&js, Duration::from_secs(5)) {
                if res.get("found").and_then(|v| v.as_bool()) == Some(true) {
                    log(&format!(
                        "  [replay {idx}/{total}] {} -> {}",
                        action.kind,
                        target_desc(&action.target)
                    ));
                    if res.get("needClick").and_then(|v| v.as_bool()) == Some(true) {
                        let x = res.get("x").and_then(|v| v.as_f64()).unwrap_or(0.0);
                        let y = res.get("y").and_then(|v| v.as_f64()).unwrap_or(0.0);
                        nav_sig.clear();
                        load_sig.clear();
                        let _ = browser.click_point(x, y);
                        nav_sig.wait(Some(Duration::from_millis(800)));
                        load_sig.wait(Some(Duration::from_secs(5)));
                        thread::sleep(Duration::from_millis(400));
                    }
                    acted = true;
                    break;
                }
            }
            if idx > 1 && Instant::now() >= next_online_check {
                next_online_check = Instant::now() + Duration::from_millis(1500);
                if is_online() {
                    log(&format!(
                        "Internet restored after step {}; skipping remaining step(s) for '{}'!",
                        idx - 1,
                        wifi.ssid
                    ));
                    notify_user(
                        &format!("Wi-Fi Reconnected: {}", wifi.ssid),
                        "Automatically completed captive portal login.",
                    );
                    return true;
                }
            }
            thread::sleep(Duration::from_millis(250));
        }

        if !acted {
            if idx > 1 && is_online() {
                log(&format!(
                    "Internet restored after step {}; headless auto-login succeeded for '{}'!",
                    idx - 1,
                    wifi.ssid
                ));
                notify_user(
                    &format!("Wi-Fi Reconnected: {}", wifi.ssid),
                    "Automatically completed captive portal login.",
                );
                return true;
            }
            let cur_url = browser
                .evaluate("location.href", Duration::from_secs(2))
                .ok()
                .and_then(|v| v.as_str().map(String::from))
                .unwrap_or_default();
            let cur_title = browser
                .evaluate("document.title", Duration::from_secs(2))
                .ok()
                .and_then(|v| v.as_str().map(String::from))
                .unwrap_or_default();
            log(&format!(
                "  [replay {idx}/{total}] Target element not found (page={cur_url:?}, title={cur_title:?}); aborting replay."
            ));
            return false;
        }
    }

    let deadline = Instant::now() + replay_timeout;
    while Instant::now() < deadline {
        if is_online() {
            log(&format!(
                "Headless auto-login succeeded for '{}'!",
                wifi.ssid
            ));
            notify_user(
                &format!("Wi-Fi Reconnected: {}", wifi.ssid),
                "Automatically completed captive portal login.",
            );
            return true;
        }
        thread::sleep(Duration::from_secs(1));
    }

    log(&format!(
        "Internet was not restored within {}s after replay.",
        replay_timeout.as_secs()
    ));
    false
}

pub fn open_dhcp_browser<L>(
    wifi: &WifiInfo,
    url: Option<&str>,
    use_gateway: bool,
    app_mode: bool,
    browser_override: Option<&str>,
    log: L,
) -> i32
where
    L: Fn(&str),
{
    let dhcp = get_dhcp_config(wifi);
    if dhcp.dns_servers.is_empty() {
        log(&format!(
            "Warning: no DHCP DNS servers found on {}.",
            wifi.iface
        ));
    }

    let start_url = if use_gateway {
        if dhcp.gateway.is_empty() {
            log(&format!("No DHCP gateway found on {}.", wifi.iface));
            return 1;
        }
        format!("http://{}/", dhcp.gateway)
    } else if let Some(u) = url {
        if u.contains("://") {
            u.to_string()
        } else {
            format!("http://{u}")
        }
    } else if !dhcp.captive_portal_uri.is_empty() {
        dhcp.captive_portal_uri.clone()
    } else {
        "http://neverssl.com/".to_string()
    };

    let dns_s = if dhcp.dns_servers.is_empty() {
        "(none)".into()
    } else {
        dhcp.dns_servers.join(", ")
    };
    let dom_s = if dhcp.search_domains.is_empty() {
        "(none)".into()
    } else {
        dhcp.search_domains.join(", ")
    };

    log(&format!(
        "Opening isolated DHCP browser on {} ({}):",
        wifi.iface, wifi.ssid
    ));
    log(&format!("  DHCP DNS:     {dns_s}"));
    log(&format!("  DHCP domains: {dom_s}"));
    log(&format!(
        "  DHCP gateway: {}",
        if dhcp.gateway.is_empty() {
            "(none)"
        } else {
            &dhcp.gateway
        }
    ));
    if !dhcp.dhcp_server.is_empty() {
        log(&format!("  DHCP server:  {}", dhcp.dhcp_server));
    }
    if !dhcp.captive_portal_uri.is_empty() {
        log(&format!("  DHCP portal:  {}", dhcp.captive_portal_uri));
    }
    log(&format!(
        "  Opening URL:  {start_url} (close browser window when finished)"
    ));

    let Ok(proxy) = WifiSocksProxy::start(
        Some(wifi.iface.clone()),
        dhcp.dns_servers,
        dhcp.search_domains,
        false,
        Duration::from_secs(10),
    ) else {
        log("Failed to start local SOCKS5 proxy.");
        return 1;
    };

    let browser = match BrowserSession::launch(
        false,
        app_mode,
        Some(proxy.port),
        &start_url,
        browser_override,
        Duration::from_secs(15),
    ) {
        Ok(b) => b,
        Err(e) => {
            log(&format!("Failed to launch browser: {e}"));
            return 1;
        }
    };

    if browser.kind == BrowserKind::Chromium {
        if let Ok(Value::String(cur)) = browser.evaluate("location.href", Duration::from_secs(2)) {
            if cur.starts_with("chrome-error://") || cur == "about:blank" {
                let _ = browser.navigate(&start_url);
            }
        }
    }

    while browser.is_alive() {
        thread::sleep(Duration::from_millis(300));
    }
    0
}

/// Headlessly replay learned logout actions on `logout_url` and verify Wi-Fi transitions to PORTAL.
#[allow(clippy::too_many_arguments)]
pub fn replay_portal_logout<F, L>(
    wifi: &WifiInfo,
    logout_url: &str,
    logout_actions: &[RecordedAction],
    check_url: &str,
    logged_out_fn: Option<F>,
    browser_override: Option<&str>,
    replay_timeout: Duration,
    allow_loopback: bool,
    log: L,
) -> bool
where
    F: Fn() -> bool,
    L: Fn(&str),
{
    let dhcp = if wifi.iface.is_empty() {
        None
    } else {
        Some(get_dhcp_config(wifi))
    };
    let dns_servers = dhcp
        .as_ref()
        .map(|d| d.dns_servers.clone())
        .unwrap_or_default();
    let search_domains = dhcp
        .as_ref()
        .map(|d| d.search_domains.clone())
        .unwrap_or_default();

    let is_logged_out = || -> bool {
        if let Some(ref f) = logged_out_fn {
            f()
        } else {
            check_connectivity(wifi, check_url, Duration::from_secs(5), Some(&dns_servers)).status
                == ConnectivityStatus::Portal
        }
    };

    log(&format!(
        "Attempting headless logout for '{}' ({} saved step(s), url={logout_url})...",
        wifi.ssid,
        logout_actions.len()
    ));

    let iface_opt = if wifi.iface.is_empty() {
        None
    } else {
        Some(wifi.iface.clone())
    };

    let Ok(proxy) = WifiSocksProxy::start(
        iface_opt,
        dns_servers.clone(),
        search_domains,
        allow_loopback,
        Duration::from_secs(10),
    ) else {
        log("Failed to start local SOCKS5 proxy.");
        return false;
    };

    let browser = match BrowserSession::launch(
        true,
        false,
        Some(proxy.port),
        "about:blank",
        browser_override,
        Duration::from_secs(15),
    ) {
        Ok(b) => b,
        Err(e) => {
            log(&format!("Failed to launch headless browser: {e}"));
            return false;
        }
    };

    let load_sig = WakeSignal::new();
    let nav_sig = WakeSignal::new();
    let load_cb = load_sig.clone();
    let nav_cb = nav_sig.clone();

    browser.on_load(move || load_cb.notify());
    browser.on_nav_started(move || nav_cb.notify());

    load_sig.clear();
    let _ = browser.navigate(logout_url);
    load_sig.wait(Some(Duration::from_secs(8)));
    thread::sleep(Duration::from_millis(500));

    let total = logout_actions.len();
    for (i, action) in logout_actions.iter().enumerate() {
        let idx = i + 1;
        if is_logged_out() {
            log(&format!("Headless logout succeeded for '{}'!", wifi.ssid));
            return true;
        }
        if idx > 1 {
            let pause_ms = if action.kind == "click" {
                action.delay_ms.clamp(250, 1000)
            } else {
                50
            };
            thread::sleep(Duration::from_millis(pause_ms));
            if is_logged_out() {
                log(&format!("Headless logout succeeded for '{}'!", wifi.ssid));
                return true;
            }
        }

        let step_deadline = Instant::now() + Duration::from_secs(8);
        let mut next_check = Instant::now() + Duration::from_millis(1200);
        let js = build_action_js(action);
        let mut acted = false;

        while Instant::now() < step_deadline && browser.is_alive() {
            if let Ok(res) = browser.evaluate(&js, Duration::from_secs(5)) {
                if res.get("found").and_then(|v| v.as_bool()) == Some(true) {
                    log(&format!(
                        "  [logout {idx}/{total}] {} -> {}",
                        action.kind,
                        target_desc(&action.target)
                    ));
                    if res.get("needClick").and_then(|v| v.as_bool()) == Some(true) {
                        let x = res.get("x").and_then(|v| v.as_f64()).unwrap_or(0.0);
                        let y = res.get("y").and_then(|v| v.as_f64()).unwrap_or(0.0);
                        nav_sig.clear();
                        load_sig.clear();
                        let _ = browser.click_point(x, y);
                        nav_sig.wait(Some(Duration::from_millis(800)));
                        load_sig.wait(Some(Duration::from_secs(5)));
                        thread::sleep(Duration::from_millis(400));
                    }
                    acted = true;
                    break;
                }
            }
            if idx > 1 && Instant::now() >= next_check {
                next_check = Instant::now() + Duration::from_millis(1500);
                if is_logged_out() {
                    log(&format!("Headless logout succeeded for '{}'!", wifi.ssid));
                    return true;
                }
            }
            thread::sleep(Duration::from_millis(250));
        }

        if !acted {
            if is_logged_out() {
                log(&format!("Headless logout succeeded for '{}'!", wifi.ssid));
                return true;
            }
            log(&format!(
                "  [logout {idx}/{total}] Target element not found; falling back to browser."
            ));
            return false;
        }
    }

    let deadline = Instant::now() + replay_timeout;
    while Instant::now() < deadline {
        if is_logged_out() {
            log(&format!("Headless logout succeeded for '{}'!", wifi.ssid));
            return true;
        }
        thread::sleep(Duration::from_secs(1));
    }

    log(&format!(
        "Hotspot did not log out within {}s after headless replay.",
        replay_timeout.as_secs()
    ));
    false
}

/// Open a bare isolated logout window, record user clicks, and save logout_url + actions if proved successful.
#[allow(clippy::too_many_arguments)]
pub fn record_portal_logout<F, L>(
    wifi: &WifiInfo,
    logout_url: &str,
    check_url: &str,
    logged_out_fn: Option<F>,
    browser_override: Option<&str>,
    allow_loopback: bool,
    max_wait: Duration,
    log: L,
) -> (bool, Vec<RecordedAction>)
where
    F: Fn() -> bool,
    L: Fn(&str) + Send + Sync + 'static,
{
    let log = Arc::new(log);
    let dhcp = if wifi.iface.is_empty() {
        None
    } else {
        Some(get_dhcp_config(wifi))
    };
    let dns_servers = dhcp
        .as_ref()
        .map(|d| d.dns_servers.clone())
        .unwrap_or_default();
    let search_domains = dhcp
        .as_ref()
        .map(|d| d.search_domains.clone())
        .unwrap_or_default();

    let is_logged_out = || -> bool {
        if let Some(ref f) = logged_out_fn {
            f()
        } else {
            check_connectivity(wifi, check_url, Duration::from_secs(5), Some(&dns_servers)).status
                == ConnectivityStatus::Portal
        }
    };

    log(&format!(
        "Opening bare Wi-Fi logout window for '{}' ({logout_url})...",
        wifi.ssid
    ));

    let recorder_src = RECORDER_JS.replace("__RECORD_PASSWORDS__", "false");
    let raw_events: Arc<Mutex<Vec<RawEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let mut logged_out = false;

    let iface_opt = if wifi.iface.is_empty() {
        None
    } else {
        Some(wifi.iface.clone())
    };

    let Ok(proxy) = WifiSocksProxy::start(
        iface_opt,
        dns_servers.clone(),
        search_domains,
        allow_loopback,
        Duration::from_secs(10),
    ) else {
        log("Failed to start local SOCKS5 proxy.");
        return (false, Vec::new());
    };

    let browser = match BrowserSession::launch(
        false,
        true,
        Some(proxy.port),
        logout_url,
        browser_override,
        Duration::from_secs(15),
    ) {
        Ok(b) => b,
        Err(e) => {
            log(&format!("Failed to launch browser: {e}"));
            return (false, Vec::new());
        }
    };

    let raw_events_cb = raw_events.clone();
    let log_cb = log.clone();
    if let Err(e) = browser.install_recorder(&recorder_src, move |payload| {
        if let Ok(ev) = serde_json::from_str::<RawEvent>(payload) {
            log_cb(&format!(
                "  [recorded logout] {} -> {}",
                ev.kind,
                target_desc(&ev.target)
            ));
            raw_events_cb.lock().unwrap().push(ev);
        }
    }) {
        log(&format!("Warning: logout recorder setup failed: {e}"));
    }

    if browser.kind == BrowserKind::Firefox {
        let _ = browser.navigate(logout_url);
    } else if let Ok(Value::String(cur)) = browser.evaluate("location.href", Duration::from_secs(2))
    {
        if cur.starts_with("chrome-error://") || cur == "about:blank" {
            let _ = browser.navigate(logout_url);
        }
    }

    let deadline = Instant::now() + max_wait;
    let mut next_probe = Instant::now() + Duration::from_millis(1500);

    while Instant::now() < deadline && browser.is_alive() {
        if Instant::now() >= next_probe {
            next_probe = Instant::now() + Duration::from_millis(1500);
            if is_logged_out() {
                logged_out = true;
                thread::sleep(Duration::from_millis(800));
                break;
            }
        }
        thread::sleep(Duration::from_millis(250));
    }

    drop(browser);
    drop(proxy);

    if !logged_out {
        logged_out = is_logged_out();
    }

    let actions = normalize_recorded_actions(&raw_events.lock().unwrap());
    if logged_out {
        match save_logout_profile(&wifi.ssid, logout_url, actions.clone()) {
            Ok(path) => {
                log(&format!(
                    "Logged out! Saved logout URL + {} step(s) for '{}' -> {}",
                    actions.len(),
                    wifi.ssid,
                    path.display()
                ));
            }
            Err(e) => log(&format!("Logged out, but failed saving logout steps: {e}")),
        }
    } else {
        log(&format!(
            "Window closed without confirming logout on '{}'; logout URL/steps were not saved.",
            wifi.ssid
        ));
    }

    (logged_out, actions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cdp::find_browser;
    use serde_json::json;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[test]
    fn normalizes_typing_and_preserves_double_click() {
        let tgt_input = TargetDescriptor {
            tag: "input".into(),
            id: "email".into(),
            name: "email".into(),
            r#type: "email".into(),
            css: "#email".into(),
            ..Default::default()
        };
        let tgt_btn = TargetDescriptor {
            tag: "button".into(),
            id: "go".into(),
            text: "Connect".into(),
            css: "#go".into(),
            ..Default::default()
        };
        let raw = vec![
            RawEvent {
                kind: "click".into(),
                ts: 1000,
                page_host: "portal.local".into(),
                page_path: "/login".into(),
                target: tgt_input.clone(),
                value: None,
                checked: None,
            },
            RawEvent {
                kind: "input".into(),
                ts: 1050,
                page_host: "portal.local".into(),
                page_path: "/login".into(),
                target: tgt_input.clone(),
                value: Some("a@".into()),
                checked: None,
            },
            RawEvent {
                kind: "input".into(),
                ts: 1120,
                page_host: "portal.local".into(),
                page_path: "/login".into(),
                target: tgt_input,
                value: Some("a@b.com".into()),
                checked: None,
            },
            RawEvent {
                kind: "click".into(),
                ts: 1500,
                page_host: "portal.local".into(),
                page_path: "/login".into(),
                target: tgt_btn.clone(),
                value: None,
                checked: None,
            },
            RawEvent {
                kind: "click".into(),
                ts: 2100,
                page_host: "portal.local".into(),
                page_path: "/login".into(),
                target: tgt_btn,
                value: None,
                checked: None,
            },
        ];

        let actions = normalize_recorded_actions(&raw);
        assert_eq!(actions.len(), 3);
        assert_eq!(actions[0].kind, "input");
        assert_eq!(actions[0].value.as_deref(), Some("a@b.com"));
        assert_eq!(actions[1].kind, "click");
        assert_eq!(actions[2].kind, "click");
    }

    #[test]
    fn e2e_self_contained_mock_portal_record_and_replay() {
        if find_browser(None).is_err() {
            println!("Skipping browser e2e test (no supported browser installed)");
            return;
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock portal");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let clicks = Arc::new(AtomicUsize::new(0));
        let unlocked = Arc::new(AtomicBool::new(false));
        let got_secret = Arc::new(AtomicBool::new(false));

        let stop_bg = stop.clone();
        let clicks_bg = clicks.clone();
        let unlocked_bg = unlocked.clone();
        let secret_bg = got_secret.clone();

        const HTML: &str = r#"<!doctype html>
<html><head><title>Hotel Wi-Fi</title></head><body>
  <h1>Hotel Guest Wi-Fi</h1>
  <input id="room" name="room" type="text" placeholder="Room">
  <input id="pass" name="pass" type="password" placeholder="Access code">
  <label><input id="agree" name="agree" type="checkbox"> Accept terms</label>
  <button id="connect" type="button">Connect</button>
  <script>
    let n = 0;
    document.getElementById("connect").addEventListener("click", () => {
      if (!document.getElementById("agree").checked) return;
      n += 1;
      const room = encodeURIComponent(document.getElementById("room").value);
      const pass = encodeURIComponent(document.getElementById("pass").value);
      fetch("/submit?n=" + n + "&room=" + room + "&pass=" + pass);
    });
  </script>
</body></html>"#;

        let server_thread = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        if path == "/generate_204" {
                            if unlocked_bg.load(Ordering::SeqCst) {
                                let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            } else {
                                let _ = sock.write_all(b"HTTP/1.1 302 Found\r\nLocation: /portal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            }
                        } else if path == "/portal" {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                HTML.len(),
                                HTML
                            );
                            let _ = sock.write_all(resp.as_bytes());
                        } else if path.starts_with("/submit") {
                            let c = clicks_bg.fetch_add(1, Ordering::SeqCst) + 1;
                            if path.contains("room=402") && path.contains("pass=hotel99") {
                                secret_bg.store(true, Ordering::SeqCst);
                            }
                            if c >= 2 && secret_bg.load(Ordering::SeqCst) {
                                unlocked_bg.store(true, Ordering::SeqCst);
                            }
                            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
                        } else {
                            let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let base = format!("http://127.0.0.1:{port}");

        // 1. Record user inputs via CDP recorder (room, password, checkbox, double-click Connect)
        let raw_events: Arc<Mutex<Vec<RawEvent>>> = Arc::new(Mutex::new(Vec::new()));
        {
            let browser = BrowserSession::launch(
                true,
                false,
                None,
                "about:blank",
                None,
                Duration::from_secs(15),
            )
            .expect("launch headless browser for recording");

            let loaded = WakeSignal::new();
            let l2 = loaded.clone();
            browser.on_load(move || l2.notify());

            let evs = raw_events.clone();
            let rec_js = RECORDER_JS.replace("__RECORD_PASSWORDS__", "true");
            browser
                .install_recorder(&rec_js, move |p| {
                    if let Ok(e) = serde_json::from_str::<RawEvent>(p) {
                        evs.lock().unwrap().push(e);
                    }
                })
                .unwrap();

            let t = Duration::from_secs(10);
            browser.navigate(&format!("{base}/generate_204")).unwrap();
            loaded.wait(Some(Duration::from_secs(8)));
            thread::sleep(Duration::from_millis(300));

            // Type room
            let pt = browser
                .evaluate("(() => { const r = document.getElementById('room').getBoundingClientRect(); return {x: r.left+5, y: r.top+5}; })()", t)
                .unwrap();
            browser
                .click_point(pt["x"].as_f64().unwrap(), pt["y"].as_f64().unwrap())
                .unwrap();
            for ch in "402".chars() {
                browser
                    .send(
                        "Input.dispatchKeyEvent",
                        Some(json!({"type": "char", "text": ch.to_string()})),
                        t,
                    )
                    .unwrap();
            }

            // Type password
            let pt = browser
                .evaluate("(() => { const r = document.getElementById('pass').getBoundingClientRect(); return {x: r.left+5, y: r.top+5}; })()", t)
                .unwrap();
            browser
                .click_point(pt["x"].as_f64().unwrap(), pt["y"].as_f64().unwrap())
                .unwrap();
            for ch in "hotel99".chars() {
                browser
                    .send(
                        "Input.dispatchKeyEvent",
                        Some(json!({"type": "char", "text": ch.to_string()})),
                        t,
                    )
                    .unwrap();
            }

            // Check terms box
            let pt = browser
                .evaluate("(() => { const r = document.getElementById('agree').getBoundingClientRect(); return {x: r.left+5, y: r.top+5}; })()", t)
                .unwrap();
            browser
                .click_point(pt["x"].as_f64().unwrap(), pt["y"].as_f64().unwrap())
                .unwrap();
            thread::sleep(Duration::from_millis(200));

            // Double-click Connect (450ms apart)
            let pt = browser
                .evaluate("(() => { const r = document.getElementById('connect').getBoundingClientRect(); return {x: r.left+10, y: r.top+10}; })()", t)
                .unwrap();
            browser
                .click_point(pt["x"].as_f64().unwrap(), pt["y"].as_f64().unwrap())
                .unwrap();
            thread::sleep(Duration::from_millis(450));
            browser
                .click_point(pt["x"].as_f64().unwrap(), pt["y"].as_f64().unwrap())
                .unwrap();
            thread::sleep(Duration::from_millis(400));
        }

        assert!(
            unlocked.load(Ordering::SeqCst),
            "recording clicks should unlock mock portal"
        );
        let actions = normalize_recorded_actions(&raw_events.lock().unwrap());
        assert_eq!(
            actions.len(),
            5,
            "expected room, pass, agree, click, click; got {actions:?}"
        );

        // 2. Reset mock portal and test headless replay
        clicks.store(0, Ordering::SeqCst);
        unlocked.store(false, Ordering::SeqCst);
        got_secret.store(false, Ordering::SeqCst);

        let mock_wifi = WifiInfo {
            iface: String::new(),
            device_path: String::new(),
            connection: "MockHotel".into(),
            ssid: "MockHotel".into(),
            security: "open".into(),
        };
        let profile = PortalProfile {
            ssid: "MockHotel".into(),
            created_at: now_iso(),
            updated_at: now_iso(),
            portal_url: format!("{base}/portal"),
            actions,
            logout_url: None,
            logout_actions: Vec::new(),
        };
        let u2 = unlocked.clone();
        let ok = replay_portal_login(
            &mock_wifi,
            &profile,
            &format!("{base}/generate_204"),
            &format!("{base}/generate_204"),
            Some(move || u2.load(Ordering::SeqCst)),
            None,
            Duration::from_secs(5),
            true,
            |m| println!("[test] {m}"),
        );
        stop.store(true, Ordering::Relaxed);
        let _ = server_thread.join();

        assert!(
            ok,
            "headless replay should unlock double-click hotel portal"
        );
        assert!(unlocked.load(Ordering::SeqCst));
        assert_eq!(clicks.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn e2e_two_click_profile_succeeds_when_only_one_click_needed_and_logout_replays() {
        if find_browser(None).is_err() {
            println!("Skipping browser e2e test (no supported browser installed)");
            return;
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock 1-click portal");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let online = Arc::new(AtomicBool::new(false));

        let stop_bg = stop.clone();
        let online_bg = online.clone();

        const LOGIN_HTML: &str = r#"<!doctype html><html><body>
          <a id="connect" href="/done">Connect</a>
        </body></html>"#;
        const DONE_HTML: &str = r#"<!doctype html><html><body><h1>Connected!</h1></body></html>"#;
        const LOGOUT_HTML: &str = r#"<!doctype html><html><body>
          <button id="logoutBtn" onclick="fetch('/do_logout').then(() => { document.body.innerText='Bye'; })">Logout</button>
        </body></html>"#;

        let server_thread = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        if path == "/login" {
                            let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", LOGIN_HTML.len(), LOGIN_HTML);
                            let _ = sock.write_all(resp.as_bytes());
                        } else if path == "/done" {
                            online_bg.store(true, Ordering::SeqCst);
                            let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", DONE_HTML.len(), DONE_HTML);
                            let _ = sock.write_all(resp.as_bytes());
                        } else if path == "/logout" {
                            let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", LOGOUT_HTML.len(), LOGOUT_HTML);
                            let _ = sock.write_all(resp.as_bytes());
                        } else if path == "/do_logout" {
                            online_bg.store(false, Ordering::SeqCst);
                            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
                        } else {
                            let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let base = format!("http://127.0.0.1:{port}");
        let mock_wifi = WifiInfo {
            iface: String::new(),
            device_path: String::new(),
            connection: "MockOneClick".into(),
            ssid: "MockOneClick".into(),
            security: "open".into(),
        };

        let click_connect = RecordedAction {
            kind: "click".into(),
            delay_ms: 1500,
            page_host: format!("127.0.0.1:{port}"),
            page_path: "/login".into(),
            target: TargetDescriptor {
                tag: "a".into(),
                id: "connect".into(),
                text: "Connect".into(),
                css: "#connect".into(),
                ..Default::default()
            },
            value: None,
            secret_ref: None,
            checked: None,
        };
        let profile = PortalProfile {
            ssid: "MockOneClick".into(),
            created_at: now_iso(),
            updated_at: now_iso(),
            portal_url: format!("{base}/login"),
            actions: vec![click_connect.clone(), click_connect],
            logout_url: Some(format!("{base}/logout")),
            logout_actions: vec![RecordedAction {
                kind: "click".into(),
                delay_ms: 0,
                page_host: format!("127.0.0.1:{port}"),
                page_path: "/logout".into(),
                target: TargetDescriptor {
                    tag: "button".into(),
                    id: "logoutBtn".into(),
                    text: "Logout".into(),
                    css: "#logoutBtn".into(),
                    ..Default::default()
                },
                value: None,
                secret_ref: None,
                checked: None,
            }],
        };

        let o2 = online.clone();
        let login_ok = replay_portal_login(
            &mock_wifi,
            &profile,
            &format!("{base}/login"),
            &format!("{base}/login"),
            Some(move || o2.load(Ordering::SeqCst)),
            None,
            Duration::from_secs(5),
            true,
            |m| println!("[test-1click] {m}"),
        );
        assert!(
            login_ok,
            "2-click profile should succeed when 1 click suffices"
        );
        assert!(online.load(Ordering::SeqCst));

        let o3 = online.clone();
        let logout_ok = replay_portal_logout(
            &mock_wifi,
            profile.logout_url.as_deref().unwrap(),
            &profile.logout_actions,
            &format!("{base}/login"),
            Some(move || !o3.load(Ordering::SeqCst)),
            None,
            Duration::from_secs(5),
            true,
            |m| println!("[test-logout] {m}"),
        );

        stop.store(true, Ordering::Relaxed);
        let _ = server_thread.join();

        assert!(logout_ok, "headless logout replay should log out cleanly");
        assert!(!online.load(Ordering::SeqCst));
    }

    #[test]
    fn fuzzy_matches_chain_ssids_and_skips_passwords() {
        let click_action = RecordedAction {
            kind: "click".into(),
            delay_ms: 0,
            page_host: "n519.network-auth.com".into(),
            page_path: "/splash/".into(),
            target: TargetDescriptor {
                tag: "a".into(),
                text: "Continue to the Internet".into(),
                css: "#continue > a".into(),
                ..Default::default()
            },
            value: None,
            secret_ref: None,
            checked: None,
        };
        let ferry = PortalProfile {
            ssid: "FerryPublicWiFi_VesselA".into(),
            created_at: now_iso(),
            updated_at: now_iso(),
            portal_url: "https://eu.network-auth.com/splash/".into(),
            actions: vec![click_action.clone()],
            logout_url: None,
            logout_actions: Vec::new(),
        };
        let hotel_with_pw = PortalProfile {
            ssid: "GrandHotel_Floor1".into(),
            created_at: now_iso(),
            updated_at: now_iso(),
            portal_url: "http://portal.hotel.example/login".into(),
            actions: vec![
                RecordedAction {
                    kind: "input".into(),
                    delay_ms: 0,
                    page_host: "portal.hotel.example".into(),
                    page_path: "/login".into(),
                    target: TargetDescriptor {
                        tag: "input".into(),
                        r#type: "password".into(),
                        name: "pass".into(),
                        ..Default::default()
                    },
                    value: None,
                    secret_ref: Some("deadbeef".into()),
                    checked: None,
                },
                click_action,
            ],
            logout_url: None,
            logout_actions: Vec::new(),
        };
        let generic_cafe = PortalProfile {
            ssid: "Cafe_WiFi".into(),
            created_at: now_iso(),
            updated_at: now_iso(),
            portal_url: "http://192.0.2.1/login.html".into(),
            actions: vec![RecordedAction {
                kind: "click".into(),
                delay_ms: 0,
                page_host: "192.0.2.1".into(),
                page_path: "/login.html".into(),
                target: TargetDescriptor {
                    tag: "a".into(),
                    text: "Connect".into(),
                    ..Default::default()
                },
                value: None,
                secret_ref: None,
                checked: None,
            }],
            logout_url: None,
            logout_actions: Vec::new(),
        };

        let profiles = vec![ferry, hotel_with_pw, generic_cafe];

        // Sister ferries and terminals should match FerryPublicWiFi_VesselA
        let (m1, s1) = find_similar_in_list(
            "FerryPublicWiFi_VesselB",
            Some("https://eu.network-auth.com/splash/abc"),
            &profiles,
            0.55,
        )
        .expect("sister vessel should fuzzy-match");
        assert_eq!(m1.ssid, "FerryPublicWiFi_VesselA");
        assert!(s1 >= 0.80, "expected high score, got {s1}");

        let (m2, _s2) = find_similar_in_list(
            "FerryPublicWiFi_Terminal",
            Some("https://eu.network-auth.com/splash/def"),
            &profiles,
            0.55,
        )
        .expect("ferry terminal should fuzzy-match");
        assert_eq!(m2.ssid, "FerryPublicWiFi_VesselA");

        // Password-protected hotel profile must NEVER be reused on another SSID
        assert!(
            find_similar_in_list("GrandHotel_Floor2", None, &profiles, 0.55).is_none(),
            "profiles with passwords must never be fuzzy-reused"
        );

        // Unrelated generic Wi-Fi name must NOT match Cafe_WiFi
        assert!(
            find_similar_in_list("Guest_WiFi", None, &profiles, 0.55).is_none(),
            "generic Wi-Fi names should not false-match"
        );
    }
}
