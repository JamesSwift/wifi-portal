//! Configuration file loader for ~/.config/wifi-portal/config.toml.

use std::env;
use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub iface: Option<String>,
    pub vpn_iface: Option<String>,
    pub browser: Option<String>,
    pub check_url: Option<String>,
    pub interval: Option<u64>,
    pub stall_seconds: Option<u32>,
    pub timeout: Option<f64>,
    pub replay_timeout: Option<f64>,
    pub cancel_cooldown: Option<u64>,
    pub open_only: Option<bool>,
    pub ignore_ssids: Vec<String>,
    pub record_passwords: Option<bool>,
    pub fuzzy_match: Option<bool>,
    pub verbose: Option<bool>,
}

pub fn config_path() -> PathBuf {
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("wifi-portal").join("config.toml");
        }
    }
    let home = env::var_os("HOME").unwrap_or_default();
    PathBuf::from(home)
        .join(".config")
        .join("wifi-portal")
        .join("config.toml")
}

pub fn load_config() -> AppConfig {
    let path = config_path();
    let Ok(raw) = fs::read_to_string(&path) else {
        return AppConfig::default();
    };
    match toml::from_str::<AppConfig>(&raw) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!(
                "Warning: failed to parse {}: {e} (using defaults)",
                path.display()
            );
            AppConfig::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_example_config() {
        let raw = r#"
            interval = 45
            stall_seconds = 3
            browser = "brave-browser"
            vpn_iface = "wg0"
            ignore_ssids = ["HomeWiFi", "Office"]
            record_passwords = true
        "#;
        let cfg: AppConfig = toml::from_str(raw).unwrap();
        assert_eq!(cfg.interval, Some(45));
        assert_eq!(cfg.stall_seconds, Some(3));
        assert_eq!(cfg.browser.as_deref(), Some("brave-browser"));
        assert_eq!(cfg.vpn_iface.as_deref(), Some("wg0"));
        assert_eq!(cfg.ignore_ssids, vec!["HomeWiFi", "Office"]);
        assert_eq!(cfg.record_passwords, Some(true));
    }
}
