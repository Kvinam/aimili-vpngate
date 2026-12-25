use crate::models::IpTypeMode;
use crate::util::{hash_password, random_hex, verify_password, write_private_text};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const PASSWORD_ITERATIONS: u32 = 50_000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub ui: UiSettings,
    pub proxy: ProxySettings,
    pub routing: RoutingSettings,
    pub multi_exit: MultiExitSettings,
    pub network: NetworkSettings,
    pub openvpn: OpenVpnSettings,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UiSettings {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password_salt: String,
    pub password_hash: String,
    pub session_ttl_secs: u64,
    pub trust_loopback: bool,
    pub initial_password_file: String,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 8787,
            username: "admin".to_string(),
            password_salt: String::new(),
            password_hash: String::new(),
            session_ttl_secs: 7 * 24 * 3600,
            trust_loopback: true,
            initial_password_file: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxySettings {
    pub main_host: String,
    pub main_port: u16,
    pub slot_host: String,
    pub slot_port_base: u16,
    pub username: String,
    pub password: String,
    pub max_connections: usize,
    pub connect_timeout_secs: u64,
    pub relay_idle_timeout_secs: u64,
    pub dns_cache_ttl_secs: u64,
    pub tunnel_dns_servers: Vec<String>,
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            main_host: "127.0.0.1".to_string(),
            main_port: 7928,
            slot_host: "127.0.0.1".to_string(),
            slot_port_base: 17928,
            username: String::new(),
            password: String::new(),
            max_connections: 256,
            connect_timeout_secs: 12,
            relay_idle_timeout_secs: 120,
            dns_cache_ttl_secs: 300,
            tunnel_dns_servers: vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()],
        }
    }
}

impl ProxySettings {
    pub fn slot_port(&self, slot: u32) -> u16 {
        (self.slot_port_base as u32 + slot).min(u16::MAX as u32) as u16
    }

    pub fn auth_pair(&self) -> Option<(String, String)> {
        if self.username.is_empty() {
            None
        } else {
            Some((self.username.clone(), self.password.clone()))
        }
    }

    pub fn tunnel_dns_ipv4(&self) -> Vec<std::net::Ipv4Addr> {
        self.tunnel_dns_servers
            .iter()
            .filter_map(|s| s.trim().parse().ok())
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingSettings {
    pub enabled: bool,
    pub mode: String,
    pub force_country: String,
    pub routing_ip_type: IpTypeMode,
    pub routing_isp: String,
    pub fixed_node_id: String,
    pub favorite_node_ids: Vec<String>,
    pub fav_fail_fallback: bool,
    pub discovery_countries: Vec<String>,
    pub auto_drift: bool,
    pub main_device: String,
    pub main_table: u32,
    pub main_mark: u32,
    pub check_interval_secs: u64,
    pub egress_fail_threshold: u32,
    pub bad_node_cooldown_secs: u64,
}

impl Default for RoutingSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: "auto".to_string(),
            force_country: String::new(),
            routing_ip_type: IpTypeMode::All,
            routing_isp: String::new(),
            fixed_node_id: String::new(),
            favorite_node_ids: Vec::new(),
            fav_fail_fallback: true,
            discovery_countries: Vec::new(),
            auto_drift: true,
            main_device: "tun0".to_string(),
            main_table: 100,
            main_mark: 0x100,
            check_interval_secs: 30,
            egress_fail_threshold: 2,
            bad_node_cooldown_secs: 600,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MultiExitSettings {
    pub active_slots: Vec<u32>,
    pub paused_slots: Vec<u32>,
    pub country: String,
    pub ip_type: IpTypeMode,
    pub isp: String,
    pub slot_country: BTreeMap<String, String>,
    pub slot_ip_type: BTreeMap<String, IpTypeMode>,
    pub slot_isp: BTreeMap<String, String>,
    pub pin: BTreeMap<String, String>,
    pub max_slots: u32,
    pub dev_base: u32,
    pub table_base: u32,
    pub check_interval_secs: u64,
    pub egress_check_interval_secs: u64,
    pub egress_fail_threshold: u32,
    pub bad_node_cooldown_secs: u64,
    pub prefer_tcp_on_nat64: bool,
    pub exclude_main_node: bool,
}

impl Default for MultiExitSettings {
    fn default() -> Self {
        Self {
            active_slots: Vec::new(),
            paused_slots: Vec::new(),
            country: String::new(),
            ip_type: IpTypeMode::Residential,
            isp: String::new(),
            slot_country: BTreeMap::new(),
            slot_ip_type: BTreeMap::new(),
            slot_isp: BTreeMap::new(),
            pin: BTreeMap::new(),
            max_slots: 16,
            dev_base: 120,
            table_base: 200,
            check_interval_secs: 30,
            egress_check_interval_secs: 45,
            egress_fail_threshold: 2,
            bad_node_cooldown_secs: 600,
            prefer_tcp_on_nat64: true,
            exclude_main_node: true,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkSettings {
    /// auto = detect IPv6-only from absence of IPv4 default route; ipv6_only = force DNS64/NAT64; dualstack = never force NAT64.
    pub mode: String,
    /// Optional manual NAT64 CIDR prefixes (for example "2001:67c:2960:6464::/96").
    pub nat64_prefixes: Vec<String>,
    /// Optional manual DNS64 IPv6 resolver IPs.
    pub dns64_servers: Vec<String>,
    pub api_urls: Vec<String>,
    /// merge = fetch sources concurrently and union deduplicated nodes; race = first valid source wins.
    pub fetch_mode: String,
    /// Once at least one source succeeded, max seconds to keep waiting for other sources in merge mode.
    pub api_merge_window_secs: u64,
    pub api_fetch_timeout_secs: u64,
    pub max_scan_rows: usize,
    pub fetch_interval_secs: u64,
    pub upstream_http_proxy: String,
}

impl Default for NetworkSettings {
    fn default() -> Self {
        Self {
            mode: "auto".to_string(),
            nat64_prefixes: Vec::new(),
            dns64_servers: Vec::new(),
            api_urls: vec![
                "https://www.vpngate.net/api/iphone/".to_string(),
                "https://openmili.github.io/aimili-vpngate/vpngate.csv".to_string(),
            ],
            fetch_mode: "merge".to_string(),
            api_merge_window_secs: 10,
            api_fetch_timeout_secs: 25,
            max_scan_rows: 300,
            fetch_interval_secs: 1260,
            upstream_http_proxy: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenVpnSettings {
    pub binary: String,
    pub username: String,
    pub password: String,
    pub ready_timeout_secs: u64,
    pub connect_timeout_secs: u64,
    pub probe_workers: usize,
    pub probe_batch_size: usize,
    pub tcp_prescreen_concurrency: usize,
    pub slot_dial_concurrency: usize,
}

impl Default for OpenVpnSettings {
    fn default() -> Self {
        Self {
            binary: "openvpn".to_string(),
            username: "vpn".to_string(),
            password: "vpn".to_string(),
            ready_timeout_secs: 25,
            connect_timeout_secs: 15,
            probe_workers: 4,
            probe_batch_size: 16,
            tcp_prescreen_concurrency: 32,
            slot_dial_concurrency: 2,
        }
    }
}

impl Settings {
    pub fn normalize(&mut self) {
        self.multi_exit.max_slots = self.multi_exit.max_slots.clamp(1, 64);
        self.multi_exit.dev_base = self.multi_exit.dev_base.clamp(100, 900);
        self.multi_exit.table_base = self.multi_exit.table_base.clamp(101, 60000);
        self.routing.main_table = self.routing.main_table.clamp(100, 60000);
        if self.routing.main_device.is_empty() {
            self.routing.main_device = "tun0".to_string();
        }
        if !matches!(
            self.routing.mode.as_str(),
            "auto" | "fixed_ip" | "fixed_region" | "favorites"
        ) {
            self.routing.mode = "auto".to_string();
        }
        if !matches!(
            self.network.mode.as_str(),
            "auto" | "ipv6_only" | "dualstack"
        ) {
            self.network.mode = "auto".to_string();
        }
        if !matches!(self.network.fetch_mode.as_str(), "merge" | "race") {
            self.network.fetch_mode = "merge".to_string();
        }
        self.network.api_merge_window_secs = self.network.api_merge_window_secs.clamp(3, 60);
        if self.network.max_scan_rows > 0 {
            self.network.max_scan_rows = self.network.max_scan_rows.clamp(20, 5000);
        }
        let mut clean_urls: Vec<String> = Vec::new();
        for u in &self.network.api_urls {
            let t = u.trim();
            if !(t.starts_with("http://") || t.starts_with("https://")) {
                continue;
            }
            if !clean_urls.iter().any(|x| x == t) {
                clean_urls.push(t.to_string());
            }
        }
        // Upstream stopped committing mirror/vpngate.csv to main (stale since 2026-11-27);
        // drop it when other sources exist so refreshes never pull month-old snapshots.
        const STALE_MAIN_MIRROR: &str =
            "https://raw.githubusercontent.com/OpenMili/aimili-vpngate/main/mirror/vpngate.csv";
        if clean_urls.len() > 1 {
            clean_urls.retain(|u| u != STALE_MAIN_MIRROR);
        }
        if clean_urls.is_empty() {
            clean_urls = NetworkSettings::default().api_urls;
        }
        self.network.api_urls = clean_urls;
        if self.proxy.tunnel_dns_ipv4().is_empty() {
            self.proxy.tunnel_dns_servers = vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()];
        }
        self.openvpn.ready_timeout_secs = self.openvpn.ready_timeout_secs.clamp(8, 120);
        self.openvpn.probe_workers = self.openvpn.probe_workers.clamp(1, 16);
        self.openvpn.probe_batch_size = self.openvpn.probe_batch_size.clamp(4, 32);
        self.openvpn.slot_dial_concurrency = self.openvpn.slot_dial_concurrency.clamp(1, 8);
        self.multi_exit
            .active_slots
            .retain(|&s| s < self.multi_exit.max_slots);
        self.multi_exit.active_slots.sort_unstable();
        self.multi_exit.active_slots.dedup();
        self.multi_exit
            .paused_slots
            .retain(|s| self.multi_exit.active_slots.contains(s));
        self.multi_exit.paused_slots.sort_unstable();
        self.multi_exit.paused_slots.dedup();
    }

    pub fn ensure_password(&mut self) -> Option<String> {
        if !self.ui.password_hash.is_empty() && !self.ui.password_salt.is_empty() {
            return None;
        }
        let generated = generate_password(16);
        self.ui.password_salt = random_hex(16);
        self.ui.password_hash =
            hash_password(&generated, &self.ui.password_salt, PASSWORD_ITERATIONS);
        Some(generated)
    }

    pub fn set_password(&mut self, password: &str) {
        self.ui.password_salt = random_hex(16);
        self.ui.password_hash =
            hash_password(password, &self.ui.password_salt, PASSWORD_ITERATIONS);
    }

    pub fn verify_password(&self, password: &str) -> bool {
        if self.ui.password_hash.is_empty() {
            return false;
        }
        verify_password(
            password,
            &self.ui.password_salt,
            &self.ui.password_hash,
            PASSWORD_ITERATIONS,
        )
    }

    pub fn set_credentials(&mut self, username: Option<&str>, password: &str) {
        if let Some(u) = username.map(str::trim).filter(|s| !s.is_empty()) {
            self.ui.username = u.to_string();
        }
        if !password.is_empty() {
            self.set_password(password);
        }
    }

    pub fn effective_slot_country(&self, slot: u32) -> String {
        self.multi_exit
            .slot_country
            .get(&slot.to_string())
            .filter(|v| !v.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| self.multi_exit.country.clone())
    }

    pub fn effective_slot_ip_type(&self, slot: u32) -> IpTypeMode {
        self.multi_exit
            .slot_ip_type
            .get(&slot.to_string())
            .copied()
            .unwrap_or(self.multi_exit.ip_type)
    }

    pub fn effective_slot_isp(&self, slot: u32) -> String {
        self.multi_exit
            .slot_isp
            .get(&slot.to_string())
            .filter(|v| !v.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| self.multi_exit.isp.clone())
    }

    pub fn public_json(&self) -> serde_json::Value {
        serde_json::json!({
            "ui": {
                "host": self.ui.host,
                "port": self.ui.port,
                "username": self.ui.username,
                "trust_loopback": self.ui.trust_loopback,
            },
            "proxy": {
                "main_host": self.proxy.main_host,
                "main_port": self.proxy.main_port,
                "slot_host": self.proxy.slot_host,
                "slot_port_base": self.proxy.slot_port_base,
                "proxy_auth_enabled": self.proxy.auth_pair().is_some(),
                "proxy_username": self.proxy.username,
                "max_connections": self.proxy.max_connections,
                "tunnel_dns_servers": self.proxy.tunnel_dns_servers,
                "dns_cache_ttl_secs": self.proxy.dns_cache_ttl_secs,
                "relay_idle_timeout_secs": self.proxy.relay_idle_timeout_secs,
            },
            "routing": self.routing,
            "multi_exit": self.multi_exit,
            "network": self.network,
            "openvpn": {
                "binary": self.openvpn.binary,
                "ready_timeout_secs": self.openvpn.ready_timeout_secs,
                "connect_timeout_secs": self.openvpn.connect_timeout_secs,
                "probe_workers": self.openvpn.probe_workers,
                "probe_batch_size": self.openvpn.probe_batch_size,
            },
        })
    }
}

fn generate_password(len: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    use rand::Rng;
    let mut rng = rand::rngs::OsRng;
    (0..len)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

#[derive(Debug, Clone)]
pub struct Paths {
    pub data_dir: PathBuf,
    pub config_file: PathBuf,
}

impl Paths {
    pub fn new(data_dir: PathBuf, config_file: PathBuf) -> Self {
        Self {
            data_dir,
            config_file,
        }
    }

    pub fn default_locations() -> Self {
        let config_file = std::env::var("AIMILI_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/etc/aimili/config.toml"));
        let data_dir = std::env::var("AIMILI_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/var/lib/aimili"));
        Self::new(data_dir, config_file)
    }

    pub fn configs_dir(&self) -> PathBuf {
        self.data_dir.join("configs")
    }
    pub fn runtime_dir(&self) -> PathBuf {
        self.data_dir.join("runtime")
    }
    pub fn nodes_file(&self) -> PathBuf {
        self.data_dir.join("nodes.json")
    }
    pub fn ip_cache_file(&self) -> PathBuf {
        self.data_dir.join("ip_cache.json")
    }
    pub fn snapshot_file(&self) -> PathBuf {
        self.data_dir.join("vpn_cache.csv")
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        for d in [&self.data_dir, &self.configs_dir(), &self.runtime_dir()] {
            std::fs::create_dir_all(d).with_context(|| format!("cannot create {}", d.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
            }
        }
        Ok(())
    }

    pub fn load_settings(&self) -> Result<Settings> {
        self.ensure_dirs()?;
        let mut settings = if self.config_file.exists() {
            let text = std::fs::read_to_string(&self.config_file)
                .with_context(|| format!("cannot read {}", self.config_file.display()))?;
            match toml::from_str::<Settings>(&text) {
                Ok(s) => s,
                Err(e) => {
                    let bak = self
                        .config_file
                        .with_extension(format!("toml.corrupt.{}", crate::models::now_ts() as u64));
                    let _ = std::fs::copy(&self.config_file, &bak);
                    return Err(anyhow!(
                        "配置解析失败 {}: {}",
                        self.config_file.display(),
                        e
                    ));
                }
            }
        } else {
            Settings::default()
        };
        let mut initial_pw = None;
        settings.normalize();
        if let Some(pw) = settings.ensure_password() {
            initial_pw = Some(pw);
        }
        if initial_pw.is_some() || !self.config_file.exists() {
            self.save_settings(&settings)?;
        }
        if let Some(pw) = initial_pw {
            let pw_file = self.data_dir.join("initial_admin_password.txt");
            write_private_text(&pw_file, &pw)?;
            settings.ui.initial_password_file = pw_file.to_string_lossy().to_string();
            self.save_settings(&settings)?;
        }
        Ok(settings)
    }

    pub fn save_settings(&self, settings: &Settings) -> Result<()> {
        self.ensure_dirs()?;
        let text = toml::to_string_pretty(settings).context("serialize settings")?;
        write_private_text(&self.config_file, &text)
    }
}

pub fn ensure_safe_table(table: u32) -> Result<u32> {
    if !(100..=60000).contains(&table) || matches!(table, 253..=255) {
        return Err(anyhow!(
            "refusing to touch non-private routing table {table}"
        ));
    }
    Ok(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_overrides_and_fallback_match_guli_semantics() {
        let mut s = Settings::default();
        s.multi_exit.country = "JP".to_string();
        s.multi_exit.isp = "softbank".to_string();
        s.multi_exit.ip_type = IpTypeMode::Residential;
        s.multi_exit.slot_country.insert("0".into(), "KR".into());
        s.multi_exit.slot_country.insert("1".into(), "".into());
        s.multi_exit
            .slot_ip_type
            .insert("2".into(), IpTypeMode::Hosting);
        assert_eq!(s.effective_slot_country(0), "KR");
        assert_eq!(s.effective_slot_country(1), "JP");
        assert_eq!(s.effective_slot_ip_type(0), IpTypeMode::Residential);
        assert_eq!(s.effective_slot_ip_type(2), IpTypeMode::Hosting);
        assert_eq!(s.effective_slot_isp(5), "softbank");
        s.multi_exit.slot_isp.insert("5".into(), "IIJ".into());
        assert_eq!(s.effective_slot_isp(5), "IIJ");
    }

    #[test]
    fn node_feed_settings_normalize_and_migrate() {
        let old_toml = r#"
[network]
api_urls = [
    "https://www.vpngate.net/api/iphone/",
    "https://openmili.github.io/aimili-vpngate/vpngate.csv",
    "https://raw.githubusercontent.com/OpenMili/aimili-vpngate/main/mirror/vpngate.csv",
]
"#;
        let mut s: Settings = toml::from_str(old_toml).unwrap();
        assert_eq!(s.network.fetch_mode, "merge");
        assert_eq!(s.network.api_merge_window_secs, 10);
        s.normalize();
        assert_eq!(s.network.api_urls.len(), 2);
        assert!(s
            .network
            .api_urls
            .iter()
            .all(|u| !u.contains("raw.githubusercontent.com/OpenMili")));

        s.network.api_urls = vec!["ftp://invalid".to_string(), "  ".to_string()];
        s.normalize();
        assert_eq!(s.network.api_urls, NetworkSettings::default().api_urls);

        s.network.api_urls = vec![
            "https://raw.githubusercontent.com/OpenMili/aimili-vpngate/main/mirror/vpngate.csv"
                .to_string(),
        ];
        s.normalize();
        assert_eq!(s.network.api_urls.len(), 1);

        s.network.fetch_mode = "bogus".to_string();
        s.network.api_merge_window_secs = 1;
        s.normalize();
        assert_eq!(s.network.fetch_mode, "merge");
        assert_eq!(s.network.api_merge_window_secs, 3);
        assert_eq!(Settings::default().openvpn.probe_batch_size, 16);
        s.openvpn.probe_batch_size = 100;
        s.normalize();
        assert_eq!(s.openvpn.probe_batch_size, 32);
    }

    #[test]
    fn settings_toml_roundtrip_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path().join("data"), dir.path().join("etc/config.toml"));
        let s = paths.load_settings().unwrap();
        assert!(paths.config_file.exists());
        assert!(!s.ui.password_hash.is_empty());
        let pw_file = std::path::Path::new(&s.ui.initial_password_file);
        let pw = std::fs::read_to_string(pw_file).unwrap();
        assert!(s.verify_password(&pw));
        assert!(!serde_json::to_string(&s.public_json())
            .unwrap()
            .contains(&pw));
        assert!(ensure_safe_table(100).is_ok());
        assert!(ensure_safe_table(254).is_err());
    }
}
