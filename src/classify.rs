use crate::dns::OuterNetwork;
use crate::models::{now_ts, Node};
use crate::util::atomic_write;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

pub const IP_CLASSIFICATION_VERSION: u32 = 6;
const IP_CACHE_TTL_SECS: f64 = 7.0 * 24.0 * 3600.0;
const RETRY_TTL_SECS: f64 = 300.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpCacheEntry {
    pub owner: String,
    pub asn: String,
    pub as_name: String,
    pub location: String,
    pub geo_country_short: String,
    pub ip_type: String,
    pub quality: String,
    pub is_proxy: bool,
    pub is_hosting: bool,
    pub is_mobile: bool,
    pub ip_type_reason: String,
    pub ip_type_sources: Vec<String>,
    pub classification_version: u32,
    pub cached_at: f64,
    pub retry_lookup: bool,
}

impl IpCacheEntry {
    pub fn is_fresh(&self, now: f64) -> bool {
        let ttl = if self.retry_lookup {
            RETRY_TTL_SECS
        } else {
            IP_CACHE_TTL_SECS
        };
        self.classification_version == IP_CLASSIFICATION_VERSION
            && now - self.cached_at >= 0.0
            && now - self.cached_at < ttl
    }

    pub fn apply_to(&self, node: &mut Node) {
        node.owner = self.owner.clone();
        node.asn = self.asn.clone();
        node.as_name = self.as_name.clone();
        node.location = self.location.clone();
        node.geo_country_short = self.geo_country_short.clone();
        node.ip_type = self.ip_type.clone();
        node.quality = self.quality.clone();
        node.is_proxy = self.is_proxy;
        node.is_hosting = self.is_hosting;
        node.is_mobile = self.is_mobile;
        node.ip_type_reason = self.ip_type_reason.clone();
    }
}

pub fn is_public_ip_str(s: &str) -> bool {
    if s.contains('%') {
        return false;
    }
    match s.trim().parse::<IpAddr>() {
        Ok(ip) => !ip.is_multicast() && !is_non_global(&ip),
        Err(_) => false,
    }
}

fn is_non_global(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.octets()[0] == 0
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6.to_canonical().is_ipv4()
                || v6.segments()[0] == 0x2001 && v6.segments()[1] == 0x0db8
        }
    }
}

fn json_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn json_bool(v: Option<&Value>) -> bool {
    v.and_then(|x| x.as_bool()).unwrap_or(false)
}

fn obj_field<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    v.get(k).filter(|x| !x.is_null())
}

pub fn parse_asn_number(s: &str) -> Option<u32> {
    let t = s.trim();
    let rest = t
        .strip_prefix("AS")
        .or_else(|| t.strip_prefix("as"))
        .unwrap_or(t);
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    let tail = rest[digits.len()..].chars().next();
    if let Some(ch) = tail {
        if !ch.is_whitespace() {
            return None;
        }
    }
    let n: u32 = digits.parse().ok()?;
    if n == 0 {
        None
    } else {
        Some(n)
    }
}

fn contains_word(text_lower: &str, word: &str) -> bool {
    let bytes = text_lower.as_bytes();
    let w = word.as_bytes();
    if w.is_empty() || bytes.len() < w.len() {
        return false;
    }
    for i in 0..=(bytes.len() - w.len()) {
        if &bytes[i..i + w.len()] == w {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let after = i + w.len();
            let after_ok = after >= bytes.len() || !bytes[after].is_ascii_alphanumeric();
            if before_ok && after_ok {
                return true;
            }
        }
    }
    false
}

pub fn provider_looks_datacenter(provider_text: &str) -> bool {
    let lower = provider_text.to_ascii_lowercase();
    for w in [
        "cloud",
        "colo",
        "colocation",
        "hosting",
        "server",
        "servers",
        "vps",
    ] {
        if contains_word(&lower, w) {
            return true;
        }
    }
    lower.contains("data center")
        || lower.contains("data-center")
        || lower.contains("datacenter")
        || lower.contains("softether")
}

/// Official VPN Gate organization / academic server operators (not home broadband).
/// SoftEther / University of Tsukuba runs official VPN Gate relays on institution server infrastructure
/// (AS36599, *.vpngate.open.ad.jp). Treat these as hosting/institutional so residential filters stay clean.
pub fn is_official_vpn_org(owner: &str, as_name: &str, asn: &str) -> bool {
    let o = owner.to_ascii_lowercase();
    let a = as_name.to_ascii_lowercase();
    o.contains("softether")
        || a.contains("softether")
        || o.contains("university of tsukuba")
        || a.contains("university of tsukuba")
        || parse_asn_number(asn) == Some(36599)
}

pub fn parse_ipquery_json(ip: &str, data: &Value) -> Option<IpCacheEntry> {
    if data.get("error").is_some() || json_bool(data.get("is_bogon")) {
        return None;
    }
    let reported_ip = json_str(data.get("ip"));
    if reported_ip.parse::<IpAddr>().ok()?.to_string() != ip {
        return None;
    }
    let isp = data.get("isp").filter(|v| v.is_object());
    let owner = obj_field(isp.unwrap_or(&Value::Null), "org")
        .or_else(|| obj_field(isp.unwrap_or(&Value::Null), "isp"))
        .map(|v| json_str(Some(v)))
        .unwrap_or_default();
    let asn = json_str(isp.and_then(|i| i.get("asn")));
    let risk = data.get("risk").filter(|v| v.is_object());
    let loc = data.get("location").filter(|v| v.is_object());
    let is_mobile = json_bool(risk.and_then(|r| r.get("is_mobile")));
    let is_hosting = json_bool(risk.and_then(|r| r.get("is_datacenter")));
    let is_proxy = json_bool(risk.and_then(|r| r.get("is_proxy")))
        || json_bool(risk.and_then(|r| r.get("is_vpn")))
        || json_bool(risk.and_then(|r| r.get("is_tor")));
    let isp_name_for_check = json_str(isp.and_then(|i| i.get("isp")));
    let (ip_type, reason) = if is_mobile {
        ("mobile", "secondary_mobile")
    } else if is_official_vpn_org(&owner, &isp_name_for_check, &asn) {
        ("hosting", "official_vpn_org_server")
    } else if is_hosting {
        ("hosting", "secondary_datacenter")
    } else if is_proxy && provider_looks_datacenter(&owner) {
        ("hosting", "proxy_provider_datacenter")
    } else {
        ("unknown", "network_type_unconfirmed")
    };
    let mut places = Vec::new();
    for k in ["country", "state", "city"] {
        if let Some(l) = loc {
            let s = json_str(l.get(k));
            if !s.is_empty() && !places.contains(&s) {
                places.push(s);
            }
        }
    }
    let cc = json_str(loc.and_then(|l| l.get("country_code"))).to_uppercase();
    let quality = if ip_type == "mobile" {
        "mobile"
    } else if ip_type == "hosting" {
        "datacenter"
    } else if is_proxy {
        "proxy"
    } else {
        "normal"
    };
    if owner.is_empty() && asn.is_empty() && places.is_empty() && ip_type == "unknown" {
        return None;
    }
    Some(IpCacheEntry {
        owner: owner.clone(),
        as_name: {
            let s = json_str(isp.and_then(|i| i.get("isp")));
            if s.is_empty() {
                owner.clone()
            } else {
                s
            }
        },
        asn,
        location: places.join(" · "),
        geo_country_short: cc,
        ip_type: ip_type.to_string(),
        quality: quality.to_string(),
        is_proxy,
        is_hosting: ip_type == "hosting" || is_hosting,
        is_mobile: ip_type == "mobile",
        ip_type_reason: reason.to_string(),
        ip_type_sources: vec!["ipquery.io".to_string()],
        classification_version: IP_CLASSIFICATION_VERSION,
        cached_at: now_ts(),
        retry_lookup: false,
    })
}
pub fn parse_ipapi_json(ip: &str, data: &Value) -> Option<IpCacheEntry> {
    if json_bool(data.get("error")) || json_bool(data.get("is_bogon")) {
        return None;
    }
    let reported_ip = json_str(data.get("ip"));
    if reported_ip.parse::<IpAddr>().ok()?.to_string() != ip {
        return None;
    }
    let owner = match data.get("company") {
        Some(Value::Object(m)) => json_str(m.get("name").or_else(|| m.get("domain"))),
        Some(Value::String(s)) => s.trim().to_string(),
        _ => String::new(),
    };
    let asn = match data.get("asn") {
        Some(Value::Object(m)) => json_str(m.get("asn").or_else(|| m.get("number"))),
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    };
    let loc = data
        .get("location")
        .filter(|v| v.is_object())
        .unwrap_or(data);
    let country = json_str(loc.get("country"));
    let region = {
        let s = json_str(loc.get("state"));
        if s.is_empty() {
            json_str(loc.get("region"))
        } else {
            s
        }
    };
    let city = json_str(loc.get("city"));
    let cc = json_str(loc.get("country_code")).to_uppercase();
    let mut places = Vec::new();
    for p in [country, region, city] {
        if !p.is_empty() && !places.contains(&p) {
            places.push(p);
        }
    }
    let is_mobile = json_bool(data.get("is_mobile")) || json_bool(data.get("mobile"));
    let is_hosting = json_bool(data.get("is_datacenter")) || json_bool(data.get("datacenter"));
    let is_proxy = json_bool(data.get("is_proxy"))
        || json_bool(data.get("proxy"))
        || json_bool(data.get("is_vpn"));
    let (ip_type, reason) = if is_mobile {
        ("mobile", "secondary_mobile")
    } else if is_official_vpn_org(&owner, &owner, &asn) {
        ("hosting", "official_vpn_org_server")
    } else if is_hosting {
        ("hosting", "secondary_datacenter")
    } else if is_proxy && provider_looks_datacenter(&owner) {
        ("hosting", "proxy_provider_datacenter")
    } else {
        ("unknown", "network_type_unconfirmed")
    };
    if owner.is_empty() && asn.is_empty() && places.is_empty() && ip_type == "unknown" {
        return None;
    }
    let quality = if ip_type == "mobile" {
        "mobile"
    } else if ip_type == "hosting" {
        "datacenter"
    } else if is_proxy {
        "proxy"
    } else {
        "normal"
    };
    Some(IpCacheEntry {
        as_name: owner.clone(),
        owner,
        asn,
        location: places.join(" · "),
        geo_country_short: cc,
        ip_type: ip_type.to_string(),
        quality: quality.to_string(),
        is_proxy,
        is_hosting: is_hosting || ip_type == "hosting",
        is_mobile,
        ip_type_reason: reason.to_string(),
        ip_type_sources: vec!["ipapi.is".to_string()],
        classification_version: IP_CLASSIFICATION_VERSION,
        cached_at: now_ts(),
        retry_lookup: false,
    })
}

fn asn_category_from_json(val: &Value, expected_asn: u32) -> Option<String> {
    let meta = val.get("metadata")?.as_object()?;
    let asn_ok = val
        .get("asn")
        .and_then(|v| v.as_u64())
        .map(|n| n == expected_asn as u64)
        .unwrap_or(true);
    if !asn_ok {
        return None;
    }
    meta.get("category")
        .and_then(|c| c.as_str())
        .map(|s| s.trim().to_string())
}

struct ClassifierInner {
    cache: HashMap<String, IpCacheEntry>,
    cooldowns: HashMap<String, Instant>,
}

#[derive(Clone)]
pub struct IpClassifier {
    inner: Arc<Mutex<ClassifierInner>>,
    path: PathBuf,
    http: reqwest::Client,
}

impl IpClassifier {
    pub fn new(
        cache_path: PathBuf,
        outer: &OuterNetwork,
        fetch_timeout_secs: u64,
    ) -> anyhow::Result<Self> {
        let http = outer.reqwest_client(fetch_timeout_secs.max(6), 5, "")?;
        Ok(Self {
            inner: Arc::new(Mutex::new(Self::load_cache(&cache_path))),
            path: cache_path,
            http,
        })
    }

    fn load_cache(path: &PathBuf) -> ClassifierInner {
        let mut cache: HashMap<String, IpCacheEntry> = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        cache.retain(|_, e| e.classification_version == IP_CLASSIFICATION_VERSION);
        ClassifierInner {
            cache,
            cooldowns: HashMap::new(),
        }
    }

    pub fn cached_entry(&self, ip: &str) -> Option<IpCacheEntry> {
        let now = now_ts();
        let inner = self.inner.lock().unwrap();
        inner.cache.get(ip).filter(|e| e.is_fresh(now)).cloned()
    }

    pub fn apply_cached_to_nodes(&self, nodes: &mut [Node]) -> usize {
        let mut applied = 0;
        for n in nodes.iter_mut() {
            let ip = if n.ip.is_empty() {
                &n.remote_host
            } else {
                &n.ip
            };
            if let Some(e) = self.cached_entry(ip) {
                e.apply_to(n);
                applied += 1;
            }
        }
        applied
    }

    fn in_cooldown(&self, host: &str) -> bool {
        self.inner
            .lock()
            .unwrap()
            .cooldowns
            .get(host)
            .map(|until| *until > Instant::now())
            .unwrap_or(false)
    }

    fn set_cooldown(&self, host: &str, secs: u64) {
        self.inner
            .lock()
            .unwrap()
            .cooldowns
            .insert(host.to_string(), Instant::now() + Duration::from_secs(secs));
    }

    fn handle_http_cooldown(&self, host: &str, status: u16, retry_after: Option<&str>) {
        let secs = match status {
            429 => retry_after
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(300)
                .max(60),
            403 => 86400,
            s if s >= 500 => 30,
            _ => 0,
        };
        if secs > 0 {
            self.set_cooldown(host, secs);
        }
    }

    async fn fetch_json(&self, url: &str, host: &str) -> Option<Value> {
        if self.in_cooldown(host) {
            return None;
        }
        match self
            .http
            .get(url)
            .header("Accept", "application/json")
            .send()
            .await
        {
            Ok(resp) => {
                let status = resp.status().as_u16();
                if status != 200 {
                    let ra = resp
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string());
                    self.handle_http_cooldown(host, status, ra.as_deref());
                    return None;
                }
                match resp.text().await {
                    Ok(t) if t.len() <= 512 * 1024 => serde_json::from_str::<Value>(&t).ok(),
                    _ => None,
                }
            }
            Err(_) => {
                self.set_cooldown(host, 15);
                None
            }
        }
    }

    pub async fn lookup_one(&self, ip: &str) -> Option<IpCacheEntry> {
        if !is_public_ip_str(ip) {
            return None;
        }
        if let Some(cached) = self.cached_entry(ip) {
            return Some(cached);
        }
        let mut entry = self
            .fetch_json(
                &format!("https://api.ipquery.io/{ip}?format=json"),
                "api.ipquery.io",
            )
            .await
            .and_then(|v| parse_ipquery_json(ip, &v));
        if entry.is_none() {
            entry = self
                .fetch_json(&format!("https://api.ipapi.is/?q={ip}"), "api.ipapi.is")
                .await
                .and_then(|v| parse_ipapi_json(ip, &v));
        }
        let mut e = entry?;
        if e.ip_type == "unknown" || e.ip_type.is_empty() {
            if let Some(asn_num) = parse_asn_number(&e.asn) {
                let cat_url = format!("https://raw.githubusercontent.com/ipverse/as-ip-blocks/master/as/{asn_num}/aggregated.json");
                if let Some(val) = self.fetch_json(&cat_url, "raw.githubusercontent.com").await {
                    if let Some(cat) = asn_category_from_json(&val, asn_num) {
                        e.ip_type_sources.push("ipverse/as-ip-blocks".to_string());
                        if cat == "hosting" {
                            e.ip_type = "hosting".to_string();
                            e.ip_type_reason = "asn_hosting".to_string();
                            e.is_hosting = true;
                            e.quality = "datacenter".to_string();
                            e.retry_lookup = false;
                        } else if cat == "education_research" {
                            e.ip_type = "hosting".to_string();
                            e.ip_type_reason = "asn_education_research".to_string();
                            e.is_hosting = true;
                            e.quality = "datacenter".to_string();
                            e.retry_lookup = false;
                        } else if cat == "isp" {
                            e.ip_type = "residential".to_string();
                            e.ip_type_reason = "asn_isp".to_string();
                            e.retry_lookup = false;
                        }
                    }
                }
            }
        }
        e.retry_lookup = e.ip_type == "unknown" || e.ip_type.is_empty();
        e.cached_at = now_ts();
        Some(e)
    }

    pub async fn enrich_batch(
        &self,
        nodes: &mut [Node],
        priority_indices: &[usize],
        max_lookups: usize,
    ) -> usize {
        self.apply_cached_to_nodes(nodes);
        let mut wanted: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        for &idx in priority_indices {
            if idx >= nodes.len() {
                continue;
            }
            let n = &nodes[idx];
            let ip = if n.ip.is_empty() {
                &n.remote_host
            } else {
                &n.ip
            };
            if !is_public_ip_str(ip) {
                continue;
            }
            if self.cached_entry(ip).is_some() {
                continue;
            }
            if seen.insert(ip.clone()) {
                wanted.push(ip.clone());
                if wanted.len() >= max_lookups {
                    break;
                }
            }
        }
        if wanted.is_empty() {
            return 0;
        }
        let sem = Arc::new(Semaphore::new(4));
        let mut set = tokio::task::JoinSet::new();
        for ip in wanted {
            let this = self.clone();
            let sem_c = sem.clone();
            set.spawn(async move {
                let Ok(_permit) = sem_c.acquire_owned().await else {
                    return (ip, None);
                };
                let entry = this.lookup_one(&ip).await;
                (ip, entry)
            });
        }
        let mut count = 0usize;
        let mut dirty = false;
        while let Some(joined) = set.join_next().await {
            if let Ok((ip, Some(entry))) = joined {
                {
                    let mut guard = self.inner.lock().unwrap();
                    guard.cache.insert(ip.clone(), entry.clone());
                }
                for n in nodes.iter_mut() {
                    let nip = if n.ip.is_empty() {
                        &n.remote_host
                    } else {
                        &n.ip
                    };
                    if nip == &ip {
                        entry.apply_to(n);
                    }
                }
                count += 1;
                dirty = true;
            }
        }
        if dirty {
            let snapshot = self.inner.lock().unwrap().cache.clone();
            if let Ok(text) = serde_json::to_string(&snapshot) {
                let _ = atomic_write(&self.path, text.as_bytes(), 0o600);
            }
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipquery_and_ipapi_classification_match_openmili_rules() {
        let q: Value = serde_json::from_str(r#"{"ip":"1.1.1.1","isp":{"asn":"AS13335","org":"Cloudflare, Inc.","isp":"Cloudflare, Inc."},"location":{"country":"Australia","country_code":"au","state":"Queensland","city":"Brisbane"},"risk":{"is_mobile":false,"is_datacenter":true,"is_proxy":false}}"#).unwrap();
        let e = parse_ipquery_json("1.1.1.1", &q).unwrap();
        assert_eq!(e.ip_type, "hosting");
        assert_eq!(e.geo_country_short, "AU");
        assert_eq!(e.quality, "datacenter");

        let r: Value = serde_json::from_str(r#"{"ip":"1.1.1.1","company":"Example Telecom","asn":"AS12345 Example","location":{"country":"Japan","region":"Tokyo","city":"Chiyoda","country_code":"JP"}}"#).unwrap();
        let e2 = parse_ipapi_json("1.1.1.1", &r).unwrap();
        assert_eq!(e2.ip_type, "unknown");
        assert_eq!(parse_asn_number(&e2.asn), Some(12345));
        assert_eq!(parse_asn_number("AS13335 Cloudflare, Inc."), Some(13335));
        assert_eq!(parse_asn_number("AS0"), None);
    }

    #[test]
    fn datacenter_word_boundary_matching() {
        assert!(provider_looks_datacenter("SoftEther VPN server"));
        assert!(provider_looks_datacenter("Amazon Cloud Front"));
        assert!(provider_looks_datacenter("VPS provider"));
        assert!(!provider_looks_datacenter("Cloudnet Residential Fiber ISP"));
        assert!(!provider_looks_datacenter("Neuvpsnet Telecom"));
    }
}

#[cfg(test)]
mod official_org_tests {
    use super::*;

    #[test]
    fn softether_tsukuba_classified_consistently_hosting_from_both_sources() {
        let q: Value = serde_json::from_str(r#"{"ip":"219.100.37.50","isp":{"asn":"AS36599","org":"SoftEther Telecommunication Research Institute, LLC","isp":"SoftEther Telecommunication Research Institute, LLC"},"location":{"country":"Japan","country_code":"JP","city":"Tokyo","state":"Tokyo"},"risk":{"is_mobile":false,"is_vpn":false,"is_tor":false,"is_proxy":false,"is_datacenter":false,"risk_score":0}}"#).unwrap();
        let e1 = parse_ipquery_json("219.100.37.50", &q).unwrap();
        assert_eq!(e1.ip_type, "hosting");
        assert_eq!(e1.ip_type_reason, "official_vpn_org_server");
        assert!(e1.is_hosting);
        let mut q2 = q.clone();
        q2["ip"] = Value::String("219.100.37.207".to_string());
        let e_other = parse_ipquery_json("219.100.37.207", &q2).unwrap();
        assert_eq!(e1.ip_type, e_other.ip_type);

        let a: Value = serde_json::from_str(r#"{"ip":"219.100.37.50","is_bogon":false,"company":"SoftEther Corporation Academic Communication Division (OPEN Project)","asn":"AS36599 SoftEther Telecommunication Research Institute, LLC","city":"Ushiku","region":"Ibaraki","country":"Japan"}"#).unwrap();
        let e2 = parse_ipapi_json("219.100.37.50", &a).unwrap();
        assert_eq!(e2.ip_type, "hosting");
        assert_eq!(e2.ip_type_reason, "official_vpn_org_server");

        assert!(!is_official_vpn_org(
            "Korea Telecom",
            "Korea Telecom",
            "AS4766"
        ));
        assert!(is_official_vpn_org(
            "SoftEther Telecommunication Research Institute, LLC",
            "",
            "AS36599"
        ));
    }
}
