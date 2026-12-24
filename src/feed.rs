use crate::country::translate_country;
use crate::models::{now_ts, safe_name, Node};
use crate::openvpn::parse_openvpn_meta;
use crate::util::{atomic_write, write_private_text};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use tokio::task::JoinSet;
use tokio::time::Duration;

pub fn decode_config_b64(encoded: &str) -> Result<String> {
    let clean: String = encoded.chars().filter(|c| !c.is_whitespace()).collect();
    let raw = base64::engine::general_purpose::STANDARD
        .decode(&clean)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&clean))
        .context("base64 decode failed")?;
    Ok(String::from_utf8_lossy(&raw).to_string())
}

pub type ParsedRows = Vec<BTreeMap<String, String>>;

pub fn parse_vpngate_rows(text: &str) -> Result<(ParsedRows, Vec<String>)> {
    // Keep exact CSV lines but drop VPNGate '*' banner/footer lines.
    let clean_lines: Vec<String> = text
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('*'))
        .map(|l| l.to_string())
        .collect();
    if clean_lines.is_empty() {
        bail!("empty node feed");
    }
    let joined = clean_lines.join("\n");
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(joined.as_bytes());
    let mut iter = rdr.records();
    let first = iter
        .next()
        .ok_or_else(|| anyhow!("missing CSV header row"))??;
    let headers: Vec<String> = first
        .iter()
        .enumerate()
        .map(|(i, h)| {
            if i == 0 {
                h.trim().trim_start_matches('#').trim().to_string()
            } else {
                h.trim().to_string()
            }
        })
        .collect();
    if !headers.iter().any(|h| h == "IP")
        || !headers.iter().any(|h| h == "OpenVPN_ConfigData_Base64")
    {
        bail!("CSV missing required VPNGate columns (IP / OpenVPN_ConfigData_Base64)");
    }
    let mut out = Vec::new();
    for rec in iter {
        let rec = match rec {
            Ok(r) => r,
            Err(_) => continue,
        };
        if rec.len() < 5 {
            continue;
        }
        let mut map = BTreeMap::new();
        for (i, h) in headers.iter().enumerate() {
            map.insert(h.clone(), rec.get(i).unwrap_or("").to_string());
        }
        if !map.get("IP").map(|s| !s.trim().is_empty()).unwrap_or(false) {
            continue;
        }
        out.push(map);
        if out.len() >= 5000 {
            break;
        }
    }
    Ok((out, headers))
}

pub fn valid_snapshot_rows(
    text: &str,
    max_rows: usize,
    discovery_countries: &[String],
) -> Result<(Vec<Node>, usize)> {
    let (rows, _headers) = parse_vpngate_rows(text)?;
    let mut nodes = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let total_rows = rows.len();
    for row in rows {
        if max_rows > 0 && nodes.len() >= max_rows {
            break;
        }
        let country_short = row.get("CountryShort").cloned().unwrap_or_default();
        if !discovery_countries.is_empty() {
            let dc: Vec<String> = discovery_countries
                .iter()
                .map(|c| c.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
                .collect();
            if !dc.is_empty() && !dc.contains(&country_short.trim().to_ascii_uppercase()) {
                continue;
            }
        }
        let b64 = row
            .get("OpenVPN_ConfigData_Base64")
            .map(|s| s.as_str())
            .unwrap_or("");
        if b64.is_empty() {
            continue;
        }
        let Ok(cfg_text) = decode_config_b64(b64) else {
            continue;
        };
        if !cfg_text.contains("remote")
            || !cfg_text.contains("<ca>") && !cfg_text.contains("BEGIN CERTIFICATE")
        {
            continue;
        }
        let ip = row.get("IP").cloned().unwrap_or_default();
        let country_long = row.get("CountryLong").cloned().unwrap_or_default();
        let meta = parse_openvpn_meta(&cfg_text, &ip);
        let proto_clean = if meta.proto.contains("tcp") {
            "tcp"
        } else if meta.proto.contains("udp") {
            "udp"
        } else {
            &meta.proto
        };
        let id = safe_name(&format!(
            "{}_{}_{}_{}",
            if country_short.is_empty() {
                "XX"
            } else {
                &country_short
            },
            if ip.is_empty() {
                &meta.remote_host
            } else {
                &ip
            },
            meta.remote_port,
            proto_clean
        ));
        if !seen_ids.insert(id.clone()) {
            continue;
        }
        let parse_i64 = |k: &str| {
            row.get(k)
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(0)
        };
        let speed = row
            .get("Speed")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        nodes.push(Node {
            id,
            country: translate_country(&country_long),
            country_short: country_short.to_uppercase(),
            host_name: row.get("HostName").cloned().unwrap_or_default(),
            ip: if ip.is_empty() {
                meta.remote_host.clone()
            } else {
                ip
            },
            score: parse_i64("Score"),
            ping: parse_i64("Ping"),
            speed,
            sessions: parse_i64("NumVpnSessions"),
            owner: String::new(),
            asn: String::new(),
            as_name: String::new(),
            location: String::new(),
            ip_type: String::new(),
            quality: String::new(),
            is_proxy: false,
            is_hosting: false,
            is_mobile: false,
            geo_country_short: String::new(),
            ip_type_reason: String::new(),
            latency_ms: parse_i64("Ping").max(0) as u64,
            tcp_rtt_ms: 0,
            tcp_rtt_status: String::new(),
            tcp_rtt_at: 0.0,
            probe_exit_ip: String::new(),
            proto: proto_clean.to_string(),
            remote_host: meta.remote_host,
            remote_port: meta.remote_port,
            config_file: String::new(),
            config_text: cfg_text,
            fetched_at: now_ts(),
            probe_status: "not_checked".to_string(),
            probe_message: String::new(),
            probed_at: 0.0,
        });
    }
    if nodes.len() < 3 {
        bail!(
            "snapshot contains only {} valid VPNGate configs",
            nodes.len()
        );
    }
    Ok((nodes, total_rows))
}

#[derive(Clone)]
pub struct NodeFeed {
    http: reqwest::Client,
    pub urls: Vec<String>,
    pub snapshot_path: PathBuf,
    pub fetch_timeout_secs: u64,
    pub max_scan_rows: usize,
    pub discovery_countries: std::sync::Arc<tokio::sync::RwLock<Vec<String>>>,
    pub bundled_mirror: Option<String>,
}

impl NodeFeed {
    pub fn new(
        http: reqwest::Client,
        urls: Vec<String>,
        snapshot_path: PathBuf,
        fetch_timeout_secs: u64,
        max_scan_rows: usize,
        bundled_mirror: Option<String>,
    ) -> Self {
        Self {
            http,
            urls,
            snapshot_path,
            fetch_timeout_secs,
            max_scan_rows,
            discovery_countries: std::sync::Arc::new(tokio::sync::RwLock::new(Vec::new())),
            bundled_mirror,
        }
    }

    pub async fn fetch_best_csv(&self) -> Result<(String, String, Vec<Node>)> {
        let dc = self.discovery_countries.read().await.clone();
        let max_rows = self.max_scan_rows;
        let mut set = JoinSet::new();
        for (idx, url) in self
            .urls
            .iter()
            .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
            .cloned()
            .enumerate()
        {
            let client = self.http.clone();
            let dc_c = dc.clone();
            set.spawn(async move {
                let res = fetch_one_source(&client, &url, max_rows, &dc_c).await;
                (idx, url, res)
            });
        }
        let mut errors = Vec::new();
        while let Some(joined) = set.join_next().await {
            if let Ok((idx, url, Ok((csv_text, nodes)))) = joined {
                set.abort_all();
                // Keep the original network CSV bytes on disk for offline fallback.
                let _ = atomic_write(&self.snapshot_path, csv_text.as_bytes(), 0o600);
                return Ok((format!("url[{idx}]: {url}"), csv_text, nodes));
            } else if let Ok((_idx, url, Err(e))) = joined {
                errors.push(format!(
                    "{url}: {}",
                    e.to_string().chars().take(160).collect::<String>()
                ));
            }
        }
        // All network sources failed: try local snapshot cache, then bundled mirror.
        if let Ok(local_csv) = std::fs::read_to_string(&self.snapshot_path) {
            if let Ok((nodes, _)) = valid_snapshot_rows(&local_csv, self.max_scan_rows, &dc) {
                return Ok(("local_cache_snapshot".to_string(), local_csv, nodes));
            }
        }
        if let Some(bundled) = &self.bundled_mirror {
            if let Ok((nodes, _)) = valid_snapshot_rows(bundled, self.max_scan_rows, &dc) {
                return Ok(("bundled_mirror".to_string(), bundled.clone(), nodes));
            }
        }
        bail!("all node sources failed: {}", errors.join(" | "))
    }
}

async fn fetch_one_source(
    client: &reqwest::Client,
    url: &str,
    max_rows: usize,
    dc: &[String],
) -> Result<(String, Vec<Node>)> {
    let resp = client
        .get(url)
        .header("Accept", "text/plain,*/*")
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    if !resp.status().is_success() {
        bail!("HTTP {}", resp.status().as_u16());
    }
    let bytes = resp.bytes().await.context("read response body")?;
    if bytes.len() < 1024 {
        bail!("response too small ({} bytes)", bytes.len());
    }
    let csv_text = String::from_utf8_lossy(&bytes).to_string();
    let (nodes, _) = valid_snapshot_rows(&csv_text, max_rows, dc)?;
    Ok((csv_text, nodes))
}

pub fn write_node_config_file(configs_dir: &std::path::Path, node: &Node) -> Result<PathBuf> {
    std::fs::create_dir_all(configs_dir).ok();
    let path = configs_dir.join(format!("{}.ovpn", node.id));
    write_private_text(&path, &node.config_text)?;
    Ok(path)
}

#[allow(dead_code)]
fn _unused_time_helper(_: Duration) {}
