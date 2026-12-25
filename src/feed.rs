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

fn source_host_of(url: &str) -> String {
    let after = url.split("://").nth(1).unwrap_or(url);
    let host_port = after.split('/').next().unwrap_or(after).trim();
    if host_port.starts_with('[') {
        return host_port
            .split(']')
            .next()
            .unwrap_or(host_port)
            .trim_start_matches('[')
            .to_string();
    }
    host_port.split(':').next().unwrap_or(host_port).to_string()
}

pub fn short_source_name(url: &str) -> String {
    let host = source_host_of(url).to_ascii_lowercase();
    match host.as_str() {
        "www.vpngate.net" | "vpngate.net" => "官方源".to_string(),
        "openmili.github.io" => "Pages镜像".to_string(),
        _ => {
            if host.is_empty() {
                url.to_string()
            } else {
                host
            }
        }
    }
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
    /// "merge" = union deduplicated nodes from all sources within merge window; "race" = first valid source wins.
    pub fetch_mode: String,
    /// Once at least one source succeeded, max seconds to keep waiting for other sources in merge mode.
    pub merge_window_secs: u64,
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
            fetch_mode: "merge".to_string(),
            merge_window_secs: 15,
        }
    }

    pub async fn fetch_best_csv(&self) -> Result<(String, String, Vec<Node>)> {
        let dc = self.discovery_countries.read().await.clone();
        if self.fetch_mode.trim() == "race" {
            self.fetch_race(&dc).await
        } else {
            self.fetch_merge(&dc).await
        }
    }

    fn offline_fallback(
        &self,
        dc: &[String],
        errors: Vec<String>,
    ) -> Result<(String, String, Vec<Node>)> {
        if let Ok(local_csv) = std::fs::read_to_string(&self.snapshot_path) {
            if let Ok((nodes, _)) = valid_snapshot_rows(&local_csv, self.max_scan_rows, dc) {
                return Ok(("本地缓存快照".to_string(), local_csv, nodes));
            }
        }
        if let Some(bundled) = &self.bundled_mirror {
            if let Ok((nodes, _)) = valid_snapshot_rows(bundled, self.max_scan_rows, dc) {
                return Ok(("内置镜像快照".to_string(), bundled.clone(), nodes));
            }
        }
        bail!("all node sources failed: {}", errors.join(" | "))
    }

    async fn fetch_race(&self, dc: &[String]) -> Result<(String, String, Vec<Node>)> {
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
            let dc_c = dc.to_vec();
            let fetch_budget = self.fetch_timeout_secs.max(10);
            set.spawn(async move {
                let res = fetch_one_source(&client, &url, max_rows, &dc_c, fetch_budget).await;
                (idx, url, res)
            });
        }
        let mut errors = Vec::new();
        while let Some(joined) = set.join_next().await {
            if let Ok((_idx, url, Ok((csv_text, nodes)))) = joined {
                set.abort_all();
                // Keep the original network CSV bytes on disk for offline fallback.
                let _ = atomic_write(&self.snapshot_path, csv_text.as_bytes(), 0o600);
                return Ok((
                    format!("{}（单源竞速）", short_source_name(&url)),
                    csv_text,
                    nodes,
                ));
            } else if let Ok((_idx, url, Err(e))) = joined {
                errors.push(format!(
                    "{url}: {}",
                    format!("{e:#}").chars().take(200).collect::<String>()
                ));
            }
        }
        self.offline_fallback(dc, errors)
    }

    async fn fetch_merge(&self, dc: &[String]) -> Result<(String, String, Vec<Node>)> {
        self.fetch_merge_urls(self.urls.clone(), dc).await
    }

    async fn fetch_merge_urls(
        &self,
        urls: Vec<String>,
        dc: &[String],
    ) -> Result<(String, String, Vec<Node>)> {
        let targets: Vec<(usize, String)> = urls
            .iter()
            .enumerate()
            .filter(|(_, u)| u.starts_with("http://") || u.starts_with("https://"))
            .map(|(i, u)| (i, u.clone()))
            .collect();
        if targets.is_empty() {
            return self.offline_fallback(dc, vec!["no http(s) api_urls configured".to_string()]);
        }
        let total_tasks = targets.len();
        // Parse more candidates per source than max_scan_rows so cross-source overlap cannot starve the union.
        let per_source_cap: usize = if self.max_scan_rows > 0 {
            self.max_scan_rows
                .saturating_mul(4)
                .clamp(self.max_scan_rows, 5000)
        } else {
            5000
        };
        let mut set = JoinSet::new();
        for (idx, url) in targets.iter().cloned() {
            let client = self.http.clone();
            let dc_c = dc.to_vec();
            let fetch_budget = self.fetch_timeout_secs.max(10);
            set.spawn(async move {
                let res =
                    fetch_one_source(&client, &url, per_source_cap, &dc_c, fetch_budget).await;
                (idx, url, res)
            });
        }

        let mut ok_results: Vec<(usize, String, String, Vec<Node>)> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        let mut finished_tasks = 0usize;
        let start = tokio::time::Instant::now();
        let merge_window = Duration::from_secs(self.merge_window_secs.clamp(3, 60));
        let hard_deadline =
            start + Duration::from_secs(self.fetch_timeout_secs.clamp(5, 120).saturating_add(5));

        while finished_tasks < total_tasks {
            let now = tokio::time::Instant::now();
            if now >= hard_deadline {
                break;
            }
            let mut wait_dur = hard_deadline - now;
            if !ok_results.is_empty() {
                let elapsed = now - start;
                if elapsed >= merge_window {
                    break;
                }
                let rem_window = merge_window - elapsed;
                if rem_window < wait_dur {
                    wait_dur = rem_window;
                }
            }
            tokio::select! {
                joined = set.join_next() => {
                    match joined {
                        Some(Ok((idx, url, Ok((csv_text, nodes))))) => {
                            ok_results.push((idx, url, csv_text, nodes));
                            finished_tasks += 1;
                        }
                        Some(Ok((_idx, url, Err(e)))) => {
                            errors.push(format!(
                                "{url}: {}",
                                format!("{e:#}").chars().take(200).collect::<String>()
                            ));
                            finished_tasks += 1;
                        }
                        Some(Err(e)) => {
                            errors.push(format!("fetch task join error: {e}"));
                            finished_tasks += 1;
                        }
                        None => break,
                    }
                }
                _ = tokio::time::sleep(wait_dur) => {
                    break;
                }
            }
        }
        set.abort_all();

        if ok_results.is_empty() {
            return self.offline_fallback(dc, errors);
        }
        // Preserve URL list priority so url[0] (official by default) supplies snapshot CSV and shared node metadata.
        ok_results.sort_by_key(|r| r.0);

        let source_label = if ok_results.len() == 1 {
            short_source_name(&ok_results[0].1)
        } else {
            let parts: Vec<String> = ok_results
                .iter()
                .map(|(_, url, _, nodes)| format!("{} {}", short_source_name(url), nodes.len()))
                .collect();
            format!("{}（已合并去重）", parts.join(" + "))
        };
        // Store a genuine VPNGate CSV snapshot (highest-priority successful source) for offline fallback.
        let snapshot_csv = ok_results[0].2.clone();
        let _ = atomic_write(&self.snapshot_path, snapshot_csv.as_bytes(), 0o600);
        let lists: Vec<Vec<Node>> = ok_results
            .into_iter()
            .map(|(_, _, _, nodes)| nodes)
            .collect();
        let merged = merge_source_nodes(&lists, self.max_scan_rows);
        if !errors.is_empty() {
            tracing::info!(
                source = "Nodes",
                "部分节点源未参与本次合并（仍保留其他成功源结果）: {}",
                errors.join(" | ")
            );
        }
        tracing::info!(
            source = "Nodes",
            "节点源合并完成：{} 个源贡献节点，合并去重后 {} 个（上限 {}）",
            lists.len(),
            merged.len(),
            self.max_scan_rows
        );
        Ok((source_label, snapshot_csv, merged))
    }
    pub fn official_urls(&self) -> Vec<String> {
        self.urls
            .iter()
            .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
            .filter(|u| {
                let h = source_host_of(u).to_ascii_lowercase();
                h == "vpngate.net" || h.ends_with(".vpngate.net")
            })
            .cloned()
            .collect()
    }

    pub fn other_urls(&self) -> Vec<String> {
        self.urls
            .iter()
            .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
            .filter(|u| {
                let h = source_host_of(u).to_ascii_lowercase();
                !(h == "vpngate.net" || h.ends_with(".vpngate.net"))
            })
            .cloned()
            .collect()
    }

    pub fn max_rows_limit(&self) -> usize {
        self.max_scan_rows
    }

    pub fn fetch_timeout_budget(&self) -> u64 {
        self.fetch_timeout_secs.max(10)
    }

    /// Fetch and validate a single URL using this feed's HTTP client, DNS64/NAT64 resolver and curl fallback.
    pub async fn fetch_one(&self, url: &str) -> Result<(String, Vec<Node>)> {
        let dc = self.discovery_countries.read().await.clone();
        let per_source_cap: usize = if self.max_scan_rows > 0 {
            self.max_scan_rows
                .saturating_mul(4)
                .clamp(self.max_scan_rows, 5000)
        } else {
            5000
        };
        let is_official = {
            let h = source_host_of(url).to_ascii_lowercase();
            h == "vpngate.net" || h.ends_with(".vpngate.net")
        };
        // Official endpoint may trickle slowly at ~20KB/s: give curl 85s to finish in background.
        let budget = if is_official {
            self.fetch_timeout_secs.max(85)
        } else {
            self.fetch_timeout_secs.max(10)
        };
        fetch_one_source(&self.http, url, per_source_cap, &dc, budget).await
    }

    pub async fn fetch_offline_fallback(&self) -> Result<(String, String, Vec<Node>)> {
        let dc = self.discovery_countries.read().await.clone();
        self.offline_fallback(&dc, vec!["network sources unavailable".to_string()])
    }

    pub async fn fetch_urls_merge(&self, urls: Vec<String>) -> Result<(String, String, Vec<Node>)> {
        let dc = self.discovery_countries.read().await.clone();
        self.fetch_merge_urls(urls, &dc).await
    }
}

/// Merge per-source node lists into a union deduplicated by Node.id using fair round-robin ordering.
/// Sources are visited in the given order (URL priority for duplicate metadata); max_rows == 0 means unlimited.
pub fn merge_source_nodes(lists: &[Vec<Node>], max_rows: usize) -> Vec<Node> {
    let mut cursors = vec![0usize; lists.len()];
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    loop {
        let mut progressed = false;
        for i in 0..lists.len() {
            while cursors[i] < lists[i].len() && seen.contains(&lists[i][cursors[i]].id) {
                cursors[i] += 1;
            }
            if cursors[i] >= lists[i].len() {
                continue;
            }
            if max_rows > 0 && out.len() >= max_rows {
                return out;
            }
            let node = lists[i][cursors[i]].clone();
            seen.insert(node.id.clone());
            out.push(node);
            cursors[i] += 1;
            progressed = true;
        }
        if !progressed {
            break;
        }
    }
    out
}

struct CurlFetchOut {
    text: String,
    complete: bool,
}

async fn fetch_csv_via_curl(url: &str, timeout_secs: u64) -> Result<CurlFetchOut> {
    let budget = timeout_secs.clamp(10, 180);
    let max_time = budget.to_string();
    let connect_time = budget.min(12).to_string();
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path =
        std::env::temp_dir().join(format!("aimili-curl-{}-{unique}.csv", std::process::id()));

    let mut cmd = tokio::process::Command::new("curl");
    cmd.args([
        "--fail",
        "--silent",
        "--show-error",
        "--location",
        "--max-time",
        &max_time,
        "--connect-timeout",
        &connect_time,
        "-H",
        "Accept: text/plain,*/*",
        "-A",
        "Mozilla/5.0 aimili-rs/3.0",
        "--output",
    ])
    .arg(&tmp_path)
    .arg("--")
    .arg(url)
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::null())
    .stderr(std::process::Stdio::piped())
    .kill_on_drop(true);

    let out_res =
        tokio::time::timeout(Duration::from_secs(budget.saturating_add(6)), cmd.output()).await;
    let out = match out_res {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e).context("spawn curl failed");
        }
        Err(_) => {
            let _ = std::fs::remove_file(&tmp_path);
            bail!("curl fetch timed out");
        }
    };

    if out.status.success() {
        let raw = std::fs::read(&tmp_path).unwrap_or_default();
        let _ = std::fs::remove_file(&tmp_path);
        if raw.len() < 1024 {
            bail!("curl response too small ({} bytes)", raw.len());
        }
        return Ok(CurlFetchOut {
            text: String::from_utf8_lossy(&raw).to_string(),
            complete: true,
        });
    }

    // curl exit code 28 = operation timed out: official vpngate.net sometimes trickles at ~20KB/s.
    // Salvage complete validated CSV rows received so far (partial CSVs never overwrite the full offline cache).
    let code = out.status.code().unwrap_or(-1);
    if code == 28 {
        let raw = std::fs::read(&tmp_path).unwrap_or_default();
        let _ = std::fs::remove_file(&tmp_path);
        if raw.len() >= 1024 {
            return Ok(CurlFetchOut {
                text: String::from_utf8_lossy(&raw).to_string(),
                complete: false,
            });
        }
        bail!(
            "curl timed out with insufficient partial data ({} bytes)",
            raw.len()
        );
    }

    let _ = std::fs::remove_file(&tmp_path);
    let err = String::from_utf8_lossy(&out.stderr);
    bail!(
        "curl exited {}: {}",
        code,
        err.trim().chars().take(160).collect::<String>()
    );
}

fn parse_curl_csv_nodes(
    csv_text: &str,
    max_rows: usize,
    dc: &[String],
    complete: bool,
) -> Result<Vec<Node>> {
    let (nodes, _) = valid_snapshot_rows(csv_text, max_rows, dc)?;
    if !complete && nodes.len() < 15 {
        bail!(
            "partial curl CSV only has {} complete nodes (need >=15 to use partial)",
            nodes.len()
        );
    }
    Ok(nodes)
}

async fn fetch_one_source(
    client: &reqwest::Client,
    url: &str,
    max_rows: usize,
    dc: &[String],
    timeout_secs: u64,
) -> Result<(String, Vec<Node>)> {
    let via_reqwest = async {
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
        Ok(String::from_utf8_lossy(&bytes).to_string())
    }
    .await;

    match via_reqwest {
        Ok(csv_text) => match valid_snapshot_rows(&csv_text, max_rows, dc) {
            Ok((nodes, _)) => Ok((csv_text, nodes)),
            Err(parse_err) => match fetch_csv_via_curl(url, timeout_secs).await {
                Ok(out) => {
                    let nodes = parse_curl_csv_nodes(&out.text, max_rows, dc, out.complete)?;
                    Ok((out.text, nodes))
                }
                Err(_) => Err(parse_err),
            },
        },
        Err(req_err) => {
            let out = fetch_csv_via_curl(url, timeout_secs)
                .await
                .with_context(|| format!("{req_err:#}; curl fallback also failed"))?;
            let nodes = parse_curl_csv_nodes(&out.text, max_rows, dc, out.complete)?;
            Ok((out.text, nodes))
        }
    }
}

pub fn write_node_config_file(configs_dir: &std::path::Path, node: &Node) -> Result<PathBuf> {
    std::fs::create_dir_all(configs_dir).ok();
    let path = configs_dir.join(format!("{}.ovpn", node.id));
    write_private_text(&path, &node.config_text)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn make_csv(specs: &[(&str, u16, &str, &str)]) -> String {
        let mut out = String::from(
            "* VPNGate public relay server list test snapshot\n\
             #HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n",
        );
        let cert_body = "A".repeat(2000);
        for (ip, port, proto, host) in specs {
            let cfg = format!(
                "client\ndev tun\nproto {proto}\nremote {ip} {port}\n<ca>\n-----BEGIN CERTIFICATE-----\n{cert_body}\n-----END CERTIFICATE-----\n</ca>\n"
            );
            let b64 = base64::engine::general_purpose::STANDARD.encode(cfg.as_bytes());
            out.push_str(&format!(
                "{host},{ip},1000000,10,10000000,Japan,JP,1,3600,1,1024,2,,,{b64}\n"
            ));
        }
        assert!(out.len() > 1024, "test csv must exceed 1024-byte minimum");
        out
    }

    fn parse_ok(csv: &str) -> Vec<Node> {
        let (nodes, _) = valid_snapshot_rows(csv, 5000, &[]).expect("valid test csv");
        nodes
    }

    async fn spawn_csv_server(body: String, delay_ms: u64, status_ok: bool) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let body_c = body.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut total = 0usize;
                    loop {
                        match tokio::time::timeout(
                            Duration::from_millis(2000),
                            sock.read(&mut buf[total..]),
                        )
                        .await
                        {
                            Ok(Ok(0)) | Err(_) => break,
                            Ok(Ok(n)) => {
                                total += n;
                                if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                                if total >= buf.len() {
                                    break;
                                }
                            }
                            Ok(Err(_)) => break,
                        }
                    }
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    let status = if status_ok {
                        "200 OK"
                    } else {
                        "500 Internal Server Error"
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/csv\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body_c.len(),
                        body_c
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        format!("http://{addr}/vpngate.csv")
    }

    fn make_feed(
        urls: Vec<String>,
        mode: &str,
        merge_window_secs: u64,
        fetch_timeout_secs: u64,
    ) -> (tempfile::TempDir, NodeFeed) {
        let dir = tempfile::tempdir().unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(fetch_timeout_secs))
            .build()
            .unwrap();
        let mut feed = NodeFeed::new(
            client,
            urls,
            dir.path().join("vpn_cache.csv"),
            fetch_timeout_secs,
            300,
            None,
        );
        feed.fetch_mode = mode.to_string();
        feed.merge_window_secs = merge_window_secs;
        (dir, feed)
    }

    #[test]
    fn official_and_mirror_urls_split_correctly() {
        let dir = tempfile::tempdir().unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let feed = NodeFeed::new(
            client,
            vec![
                "https://www.vpngate.net/api/iphone/".to_string(),
                "https://openmili.github.io/aimili-vpngate/vpngate.csv".to_string(),
                "not-a-url".to_string(),
            ],
            dir.path().join("snap.csv"),
            25,
            300,
            None,
        );
        assert_eq!(feed.official_urls().len(), 1);
        assert_eq!(feed.other_urls().len(), 1);
        assert!(feed.official_urls()[0].contains("vpngate.net"));
    }

    #[test]
    fn short_source_name_labels_known_sources_cleanly() {
        assert_eq!(
            short_source_name("https://www.vpngate.net/api/iphone/"),
            "官方源"
        );
        assert_eq!(
            short_source_name("https://openmili.github.io/aimili-vpngate/vpngate.csv"),
            "Pages镜像"
        );
        assert_eq!(
            short_source_name("https://mirror.example.com/a.csv"),
            "mirror.example.com"
        );
        assert_eq!(
            source_host_of("http://[2001:db8::1]:8080/csv"),
            "2001:db8::1"
        );
    }

    #[test]
    fn partial_curl_csv_requires_minimum_complete_nodes_and_skips_broken_tail() {
        let specs: Vec<(&str, u16, &str, &str)> = (1..=20u8)
            .map(|i| {
                let ip: &'static str = Box::leak(format!("10.70.0.{i}").into_boxed_str());
                (ip, 443, "tcp", "hg-partial.opengw.net")
            })
            .collect();
        let full = make_csv(&specs);
        let lines: Vec<&str> = full.lines().collect();
        let mut truncated = lines[..2].join("\n");
        truncated.push('\n');
        for l in &lines[2..19] {
            truncated.push_str(l);
            truncated.push('\n');
        }
        truncated.push_str(&lines[19][..lines[19].len() / 2]);

        let nodes = parse_curl_csv_nodes(&truncated, 300, &[], false)
            .expect("partial csv with >=15 complete nodes should pass");
        assert!(
            nodes.len() >= 15,
            "expected >=15 complete nodes, got {}",
            nodes.len()
        );

        let tiny = format!("{}\n{}", lines[0], lines[1]);
        assert!(parse_curl_csv_nodes(&tiny, 300, &[], false).is_err());
        assert_eq!(
            parse_curl_csv_nodes(&full, 300, &[], true).unwrap().len(),
            20
        );
    }

    #[test]
    fn merge_union_dedups_and_truncates_fairly() {
        let csv_a = make_csv(&[
            ("10.1.0.1", 443, "tcp", "hg-a1.opengw.net"),
            ("10.1.0.2", 443, "tcp", "hg-a2.opengw.net"),
            ("10.9.0.9", 443, "tcp", "hg-shared.opengw.net"),
        ]);
        let csv_b = make_csv(&[
            ("10.2.0.1", 443, "tcp", "hg-b1.opengw.net"),
            ("10.2.0.2", 443, "tcp", "hg-b2.opengw.net"),
            ("10.9.0.9", 443, "tcp", "hg-shared.opengw.net"),
        ]);
        let a = parse_ok(&csv_a);
        let b = parse_ok(&csv_b);

        let union = merge_source_nodes(&[a.clone(), b.clone()], 0);
        assert_eq!(union.len(), 5);
        let ids: Vec<&str> = union.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                a[0].id.as_str(),
                b[0].id.as_str(),
                a[1].id.as_str(),
                b[1].id.as_str(),
                a[2].id.as_str()
            ]
        );

        // Fair round-robin truncation: each source contributes equally instead of source 0 filling all slots.
        let capped = merge_source_nodes(&[a, b], 4);
        assert_eq!(capped.len(), 4);
        assert_eq!(
            capped.iter().filter(|n| n.ip.starts_with("10.1.")).count(),
            2
        );
        assert_eq!(
            capped.iter().filter(|n| n.ip.starts_with("10.2.")).count(),
            2
        );
    }

    #[tokio::test]
    async fn merge_mode_combines_sources_and_cuts_off_hanging_source() {
        let csv_a = make_csv(&[
            ("10.11.0.1", 443, "tcp", "hg-1.opengw.net"),
            ("10.11.0.2", 443, "tcp", "hg-2.opengw.net"),
            ("10.11.0.9", 443, "tcp", "hg-9.opengw.net"),
        ]);
        let csv_b = make_csv(&[
            ("10.22.0.1", 443, "tcp", "hg-3.opengw.net"),
            ("10.22.0.2", 443, "tcp", "hg-4.opengw.net"),
            ("10.11.0.9", 443, "tcp", "hg-9.opengw.net"),
        ]);
        let csv_c = make_csv(&[
            ("10.99.0.1", 443, "tcp", "hg-slow1.opengw.net"),
            ("10.99.0.2", 443, "tcp", "hg-slow2.opengw.net"),
            ("10.99.0.3", 443, "tcp", "hg-slow3.opengw.net"),
        ]);
        let url_a = spawn_csv_server(csv_a.clone(), 60, true).await;
        let url_b = spawn_csv_server(csv_b, 200, true).await;
        let url_c = spawn_csv_server(csv_c, 8000, true).await;

        let (dir, feed) = make_feed(vec![url_a.clone(), url_b, url_c], "merge", 3, 12);
        let t0 = tokio::time::Instant::now();
        let (source, snap_csv, nodes) = feed.fetch_best_csv().await.expect("merge fetch ok");
        let elapsed = t0.elapsed();

        assert!(
            source.contains("已合并去重"),
            "unexpected source label: {source}"
        );
        assert!(
            source.ends_with("（已合并去重）") && source.contains(" + "),
            "label: {source}"
        );
        assert_eq!(
            source.matches(" 3").count(),
            2,
            "slow source must be cut off: {source}"
        );
        let ips: BTreeSet<&str> = nodes.iter().map(|n| n.ip.as_str()).collect();
        assert_eq!(ips.len(), 5, "expected 5 unique union nodes, got {ips:?}");
        assert!(
            !ips.contains("10.99.0.1"),
            "slow source node leaked into merge"
        );
        assert_eq!(
            snap_csv, csv_a,
            "snapshot should be highest-priority successful source csv"
        );
        let on_disk = std::fs::read_to_string(dir.path().join("vpn_cache.csv")).unwrap();
        assert_eq!(on_disk, csv_a);
        assert!(
            elapsed >= Duration::from_secs(3),
            "should respect merge window: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(7),
            "must cut off slow source before 8s: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn merge_mode_waits_beyond_window_when_nothing_succeeded_yet() {
        let csv_b = make_csv(&[
            ("10.33.0.1", 443, "tcp", "hg-b1.opengw.net"),
            ("10.33.0.2", 443, "tcp", "hg-b2.opengw.net"),
            ("10.33.0.3", 443, "tcp", "hg-b3.opengw.net"),
            ("10.33.0.4", 443, "tcp", "hg-b4.opengw.net"),
        ]);
        let url_a = spawn_csv_server("too small".to_string(), 20, true).await;
        let url_b = spawn_csv_server(csv_b, 4000, true).await;

        let (_dir, feed) = make_feed(vec![url_a, url_b.clone()], "merge", 3, 15);
        let t0 = tokio::time::Instant::now();
        let (source, _csv, nodes) = feed
            .fetch_best_csv()
            .await
            .expect("slow source should still succeed");
        let elapsed = t0.elapsed();
        assert_eq!(nodes.len(), 4);
        assert_eq!(source, short_source_name(&url_b));
        assert!(
            elapsed >= Duration::from_millis(3500),
            "should keep waiting while zero successes: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(10),
            "returned too late: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn race_mode_still_picks_fastest_source() {
        let csv_a = make_csv(&[
            ("10.44.0.1", 443, "tcp", "hg-a1.opengw.net"),
            ("10.44.0.2", 443, "tcp", "hg-a2.opengw.net"),
            ("10.44.0.3", 443, "tcp", "hg-a3.opengw.net"),
        ]);
        let csv_b = make_csv(&[
            ("10.55.0.1", 443, "tcp", "hg-b1.opengw.net"),
            ("10.55.0.2", 443, "tcp", "hg-b2.opengw.net"),
            ("10.55.0.3", 443, "tcp", "hg-b3.opengw.net"),
            ("10.55.0.4", 443, "tcp", "hg-b4.opengw.net"),
        ]);
        let url_a = spawn_csv_server(csv_a, 50, true).await;
        let url_b = spawn_csv_server(csv_b, 2000, true).await;
        let (_dir, feed) = make_feed(vec![url_a.clone(), url_b], "race", 15, 10);
        let t0 = tokio::time::Instant::now();
        let (source, _csv, nodes) = feed.fetch_best_csv().await.expect("race fetch ok");
        assert!(
            t0.elapsed() < Duration::from_millis(1200),
            "race mode must return fast winner immediately"
        );
        assert_eq!(nodes.len(), 3);
        assert_eq!(source, format!("{}（单源竞速）", short_source_name(&url_a)));
    }
    #[tokio::test]
    async fn fetch_one_source_falls_back_to_curl_when_reqwest_rejected() {
        // Skip cleanly on systems without curl.
        let curl_ok = tokio::process::Command::new("curl")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await
            .map(|s| s.success())
            .unwrap_or(false);
        if !curl_ok {
            return;
        }

        let csv = make_csv(&[
            ("10.66.0.1", 443, "tcp", "hg-cb1.opengw.net"),
            ("10.66.0.2", 443, "tcp", "hg-cb2.opengw.net"),
            ("10.66.0.3", 443, "tcp", "hg-cb3.opengw.net"),
        ]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let counter = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter_srv = counter.clone();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let csv_c = csv.clone();
                let n = counter_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let mut total = 0usize;
                    loop {
                        match tokio::time::timeout(
                            Duration::from_secs(2),
                            sock.read(&mut buf[total..]),
                        )
                        .await
                        {
                            Ok(Ok(0)) | Err(_) => break,
                            Ok(Ok(k)) => {
                                total += k;
                                if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            Ok(Err(_)) => break,
                        }
                    }
                    // First request (reqwest) gets 503; subsequent request (curl fallback) gets 200 CSV.
                    let (status, body) = if n == 0 {
                        ("503 Service Unavailable", "busy".to_string())
                    } else {
                        ("200 OK", csv_c)
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/csv\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let url = format!("http://{addr}/vpngate.csv");
        let (_csv, nodes) = fetch_one_source(&client, &url, 300, &[], 10)
            .await
            .expect("curl fallback should succeed after reqwest 503");
        assert_eq!(nodes.len(), 3);
        assert!(counter.load(std::sync::atomic::Ordering::SeqCst) >= 2);
    }
}
