fn ensure_cli_token_file(data_dir: &std::path::Path) -> String {
    let path = data_dir.join("cli_token");
    if let Ok(s) = std::fs::read_to_string(&path) {
        let t = s.trim().to_string();
        if t.len() >= 32 {
            return t;
        }
    }
    let t = random_hex(32);
    let _ = atomic_write(&path, format!("{t}\n").as_bytes(), 0o600);
    t
}

use crate::classify::IpClassifier;
use crate::config::{Paths, Settings};
use crate::country::country_matches;
use crate::dns::{OuterNetwork, TunnelResolver};
use crate::feed::{write_node_config_file, NodeFeed};
use crate::filter::{
    isp_matches, matches_loose_slot_filter, pick_slot_node, select_slot_nodes, SlotFilterSpec,
};
use crate::health::{check_egress_via_socks, EgressResult};
use crate::models::{now_ts, IpTypeMode, Node, SlotLive, SlotView};
use crate::openvpn::{cleanup_orphan_processes, detect_openvpn_version, OpenVpnProcess};
use crate::probe::{probe_single_node, start_persistent_openvpn, ProbeContext};
use crate::proxy::{
    start_proxy_server, ProxyLiveConfig, ProxyServerHandle, ProxyShared, TunnelBinding,
};
use crate::routing::{RoutingManager, RoutingPlan};
use crate::util::{atomic_write, random_hex};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{watch, RwLock};
use tokio::task::JoinSet;

pub use crate::logging::LogItem;

pub struct Engine {
    pub cli_token: String,
    pub me: std::sync::OnceLock<std::sync::Weak<Engine>>,
    pub paths: Paths,
    pub settings: RwLock<Settings>,
    pub outer: OuterNetwork,
    pub routing: Arc<RoutingManager>,
    pub proxy_shared: ProxyShared,
    pub tunnel_resolver: TunnelResolver,
    pub classifier: IpClassifier,
    pub feed: RwLock<NodeFeed>,
    pub openvpn_version: (u32, u32),
    pub owner_id: String,
    pub nodes: Arc<RwLock<Vec<Node>>>,
    pub main_state: RwLock<SlotLive>,
    pub main_tunnel: tokio::sync::Mutex<Option<OpenVpnProcess>>,
    pub main_proxy: tokio::sync::Mutex<Option<ProxyServerHandle>>,
    pub main_op_lock: tokio::sync::Mutex<()>,
    pub main_bad_nodes: Mutex<HashMap<String, f64>>,
    pub slot_live: RwLock<BTreeMap<u32, SlotLive>>,
    pub slot_tunnels: tokio::sync::Mutex<BTreeMap<u32, OpenVpnProcess>>,
    pub slot_proxies: tokio::sync::Mutex<BTreeMap<u32, ProxyServerHandle>>,
    pub slot_locks: Mutex<BTreeMap<u32, Arc<tokio::sync::Mutex<()>>>>,
    pub slot_bad_nodes: Mutex<HashMap<String, f64>>,
    pub supervise_busy: AtomicBool,
    pub probe_busy: AtomicBool,
    pub probe_wakeup: Arc<tokio::sync::Notify>,
    pub feed_busy: AtomicBool,
    pub official_backfill_busy: AtomicBool,
    pub used_test_tuns: Arc<Mutex<HashSet<u32>>>,
    pub last_targeted_probe_epoch: AtomicU64,
    pub scan_state: RwLock<Value>,
    pub logs: crate::logging::SharedLogBuffer,
}

const PROBE_AVAILABLE_TTL_SECS: f64 = 1200.0;
const PROBE_FAILED_RETRY_SECS: f64 = 600.0;
const PROBE_WAVE_TIMEOUT_SECS: u64 = 35;

/// Pure batch selection for node probes. Explicit id lists are selected in a single priority pass;
/// background batches prioritize hosting quota first. Selected nodes are marked "queued" in-place.
#[allow(clippy::too_many_arguments)]
fn select_probe_batch(
    nodes: &mut [Node],
    scores: &[i64],
    id_set: &HashSet<String>,
    busy_node_ids: &HashSet<String>,
    explicit: bool,
    batch_limit: usize,
    now: f64,
) -> Vec<Node> {
    let mut order: Vec<usize> = (0..nodes.len()).collect();
    order.sort_by(|a, b| {
        // Never-tested nodes (not_checked) always go ahead of periodic re-verification (cooldown-due tested nodes).
        // Prevents newly merged official nodes (initially unclassified with lower filter priority score) from
        // being starved forever behind already-classified available/unavailable re-checks.
        let rank_a = if !explicit && nodes[*a].probe_status == "not_checked" {
            1u8
        } else {
            0u8
        };
        let rank_b = if !explicit && nodes[*b].probe_status == "not_checked" {
            1u8
        } else {
            0u8
        };
        rank_b
            .cmp(&rank_a)
            .then_with(|| scores[*b].cmp(&scores[*a]))
    });
    let avail_hosting_cnt = nodes
        .iter()
        .filter(|n| n.probe_status == "available" && (n.ip_type == "hosting"))
        .count();
    let hosting_quota = if id_set.is_empty() && !explicit && avail_hosting_cnt < 3 {
        (batch_limit / 4).max(1)
    } else {
        0
    };
    let passes: &[bool] = if id_set.is_empty() && !explicit {
        &[true, false]
    } else {
        &[false]
    };
    let mut picked = Vec::new();
    let mut hosting_picked = 0usize;
    for &prefer_hosting in passes {
        for &idx in &order {
            if picked.len() >= batch_limit.max(1) {
                break;
            }
            let n = &mut nodes[idx];
            if !id_set.is_empty() && !id_set.contains(&n.id) {
                continue;
            }
            if prefer_hosting && hosting_picked >= hosting_quota {
                break;
            }
            if !prefer_hosting && hosting_picked < hosting_quota && n.ip_type == "hosting" {
                continue;
            }
            if matches!(n.probe_status.as_str(), "testing" | "queued")
                || busy_node_ids.contains(&n.id)
            {
                continue;
            }
            if !explicit {
                let age = now - n.probed_at;
                if (n.probe_status == "available" && age < PROBE_AVAILABLE_TTL_SECS)
                    || (n.probe_status == "unavailable" && age < PROBE_FAILED_RETRY_SECS)
                {
                    continue;
                }
            }
            let is_host = n.ip_type == "hosting";
            n.probe_status = "queued".to_string();
            n.probe_message = "排队等待检测…".to_string();
            if prefer_hosting && is_host {
                hosting_picked += 1;
            }
            picked.push(n.clone());
        }
    }
    picked
}

type NodesFetchRx = tokio::sync::oneshot::Receiver<Result<Vec<Node>>>;

struct BusyFlagGuard<'a> {
    flag: &'a AtomicBool,
}

impl Drop for BusyFlagGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::SeqCst);
    }
}

fn urlencode_userinfo(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn socks5_url(host: &str, port: u16, auth: Option<&(String, String)>) -> String {
    let clean_host = match host {
        "0.0.0.0" | "::" | "" => "127.0.0.1".to_string(),
        h => h.trim_matches(['[', ']']).to_string(),
    };
    let hpart = if clean_host.contains(':') {
        format!("[{clean_host}]")
    } else {
        clean_host
    };
    match auth {
        Some((u, p)) => format!(
            "socks5://{}:{}@{}:{}",
            urlencode_userinfo(u),
            urlencode_userinfo(p),
            hpart,
            port
        ),
        None => format!("socks5://{}:{}", hpart, port),
    }
}

fn export_tag_text(zh_name: &str, cc: &str, slot: Option<u32>, lang: &str) -> String {
    let zh_clean = zh_name.trim();
    let cc_clean = cc.trim().to_ascii_uppercase();
    if lang == "code" {
        return match slot {
            Some(i) => format!("{}-{i}", if cc_clean.is_empty() { "XX" } else { &cc_clean }),
            None => {
                if cc_clean.is_empty() {
                    "MAIN".to_string()
                } else {
                    cc_clean
                }
            }
        };
    }
    let base = if !zh_clean.is_empty() {
        crate::country::translate_country(zh_clean)
    } else if !cc_clean.is_empty() {
        crate::country::translate_country(&cc_clean)
    } else {
        "未知".to_string()
    };
    match slot {
        Some(i) => format!("{base}-{i}"),
        None => base,
    }
}

/// Format a SOCKS5 endpoint in one of three export formats:
/// "url" = socks5://[user:pass@]host:port, "hostport" = host:port, "ipauth" = host:port:user:pass.
pub fn format_socks5_endpoint(
    host: &str,
    port: u16,
    auth: Option<&(String, String)>,
    format: &str,
    include_auth: bool,
) -> String {
    let clean_host = match host {
        "0.0.0.0" | "::" | "" => "127.0.0.1".to_string(),
        h => h.trim_matches(['[', ']']).to_string(),
    };
    let hpart = if clean_host.contains(':') {
        format!("[{clean_host}]")
    } else {
        clean_host.clone()
    };
    let auth_use = if include_auth { auth } else { None };
    match format {
        "hostport" => format!("{hpart}:{port}"),
        "ipauth" => match auth_use {
            Some((u, p)) if !u.is_empty() => format!("{hpart}:{port}:{u}:{p}"),
            _ => format!("{hpart}:{port}"),
        },
        _ => socks5_url(&clean_host, port, auth_use),
    }
}

/// Append a country/slot label tag to an exported endpoint line.
/// URL format uses standard URI fragment "#TAG"; plain formats use " #TAG" suffix so host:port stays clean.
pub fn append_export_tag(line: &str, tag: &str, format: &str) -> String {
    if tag.is_empty() {
        return line.to_string();
    }
    if format == "hostport" || format == "ipauth" {
        format!("{line} #{tag}")
    } else {
        format!("{line}#{tag}")
    }
}

impl Engine {
    pub async fn new(
        paths: Paths,
        settings: Settings,
        log_buffer: crate::logging::SharedLogBuffer,
    ) -> Result<Arc<Self>> {
        paths.ensure_dirs()?;
        let outer = OuterNetwork::from_settings(&settings.network);
        let tunnel_resolver = TunnelResolver::new();
        let proxy_shared = ProxyShared {
            live: Arc::new(RwLock::new(ProxyLiveConfig::from_settings(&settings.proxy))),
            resolver: tunnel_resolver.clone(),
            max_connections: settings.proxy.max_connections,
        };
        let classifier = IpClassifier::new(paths.ip_cache_file(), &outer, 6)?;
        let feed = build_feed(&settings, &paths, &outer)?;
        feed.discovery_countries
            .write()
            .await
            .clone_from(&settings.routing.discovery_countries);

        let mut nodes: Vec<Node> = std::fs::read_to_string(paths.nodes_file())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        for n in nodes.iter_mut() {
            n.country = crate::country::translate_country(&n.country);
            if n.config_text.is_empty() {
                let p = if n.config_file.is_empty() {
                    paths.configs_dir().join(format!("{}.ovpn", n.id))
                } else {
                    PathBuf::from(&n.config_file)
                };
                if let Ok(t) = std::fs::read_to_string(&p) {
                    n.config_text = t;
                    n.config_file = p.to_string_lossy().to_string();
                }
            }
            if n.config_text.is_empty()
                || matches!(n.probe_status.as_str(), "testing" | "queued")
                || (n.probe_status == "available"
                    && now_ts() - n.probed_at >= PROBE_AVAILABLE_TTL_SECS)
                || (n.probe_status == "unavailable"
                    && now_ts() - n.probed_at >= PROBE_FAILED_RETRY_SECS)
            {
                n.probe_status = "not_checked".to_string();
                if matches!(n.probe_message.as_str(), "正在检测中…" | "排队等待检测…")
                {
                    n.probe_message.clear();
                }
            }
        }
        classifier.apply_cached_to_nodes(&mut nodes);

        let version = detect_openvpn_version(&settings.openvpn.binary).await;
        let mut main_init = SlotLive::pending(u32::MAX, "尚未连接");
        main_init.status = "disconnected".to_string();

        let cli_token = ensure_cli_token_file(&paths.data_dir);
        let engine = Arc::new(Self {
            cli_token,
            me: std::sync::OnceLock::new(),
            paths,
            settings: RwLock::new(settings),
            outer,
            routing: Arc::new(RoutingManager::new()),
            proxy_shared,
            tunnel_resolver,
            classifier,
            feed: RwLock::new(feed),
            openvpn_version: version,
            owner_id: "aimili-rs-v3".to_string(),
            nodes: Arc::new(RwLock::new(nodes)),
            main_state: RwLock::new(main_init),
            main_tunnel: tokio::sync::Mutex::new(None),
            main_proxy: tokio::sync::Mutex::new(None),
            main_op_lock: tokio::sync::Mutex::new(()),
            main_bad_nodes: Mutex::new(HashMap::new()),
            slot_live: RwLock::new(BTreeMap::new()),
            slot_tunnels: tokio::sync::Mutex::new(BTreeMap::new()),
            slot_proxies: tokio::sync::Mutex::new(BTreeMap::new()),
            slot_locks: Mutex::new(BTreeMap::new()),
            slot_bad_nodes: Mutex::new(HashMap::new()),
            supervise_busy: AtomicBool::new(false),
            probe_busy: AtomicBool::new(false),
            probe_wakeup: Arc::new(tokio::sync::Notify::new()),
            feed_busy: AtomicBool::new(false),
            official_backfill_busy: AtomicBool::new(false),
            used_test_tuns: Arc::new(Mutex::new(HashSet::new())),
            last_targeted_probe_epoch: AtomicU64::new(0),
            scan_state: RwLock::new(json!({"phase": "init", "message": "初始化完成"})),
            logs: log_buffer,
        });
        engine.log(
            "INFO",
            "Core",
            &format!(
                "Aimili Rust 引擎初始化，IPv6-only={}，OpenVPN {}.{}",
                engine.outer.is_ipv6_only(),
                engine.openvpn_version.0,
                engine.openvpn_version.1
            ),
        );
        let _ = engine.me.set(Arc::downgrade(&engine));
        Ok(engine)
    }

    pub fn log(&self, level: &str, source: &str, message: &str) {
        let short: String = message.chars().take(800).collect();
        match level {
            "ERROR" => tracing::error!(source = source, "{}", short),
            "WARNING" | "WARN" => tracing::warn!(source = source, "{}", short),
            "DEBUG" => tracing::debug!(source = source, "{}", short),
            _ => tracing::info!(source = source, "{}", short),
        }
    }

    pub fn recent_logs(&self, limit: usize) -> Vec<LogItem> {
        let l = self.logs.lock().unwrap();
        l.iter()
            .rev()
            .take(limit.min(1000))
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    }
    pub fn clear_logs(&self) {
        self.logs.lock().unwrap().clear();
        let p = crate::logging::log_file_path(&self.paths.data_dir);
        if let Err(err) = crate::logging::truncate_log_file(&p) {
            tracing::warn!("failed to truncate log file {}: {}", p.display(), err);
        }
    }

    pub async fn get_settings(&self) -> Settings {
        self.settings.read().await.clone()
    }

    pub async fn update_settings<F>(&self, f: F) -> Result<Settings>
    where
        F: FnOnce(&mut Settings),
    {
        let mut next = self.settings.read().await.clone();
        f(&mut next);
        next.normalize();
        self.paths.save_settings(&next)?;
        self.apply_live_settings(&next).await;
        *self.settings.write().await = next.clone();
        Ok(next)
    }

    async fn apply_live_settings(&self, next: &Settings) {
        {
            let mut live = self.proxy_shared.live.write().await;
            live.auth = next.proxy.auth_pair();
            live.connect_timeout_secs = next.proxy.connect_timeout_secs;
            live.relay_idle_timeout_secs = next.proxy.relay_idle_timeout_secs;
            live.dns_cache_ttl_secs = next.proxy.dns_cache_ttl_secs;
        }
        match build_feed(next, &self.paths, &self.outer) {
            Ok(new_feed) => {
                *self.feed.write().await = new_feed;
            }
            Err(e) => {
                self.log(
                    "WARNING",
                    "Nodes",
                    &format!("更新节点源客户端失败（沿用原客户端）: {e}"),
                );
                let feed = self.feed.read().await;
                *feed.discovery_countries.write().await = next.routing.discovery_countries.clone();
            }
        }
    }

    pub async fn persist_nodes(&self) {
        let snapshot = self.nodes.read().await.clone();
        if let Ok(bytes) = serde_json::to_vec(&snapshot) {
            let _ = atomic_write(&self.paths.nodes_file(), &bytes, 0o600);
        }
    }

    fn get_slot_lock(&self, slot: u32) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.slot_locks.lock().unwrap();
        map.entry(slot)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    fn default_tunnel_dns(&self, settings: &Settings) -> Vec<Ipv4Addr> {
        let d = settings.proxy.tunnel_dns_ipv4();
        if d.is_empty() {
            vec!["8.8.8.8".parse().unwrap(), "1.1.1.1".parse().unwrap()]
        } else {
            d
        }
    }

    fn slot_table_for(&self, settings: &Settings, slot: u32) -> u32 {
        settings.multi_exit.table_base + slot
    }

    fn slot_mark_for(slot: u32) -> u32 {
        0x200 + slot
    }

    fn slot_pref_base(slot: u32) -> u32 {
        11000 + slot * 3
    }

    fn slot_key(slot: u32) -> String {
        format!("slot:{slot}")
    }

    fn main_pref_base() -> u32 {
        1000
    }
}

fn build_feed(settings: &Settings, paths: &Paths, outer: &OuterNetwork) -> Result<NodeFeed> {
    let http = outer.reqwest_client(
        settings.network.api_fetch_timeout_secs,
        10,
        &settings.network.upstream_http_proxy,
    )?;
    let mut feed = NodeFeed::new(
        http,
        settings.network.api_urls.clone(),
        paths.snapshot_file(),
        settings.network.api_fetch_timeout_secs,
        settings.network.max_scan_rows,
        Some(include_str!("../mirror/vpngate.csv").to_string()),
    );
    feed.fetch_mode = settings.network.fetch_mode.clone();
    feed.merge_window_secs = settings.network.api_merge_window_secs;
    *feed.discovery_countries.try_write().unwrap() = settings.routing.discovery_countries.clone();
    Ok(feed)
}

fn merge_enrichment_only(dst: &mut Node, src: &Node) {
    dst.owner = src.owner.clone();
    dst.asn = src.asn.clone();
    dst.as_name = src.as_name.clone();
    dst.location = src.location.clone();
    dst.ip_type = src.ip_type.clone();
    dst.quality = src.quality.clone();
    dst.is_proxy = src.is_proxy;
    dst.is_hosting = src.is_hosting;
    dst.is_mobile = src.is_mobile;
    dst.geo_country_short = src.geo_country_short.clone();
    dst.ip_type_reason = src.ip_type_reason.clone();
}

impl Engine {
    pub async fn start(self: &Arc<Self>, shutdown: watch::Receiver<bool>) -> Result<()> {
        cleanup_orphan_processes(&self.owner_id, &self.paths.runtime_dir()).await;
        {
            let s0 = self.get_settings().await;
            self.routing
                .purge_stale_prefs(
                    s0.routing.main_table,
                    s0.routing.main_mark,
                    s0.multi_exit.table_base,
                    s0.multi_exit.dev_base,
                    s0.multi_exit.max_slots,
                )
                .await;
        }
        if let Ok(entries) = std::fs::read_dir(self.paths.runtime_dir()) {
            for e in entries.flatten() {
                let p = e.path();
                if p.starts_with(self.paths.runtime_dir()) {
                    if p.is_dir() {
                        let _ = std::fs::remove_dir_all(&p);
                    } else {
                        let _ = std::fs::remove_file(&p);
                    }
                }
            }
        }
        self.ensure_main_proxy().await?;

        // 1. Feed refresh task.
        {
            let eng = self.clone();
            let mut sd = shutdown.clone();
            tokio::spawn(async move {
                if let Err(e) = eng.refresh_nodes().await {
                    eng.log("WARNING", "Nodes", &format!("初始节点拉取失败: {e}"));
                }
                loop {
                    let base_secs = eng.get_settings().await.network.fetch_interval_secs.max(60);
                    let got_official = {
                        let st = eng.scan_state.read().await;
                        st.get("official_in_pool")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    };
                    // If mirror fallback is still active, retry official source within <=120s instead of waiting 21 minutes.
                    let secs = if got_official {
                        base_secs
                    } else {
                        base_secs.min(120)
                    };
                    tokio::select! {
                        _ = sd.changed() => break,
                        _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
                    }
                    let got_official_after_sleep = {
                        let st = eng.scan_state.read().await;
                        st.get("official_in_pool")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    };
                    if (!got_official && got_official_after_sleep)
                        || eng.official_backfill_busy.load(Ordering::SeqCst)
                    {
                        continue;
                    }
                    if let Err(e) = eng.refresh_nodes().await {
                        eng.log(
                            "WARNING",
                            "Nodes",
                            &format!("周期拉取失败（继续使用现有池）: {e}"),
                        );
                    }
                }
            });
        }
        // 2a. Continuous tiered probing rounds (start immediately, independent of IP enrichment).
        {
            let eng = self.clone();
            let mut sd = shutdown.clone();
            tokio::spawn(async move {
                loop {
                    let n = eng.probe_round().await.unwrap_or(0);
                    let hungry = eng.pool_hungry().await;
                    let sleep_secs = if hungry {
                        if n == 0 {
                            3
                        } else {
                            2
                        }
                    } else {
                        60
                    };
                    tokio::select! {
                        _ = sd.changed() => break,
                        _ = tokio::time::sleep(Duration::from_secs(sleep_secs)) => {},
                        _ = eng.probe_wakeup.notified() => {}
                    }
                }
            });
        }
        // 2b. Independent IP classification / residential-hosting enrichment loop.
        {
            let eng = self.clone();
            let mut sd = shutdown.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(500)).await;
                loop {
                    eng.enrich_round(20).await;
                    eng.persist_nodes().await;
                    tokio::select! {
                        _ = sd.changed() => break,
                        _ = tokio::time::sleep(Duration::from_secs(12)) => {}
                    }
                }
            });
        }
        // 3. Main connection initial dial + supervision.
        {
            let eng = self.clone();
            let mut sd = shutdown.clone();
            tokio::spawn(async move {
                for _ in 0..60 {
                    if *sd.borrow() {
                        return;
                    }
                    if !eng.nodes.read().await.is_empty() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                if eng.get_settings().await.routing.enabled {
                    let _ = eng.connect_main(None, true).await;
                }
                loop {
                    let s_now = eng.get_settings().await;
                    let healthy = {
                        let st = eng.main_state.read().await;
                        st.status == "up" && st.egress_ok
                    };
                    let secs = if healthy {
                        s_now.routing.check_interval_secs.clamp(15, 600)
                    } else {
                        5
                    };
                    tokio::select! {
                        _ = sd.changed() => break,
                        _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
                    }
                    eng.main_health_tick().await;
                }
            });
        }
        // 4. Slot lifecycle supervisor.
        {
            let eng = self.clone();
            let mut sd = shutdown.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(4)).await;
                loop {
                    eng.supervise_slots_once().await;
                    let secs = eng
                        .get_settings()
                        .await
                        .multi_exit
                        .check_interval_secs
                        .clamp(10, 600);
                    tokio::select! {
                        _ = sd.changed() => break,
                        _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
                    }
                }
            });
        }
        // 5. Slot real-egress checker.
        {
            let eng = self.clone();
            let mut sd = shutdown.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(20)).await;
                loop {
                    eng.check_all_slots_egress().await;
                    let secs = eng
                        .get_settings()
                        .await
                        .multi_exit
                        .egress_check_interval_secs
                        .clamp(15, 900);
                    tokio::select! {
                        _ = sd.changed() => break,
                        _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
                    }
                }
            });
        }
        Ok(())
    }

    pub async fn shutdown(&self) {
        self.log("INFO", "Core", "正在优雅停止所有隧道与路由规则…");
        let slot_tuns: Vec<(u32, OpenVpnProcess)> = {
            let mut m = self.slot_tunnels.lock().await;
            std::mem::take(&mut *m).into_iter().collect()
        };
        for (_i, p) in slot_tuns {
            p.stop().await;
        }
        if let Some(p) = self.main_tunnel.lock().await.take() {
            p.stop().await;
        }
        let proxies: Vec<ProxyServerHandle> = {
            let mut m = self.slot_proxies.lock().await;
            std::mem::take(&mut *m).into_values().collect()
        };
        for h in proxies {
            h.stop().await;
        }
        if let Some(h) = self.main_proxy.lock().await.take() {
            h.stop().await;
        }
        self.routing.cleanup_all().await;
        self.log("INFO", "Core", "清理完成");
    }

    async fn apply_fetched_nodes(
        &self,
        fetched: Vec<Node>,
        keep_existing_unlisted: bool,
        max_rows: usize,
    ) -> Result<usize> {
        // Write config files before taking the pool write lock (paths are deterministic per node id).
        let mut prepared = Vec::with_capacity(fetched.len());
        for mut n in fetched {
            let cfg_path = write_node_config_file(&self.paths.configs_dir(), &n)?;
            n.config_file = cfg_path.to_string_lossy().to_string();
            prepared.push(n);
        }

        let mut guard = self.nodes.write().await;
        let prev_vec = std::mem::take(&mut *guard);
        let prev_map: HashMap<String, Node> =
            prev_vec.into_iter().map(|n| (n.id.clone(), n)).collect();
        let mut seen = std::collections::HashSet::new();
        let mut merged = Vec::with_capacity(prepared.len());

        for mut n in prepared {
            if !seen.insert(n.id.clone()) {
                continue;
            }
            if let Some(old) = prev_map.get(&n.id) {
                merge_enrichment_only(&mut n, old);
                if matches!(
                    old.probe_status.as_str(),
                    "available" | "unavailable" | "testing" | "queued"
                ) {
                    n.probe_status = old.probe_status.clone();
                    n.probe_message = old.probe_message.clone();
                    n.probed_at = old.probed_at;
                    n.probe_exit_ip = old.probe_exit_ip.clone();
                    n.latency_ms = old.latency_ms;
                }
                if old.tcp_rtt_at > 0.0 {
                    n.tcp_rtt_ms = old.tcp_rtt_ms;
                    n.tcp_rtt_status = old.tcp_rtt_status.clone();
                    n.tcp_rtt_at = old.tcp_rtt_at;
                }
            }
            merged.push(n);
        }
        if keep_existing_unlisted {
            for (id, old) in &prev_map {
                if !seen.contains(id) {
                    let mut kept = old.clone();
                    kept.country = crate::country::translate_country(&kept.country);
                    merged.push(kept);
                }
            }
        }

        self.classifier.apply_cached_to_nodes(&mut merged);
        merged.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
        if max_rows > 0 && merged.len() > max_rows {
            merged.truncate(max_rows);
        }
        let total = merged.len();
        *guard = merged;
        drop(guard);
        self.persist_nodes().await;
        // Wake background probe loop immediately (e.g. official nodes merged by backfill while loop sleeps 60s).
        self.probe_wakeup.notify_one();
        Ok(total)
    }

    async fn write_scan_fields(
        &self,
        phase: &str,
        source: &str,
        total: usize,
        last_fetch_at: f64,
        message: &str,
        official_in_pool: bool,
    ) {
        *self.scan_state.write().await = json!({
            "phase": phase,
            "message": message,
            "last_fetch_at": last_fetch_at,
            "source": source,
            "node_count": total,
            "official_in_pool": official_in_pool,
        });
    }

    pub async fn refresh_nodes(&self) -> Result<String> {
        if self.feed_busy.swap(true, Ordering::SeqCst) {
            return Ok("节点拉取正在进行中".to_string());
        }
        let _guard = BusyFlagGuard {
            flag: &self.feed_busy,
        };
        let s = self.get_settings().await;
        let feed = self.feed.read().await.clone();
        *feed.discovery_countries.write().await = s.routing.discovery_countries.clone();
        let max_rows = s.network.max_scan_rows;

        // Race mode, or custom URLs without official vpngate.net: run standard merge/race directly.
        if s.network.fetch_mode == "race" || feed.official_urls().is_empty() {
            let (source, _csv, fetched) = feed.fetch_best_csv().await?;
            let total = self.apply_fetched_nodes(fetched, true, max_rows).await?;
            let now = now_ts();
            let official_in_pool = s.network.fetch_mode != "race"
                || source.starts_with("官方源")
                || feed.official_urls().is_empty();
            self.write_scan_fields(
                "fetched",
                &source,
                total,
                now,
                &format!("节点列表已更新：{total} 个节点"),
                official_in_pool,
            )
            .await;
            self.log(
                "INFO",
                "Nodes",
                &format!("节点列表更新完成：{total} 个（来源 {source}）"),
            );
            return Ok(format!("已更新 {total} 个节点（{source}）"));
        }

        // Official-first strategy:
        // 1) Prefer official source within fast window; merge with already-returned mirrors on success.
        // 2) If official is slow/unavailable, apply mirror immediately and backfill official later (with one later retry).
        let official_url = match feed.official_urls().into_iter().next() {
            Some(u) => u,
            None => unreachable!(),
        };
        let mirror_urls = feed.other_urls();
        let fast_window = Duration::from_secs(s.network.api_merge_window_secs.clamp(3, 60));

        let (prev_ts, prev_src) = {
            let st = self.scan_state.read().await;
            (
                st.get("last_fetch_at")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0),
                st.get("source")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            )
        };
        let cur_pool_n = self.nodes.read().await.len();
        *self.scan_state.write().await = json!({
            "phase": "fetching",
            "message": "正在优先拉取官方源…",
            "last_fetch_at": prev_ts,
            "source": prev_src,
            "node_count": cur_pool_n,
            "official_in_pool": prev_ts > 0.0,
        });

        // Spawn official task and notify completion over oneshot so we can hand pending receiver to backfill task.
        let (off_tx, mut off_rx) = tokio::sync::oneshot::channel::<Result<Vec<Node>>>();
        {
            let f = feed.clone();
            let u = official_url.clone();
            tokio::spawn(async move {
                let r = f.fetch_one(&u).await.map(|(_, nodes)| nodes);
                let _ = off_tx.send(r);
            });
        }

        // Spawn mirror tasks concurrently so fallback data is ready if official is slow.
        let mut mirror_set = tokio::task::JoinSet::new();
        for u in &mirror_urls {
            let f = feed.clone();
            let url_c = u.clone();
            mirror_set.spawn(async move {
                let r = f.fetch_one(&url_c).await;
                (url_c, r)
            });
        }

        let start = tokio::time::Instant::now();
        let deadline = start + fast_window;
        let mut off_res: Option<Result<Vec<Node>>> = None;
        let mut off_rx_done = false;
        let mut mirror_ok: Vec<(String, String, Vec<Node>)> = Vec::new();

        while !off_rx_done {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let wait = deadline - now;
            tokio::select! {
                r = &mut off_rx, if !off_rx_done => {
                    off_rx_done = true;
                    off_res = Some(match r {
                        Ok(inner) => inner,
                        Err(_) => Err(anyhow::anyhow!("official fetch channel closed")),
                    });
                }
                joined = mirror_set.join_next(), if !mirror_set.is_empty() => {
                    if let Some(Ok((url, Ok((csv, nodes))))) = joined {
                        mirror_ok.push((url, csv, nodes));
                    }
                }
                _ = tokio::time::sleep(wait) => {
                    break;
                }
            }
        }

        if let Some(Ok(off_nodes)) = off_res {
            // Official succeeded within fast window: merge official (priority) with mirrors collected so far.
            let off_count = off_nodes.len();
            let mut lists = vec![off_nodes];
            let mut mirror_total = 0usize;
            for (_, _, mnodes) in mirror_ok {
                mirror_total += mnodes.len();
                lists.push(mnodes);
            }
            mirror_set.abort_all();
            let merged = crate::feed::merge_source_nodes(&lists, max_rows);
            let total = self.apply_fetched_nodes(merged, true, max_rows).await?;
            let now = now_ts();
            let label = if mirror_total == 0 {
                crate::feed::short_source_name(&official_url)
            } else {
                format!(
                    "{} {} + 镜像 {}（已合并去重）",
                    crate::feed::short_source_name(&official_url),
                    off_count,
                    mirror_total
                )
            };
            self.write_scan_fields(
                "fetched",
                &label,
                total,
                now,
                &format!("官方源拉取成功，当前池 {total} 个节点"),
                true,
            )
            .await;
            self.log(
                "INFO",
                "Nodes",
                &format!("官方源优先拉取完成：当前池 {total} 个节点（{label}）"),
            );
            return Ok(format!("已更新 {total} 个节点（{label}）"));
        }

        // Official slow or failed fast: ensure we have mirror nodes (give mirrors short extra time if not finished yet).
        let mirror_wait_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        while mirror_ok.is_empty() && !mirror_set.is_empty() {
            let now = tokio::time::Instant::now();
            if now >= mirror_wait_deadline {
                break;
            }
            let wait = mirror_wait_deadline - now;
            tokio::select! {
                joined = mirror_set.join_next() => {
                    if let Some(Ok((url, Ok((csv, nodes))))) = joined {
                        mirror_ok.push((url, csv, nodes));
                    }
                }
                _ = tokio::time::sleep(wait) => { break; }
            }
        }
        mirror_set.abort_all();

        if !mirror_ok.is_empty() {
            let mirror_label = crate::feed::short_source_name(&mirror_ok[0].0);
            let mut m_lists = Vec::new();
            for (_, _, mnodes) in &mirror_ok {
                m_lists.push(mnodes.clone());
            }
            let mirror_merged = crate::feed::merge_source_nodes(&m_lists, max_rows);
            let total = self
                .apply_fetched_nodes(mirror_merged, true, max_rows)
                .await?;
            let now = now_ts();
            let fallback_source = format!("{mirror_label}（官方源响应慢，先兜底）");
            self.write_scan_fields(
                "backfilling",
                &fallback_source,
                total,
                now,
                &format!("已先用镜像更新（{total} 个），后台拉取官方源合并中"),
                false,
            )
            .await;
            self.log(
                "INFO",
                "Nodes",
                &format!("官方源在窗口内未返回，已先用 {mirror_label} 更新（{total} 个），后台继续拉取官方源并合并"),
            );

            // Spawn background official backfill + delayed retry -> union merge into current pool.
            let pending_rx: Option<NodesFetchRx> = if !off_rx_done { Some(off_rx) } else { None };

            if self
                .official_backfill_busy
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                if let Some(eng) = self.me.get().and_then(|w| w.upgrade()) {
                    tokio::spawn(async move {
                        let _bf_guard = BusyFlagGuard {
                            flag: &eng.official_backfill_busy,
                        };
                        let mut got_official: Option<Vec<Node>> = None;
                        if let Some(mut rx) = pending_rx {
                            let budget = eng
                                .get_settings()
                                .await
                                .network
                                .api_fetch_timeout_secs
                                .max(85)
                                .saturating_add(15);
                            if let Ok(Ok(Ok(nodes))) =
                                tokio::time::timeout(Duration::from_secs(budget), &mut rx).await
                            {
                                if !nodes.is_empty() {
                                    got_official = Some(nodes);
                                }
                            }
                        }

                        if got_official.is_none() {
                            eng.log(
                                "INFO",
                                "Nodes",
                                "官方源首轮未成功，30 秒后自动再次拉取官方源…",
                            );
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            eng.log("INFO", "Nodes", "正在再次拉取官方源…");
                            if let Ok((_csv, nodes)) = feed.fetch_one(&official_url).await {
                                if !nodes.is_empty() {
                                    got_official = Some(nodes);
                                }
                            }
                        }

                        if let Some(nodes) = got_official {
                            let off_cnt = nodes.len();
                            match eng.apply_fetched_nodes(nodes, true, max_rows).await {
                                Ok(new_total) => {
                                    let now = now_ts();
                                    let label =
                                        format!("官方源 {} + 镜像（补拉合并去重）", off_cnt);
                                    eng.write_scan_fields(
                                        "fetched",
                                        &label,
                                        new_total,
                                        now,
                                        &format!("官方源已补拉合并进当前池（{new_total} 个节点）"),
                                        true,
                                    )
                                    .await;
                                    eng.log(
                                        "INFO",
                                        "Nodes",
                                        &format!("官方源补拉成功：已与镜像合并去重，当前池 {new_total} 个节点"),
                                    );
                                }
                                Err(e) => {
                                    eng.log("WARNING", "Nodes", &format!("补拉合并写入失败: {e}"));
                                }
                            }
                        } else {
                            let cur_n = eng.nodes.read().await.len();
                            let prev_ts = {
                                let st = eng.scan_state.read().await;
                                st.get("last_fetch_at")
                                    .and_then(|v| v.as_f64())
                                    .unwrap_or_else(now_ts)
                            };
                            let label = format!("{mirror_label}（官方源暂未获取成功）");
                            eng.write_scan_fields(
                                "fetched",
                                &label,
                                cur_n,
                                prev_ts,
                                "官方源暂未获取成功，继续使用镜像，稍后自动重试",
                                false,
                            )
                            .await;
                            eng.log(
                                "WARNING",
                                "Nodes",
                                "官方源补拉及重试暂未成功，当前继续使用镜像节点；后台将自动再次优先拉取官方源",
                            );
                        }
                    });
                } else {
                    self.official_backfill_busy.store(false, Ordering::SeqCst);
                }
            }

            return Ok(format!(
                "官方源响应较慢，已先用镜像更新 {total} 个节点，后台继续拉取官方源合并"
            ));
        }

        // No network source available: offline fallback snapshot.
        let (source, _csv, fetched) = feed.fetch_offline_fallback().await?;
        let total = self.apply_fetched_nodes(fetched, false, max_rows).await?;
        let now = now_ts();
        self.write_scan_fields(
            "fetched",
            &source,
            total,
            now,
            &format!("离线兜底：{source}"),
            false,
        )
        .await;
        Ok(format!("已使用{source}更新 {total} 个节点"))
    }

    fn slot_filter_specs(&self, s: &Settings) -> Vec<SlotFilterSpec> {
        let mut active = s.multi_exit.active_slots.clone();
        active.sort_unstable();
        active.dedup();
        active
            .into_iter()
            .filter(|i| !s.multi_exit.paused_slots.contains(i))
            .map(|i| SlotFilterSpec {
                country: s.effective_slot_country(i),
                ip_type: s.effective_slot_ip_type(i),
                isp: s.effective_slot_isp(i),
            })
            .collect()
    }

    fn node_priority_score(&self, n: &Node, s: &Settings, slot_specs: &[SlotFilterSpec]) -> i64 {
        let mut score = n.score / 100;
        for spec in slot_specs {
            if matches_loose_slot_filter(n, spec, false) {
                score += 2_000_000;
            } else if matches_loose_slot_filter(n, spec, true) {
                // Country matches but IP type not yet classified: probe after known matches to discover more of this type.
                score += 300_000;
            }
        }
        if s.routing.enabled {
            let country_ok =
                country_matches(&n.country_short, &n.country, &s.routing.force_country);
            if country_ok
                && s.routing.routing_ip_type.matches(&n.ip_type)
                && isp_matches(&n.owner, &n.as_name, &n.asn, &s.routing.routing_isp)
            {
                score += 500_000;
            }
        }
        score
    }

    pub async fn enrich_round(&self, batch_size: usize) -> usize {
        let s = self.get_settings().await;
        let specs = self.slot_filter_specs(&s);
        let mut local_nodes = self.nodes.read().await.clone();
        if local_nodes.is_empty() {
            return 0;
        }
        let mut idxs: Vec<usize> = (0..local_nodes.len()).collect();
        let scores: Vec<i64> = local_nodes
            .iter()
            .map(|n| self.node_priority_score(n, &s, &specs))
            .collect();
        idxs.sort_by(|a, b| scores[*b].cmp(&scores[*a]));
        self.classifier
            .enrich_batch(&mut local_nodes, &idxs, batch_size)
            .await;
        let mut map: HashMap<String, Node> = HashMap::new();
        for n in local_nodes {
            map.insert(n.id.clone(), n);
        }
        let mut cur = self.nodes.write().await;
        for dst in cur.iter_mut() {
            if let Some(src) = map.get(&dst.id) {
                merge_enrichment_only(dst, src);
            }
        }
        1
    }

    pub async fn probe_round(&self) -> Result<usize> {
        if self.probe_busy.swap(true, Ordering::SeqCst) {
            return Ok(0);
        }
        let _guard = BusyFlagGuard {
            flag: &self.probe_busy,
        };
        let s = self.get_settings().await;
        let batch = s.openvpn.probe_batch_size.clamp(4, 32);
        self.probe_nodes_internal(Vec::new(), batch, false).await
    }

    async fn pool_hungry(&self) -> bool {
        let s = self.get_settings().await;
        let need = s.routing.enabled || !s.multi_exit.active_slots.is_empty();
        if !need {
            return false;
        }
        let now = now_ts();
        let nodes = self.nodes.read().await;
        nodes.iter().any(|n| match n.probe_status.as_str() {
            "not_checked" => true,
            "testing" | "queued" => false,
            "available" => now - n.probed_at >= PROBE_AVAILABLE_TTL_SECS,
            "unavailable" => now - n.probed_at >= PROBE_FAILED_RETRY_SECS,
            _ => now - n.probed_at >= PROBE_FAILED_RETRY_SECS,
        })
    }

    pub async fn probe_nodes_public(&self, ids: Vec<String>, limit: usize) -> Result<usize> {
        let wave_size = self
            .get_settings()
            .await
            .openvpn
            .probe_batch_size
            .clamp(4, 32);
        let max_total = limit.max(1);
        let mut done_count = 0usize;
        if !ids.is_empty() {
            let mut seen = HashSet::new();
            let unique_ids: Vec<String> = ids
                .into_iter()
                .filter(|id| !id.trim().is_empty() && seen.insert(id.clone()))
                .take(max_total)
                .collect();
            for chunk in unique_ids.chunks(wave_size) {
                if chunk.is_empty() {
                    continue;
                }
                let len = chunk.len();
                let n = self.probe_nodes_internal(chunk.to_vec(), len, true).await?;
                done_count += n;
            }
        } else {
            let mut remaining = max_total;
            while remaining > 0 {
                let take = remaining.min(wave_size);
                let n = self.probe_nodes_internal(Vec::new(), take, false).await?;
                if n == 0 {
                    break;
                }
                done_count += n;
                remaining = remaining.saturating_sub(n);
            }
        }
        self.persist_nodes().await;
        Ok(done_count)
    }

    pub async fn measure_tcp_rtt_batch(&self, ids: Vec<String>) -> Vec<serde_json::Value> {
        let mut seen = HashSet::new();
        let ordered_ids: Vec<String> = ids
            .into_iter()
            .filter(|id| !id.trim().is_empty() && seen.insert(id.clone()))
            .take(50)
            .collect();
        if ordered_ids.is_empty() {
            return Vec::new();
        }
        let wanted: HashSet<&str> = ordered_ids.iter().map(String::as_str).collect();
        let to_test: Vec<Node> = {
            let nodes = self.nodes.read().await;
            nodes
                .iter()
                .filter(|n| wanted.contains(n.id.as_str()))
                .cloned()
                .collect()
        };
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(24));
        let outer = self.outer.clone();
        let mut set = tokio::task::JoinSet::new();
        for n in to_test {
            let sem_c = sem.clone();
            let outer_c = outer.clone();
            set.spawn(async move {
                let Ok(_permit) = sem_c.acquire_owned().await else {
                    return None;
                };
                let measured = tokio::time::timeout(
                    std::time::Duration::from_secs(7),
                    crate::probe::measure_node_tcp_rtt(&outer_c, &n, 5),
                )
                .await
                .unwrap_or_else(|_| (0, "fail".to_string()));
                Some((n.id, measured.0, measured.1, crate::models::now_ts()))
            });
        }
        let mut results: HashMap<String, (u64, String, f64)> = HashMap::new();
        while let Some(Ok(Some((id, rtt_ms, status, at)))) = set.join_next().await {
            results.insert(id, (rtt_ms, status, at));
        }
        {
            let mut nodes = self.nodes.write().await;
            for n in nodes.iter_mut() {
                if let Some((rtt_ms, status, at)) = results.get(&n.id) {
                    n.tcp_rtt_ms = *rtt_ms;
                    n.tcp_rtt_status = status.clone();
                    n.tcp_rtt_at = *at;
                }
            }
        }
        self.persist_nodes().await;
        ordered_ids
            .into_iter()
            .filter_map(|id| {
                results.get(&id).map(|(rtt_ms, status, at)| {
                    serde_json::json!({
                        "id": id,
                        "tcp_rtt_ms": rtt_ms,
                        "tcp_rtt_status": status,
                        "tcp_rtt_at": at,
                    })
                })
            })
            .collect()
    }

    async fn probe_nodes_internal(
        &self,
        ids: Vec<String>,
        batch_limit: usize,
        explicit: bool,
    ) -> Result<usize> {
        let s = self.get_settings().await;
        let specs = self.slot_filter_specs(&s);
        let now = now_ts();
        let id_set: HashSet<String> = ids.into_iter().collect();
        let busy_node_ids: HashSet<String> = if explicit {
            HashSet::new()
        } else {
            let mut b = self.current_slot_node_ids(None).await;
            let m = self.main_state.read().await;
            if m.status != "disconnected" && !m.node_id.is_empty() {
                b.insert(m.node_id.clone());
            }
            b
        };
        let scores: Vec<i64> = {
            let nodes = self.nodes.read().await;
            nodes
                .iter()
                .map(|n| self.node_priority_score(n, &s, &specs))
                .collect()
        };
        // Select one wave and immediately mark it "testing" under the same lock:
        // unselected nodes stay "not_checked" instead of lingering in a fake "queued" backlog.
        let to_probe: Vec<Node> = {
            let mut nodes = self.nodes.write().await;
            let selected = select_probe_batch(
                nodes.as_mut_slice(),
                &scores,
                &id_set,
                &busy_node_ids,
                explicit,
                batch_limit,
                now,
            );
            let sel_ids: HashSet<&str> = selected.iter().map(|n| n.id.as_str()).collect();
            for n in nodes.iter_mut() {
                if sel_ids.contains(n.id.as_str()) {
                    n.probe_status = "testing".to_string();
                    n.probe_message = "正在检测中…".to_string();
                }
            }
            selected
        };
        let wave_ids: Vec<String> = to_probe.iter().map(|n| n.id.clone()).collect();
        let count = to_probe.len();
        if count == 0 {
            return Ok(0);
        }

        let default_dns = self.default_tunnel_dns(&s);
        let probe_ctx = ProbeContext {
            paths: self.paths.clone(),
            outer: self.outer.clone(),
            routing: self.routing.clone(),
            proxy_shared: self.proxy_shared.clone(),
            openvpn_binary: s.openvpn.binary.clone(),
            openvpn_version: self.openvpn_version,
            auth_username: s.openvpn.username.clone(),
            auth_password: s.openvpn.password.clone(),
            ready_timeout_secs: s.openvpn.ready_timeout_secs,
            connect_timeout_secs: s.openvpn.connect_timeout_secs,
            tcp_prescreen_secs: 5,
            owner_id: self.owner_id.clone(),
            used_test_tuns: self.used_test_tuns.clone(),
            default_tunnel_dns: Arc::new(Mutex::new(default_dns)),
        };
        let nodes_arc = self.nodes.clone();
        let mut set = JoinSet::new();
        for n in to_probe {
            let ctx_c = probe_ctx.clone();
            let nodes_c = nodes_arc.clone();
            set.spawn(async move {
                // All nodes in this wave start probing concurrently (16 at a time by default).
                let result = probe_single_node(&ctx_c, n).await;
                let mut list = nodes_c.write().await;
                if let Some(dst) = list.iter_mut().find(|x| x.id == result.id) {
                    dst.probe_status = result.probe_status;
                    dst.probe_message = result.probe_message;
                    dst.probe_exit_ip = result.probe_exit_ip;
                    dst.latency_ms = result.latency_ms;
                    dst.tcp_rtt_ms = result.tcp_rtt_ms;
                    dst.tcp_rtt_status = result.tcp_rtt_status.clone();
                    dst.tcp_rtt_at = result.tcp_rtt_at;
                    dst.probed_at = result.probed_at;
                }
            });
        }
        let finished_all =
            tokio::time::timeout(Duration::from_secs(PROBE_WAVE_TIMEOUT_SECS), async {
                while set.join_next().await.is_some() {}
            })
            .await
            .is_ok();
        if !finished_all {
            set.abort_all();
            let now_end = now_ts();
            let mut list = self.nodes.write().await;
            for wid in &wave_ids {
                if let Some(dst) = list.iter_mut().find(|x| &x.id == wid) {
                    if dst.probe_status == "testing" {
                        dst.probe_status = "unavailable".to_string();
                        dst.probe_message =
                            format!("本批 {PROBE_WAVE_TIMEOUT_SECS}s 内未完成探测，冷却后再试");
                        dst.probed_at = now_end;
                    }
                }
            }
            drop(list);
            self.log(
                "INFO",
                "Nodes",
                &format!("本批探测超过 {PROBE_WAVE_TIMEOUT_SECS}s，已完成节点已记录结果，未完成的慢节点进入冷却"),
            );
        }
        self.persist_nodes().await;
        Ok(count)
    }
}

fn ensure_config_text_for(node: &mut Node) {
    if node.config_text.is_empty() && !node.config_file.is_empty() {
        if let Ok(t) = std::fs::read_to_string(&node.config_file) {
            node.config_text = t;
        }
    }
}

impl Engine {
    async fn ensure_main_proxy(&self) -> Result<()> {
        let mut guard = self.main_proxy.lock().await;
        if guard.is_some() {
            return Ok(());
        }
        let s = self.get_settings().await;
        let dns = self.default_tunnel_dns(&s);
        let binding =
            TunnelBinding::disconnected(&s.routing.main_device, s.routing.main_mark, &dns)
                .with_scope("主出口");
        let handle = start_proxy_server(
            &s.proxy.main_host,
            s.proxy.main_port,
            binding,
            self.proxy_shared.clone(),
        )
        .await?;
        self.log(
            "INFO",
            "Proxy",
            &format!(
                "主代理监听 {}:{}",
                s.proxy.main_host,
                handle.local_addr.port()
            ),
        );
        *guard = Some(handle);
        Ok(())
    }

    pub async fn main_proxy_url(&self) -> String {
        let s = self.get_settings().await;
        socks5_url(
            &s.proxy.main_host,
            s.proxy.main_port,
            s.proxy.auth_pair().as_ref(),
        )
    }

    async fn pick_main_node(&self, exclude_node_id: &str) -> Option<Node> {
        let s = self.get_settings().await;
        let nodes = self.nodes.read().await;
        let mut used_slots = HashSet::new();
        if s.multi_exit.exclude_main_node {
            let live = self.slot_live.read().await;
            for v in live.values() {
                if !v.node_id.is_empty() && v.status != "paused" && v.status != "disabled" {
                    used_slots.insert(v.node_id.clone());
                }
            }
        }
        let now = now_ts();
        let bad = self.main_bad_nodes.lock().unwrap().clone();
        let nat64_pref_tcp = self.outer.is_ipv6_only() && s.multi_exit.prefer_tcp_on_nat64;

        let sort_nodes = |mut pool: Vec<&Node>| -> Option<Node> {
            pool.sort_by(|a, b| {
                let ra = if nat64_pref_tcp {
                    if a.transport_is_tcp() {
                        0
                    } else {
                        1
                    }
                } else {
                    0
                };
                let rb = if nat64_pref_tcp {
                    if b.transport_is_tcp() {
                        0
                    } else {
                        1
                    }
                } else {
                    0
                };
                let la = if a.latency_ms == 0 {
                    999_999
                } else {
                    a.latency_ms
                };
                let lb = if b.latency_ms == 0 {
                    999_999
                } else {
                    b.latency_ms
                };
                ra.cmp(&rb)
                    .then_with(|| la.cmp(&lb))
                    .then_with(|| b.score.cmp(&a.score))
            });
            pool.into_iter().next().cloned()
        };

        let base_ok = |n: &Node, check_country: bool| -> bool {
            if n.probe_status != "available"
                || n.id == exclude_node_id
                || used_slots.contains(&n.id)
            {
                return false;
            }
            if bad.get(&n.id).map(|u| *u > now).unwrap_or(false) {
                return false;
            }
            if !s.routing.routing_ip_type.matches(&n.ip_type) {
                return false;
            }
            if !isp_matches(&n.owner, &n.as_name, &n.asn, &s.routing.routing_isp) {
                return false;
            }
            if (s.routing.mode == "fixed_region" || check_country)
                && !country_matches(&n.country_short, &n.country, &s.routing.force_country)
            {
                return false;
            }
            true
        };

        if s.routing.mode == "fixed_ip" && !s.routing.fixed_node_id.is_empty() {
            if let Some(n) = nodes.iter().find(|n| {
                n.id == s.routing.fixed_node_id
                    && n.probe_status == "available"
                    && !bad.get(&n.id).map(|u| *u > now).unwrap_or(false)
            }) {
                return Some(n.clone());
            }
        }
        if s.routing.mode == "favorites" {
            let fav: Vec<&Node> = nodes
                .iter()
                .filter(|n| s.routing.favorite_node_ids.contains(&n.id) && base_ok(n, false))
                .collect();
            if let Some(n) = sort_nodes(fav) {
                return Some(n);
            }
            if !s.routing.fav_fail_fallback {
                return None;
            }
        }
        let pool: Vec<&Node> = nodes
            .iter()
            .filter(|n| {
                base_ok(
                    n,
                    s.routing.mode == "auto" && !s.routing.force_country.is_empty(),
                )
            })
            .collect();
        sort_nodes(pool)
    }

    async fn teardown_main_tunnel_only(&self) {
        if let Some(old) = self.main_tunnel.lock().await.take() {
            old.stop().await;
        }
        self.routing.down("main").await;
        let s = self.get_settings().await;
        if let Some(h) = self.main_proxy.lock().await.as_ref() {
            {
                let mut b = h.binding.write().await;
                b.ready = false;
                b.device = s.routing.main_device.clone();
                b.mark = s.routing.main_mark;
            }
            h.registry.reset_all();
        }
        self.tunnel_resolver.purge_device(&s.routing.main_device);
    }

    pub async fn connect_main(&self, node_id: Option<String>, auto_call: bool) -> Result<Value> {
        self.ensure_main_proxy().await?;
        let Ok(_op) = self.main_op_lock.try_lock() else {
            return Err(anyhow!("主连接正在连接或切换中，请稍后再试"));
        };
        if !auto_call {
            // Any explicit user connect (auto-pick or specific node) must re-enable supervision and
            // persist it. Otherwise routing.enabled stays false and main_health_tick never recovers it.
            self.update_settings(|s| {
                s.routing.enabled = true;
                if let Some(nid) = node_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    s.routing.mode = "fixed_ip".to_string();
                    s.routing.fixed_node_id = nid.to_string();
                }
            })
            .await?;
        }
        let chosen: Node = if let Some(nid) =
            node_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
        {
            let n = {
                let nodes = self.nodes.read().await;
                nodes.iter().find(|n| n.id == nid).cloned()
            };
            let Some(mut n) = n else {
                return Err(anyhow!("未找到节点 {nid}"));
            };
            ensure_config_text_for(&mut n);
            if n.config_text.is_empty() {
                return Err(anyhow!("节点 {nid} 缺少 OpenVPN 配置，请先刷新节点"));
            }
            n
        } else {
            let ex = {
                let cur = self.main_state.read().await;
                cur.node_id.clone()
            };
            match self.pick_main_node(&ex).await {
                Some(mut n) => {
                    ensure_config_text_for(&mut n);
                    if n.config_text.is_empty() {
                        return Err(anyhow!("选中的节点缺少 OpenVPN 配置"));
                    }
                    n
                }
                None => {
                    let total = self.nodes.read().await.len();
                    return Err(anyhow!("当前筛选条件下暂无可用节点（节点池共 {total} 个，可能仍在检测或受国家/IP类型/ISP限制）"));
                }
            }
        };

        self.teardown_main_tunnel_only().await;
        {
            let mut st = self.main_state.write().await;
            *st = SlotLive::from_node(u32::MAX, "connecting", &chosen, "正在建立主连接隧道…");
        }
        self.log(
            "INFO",
            "Main",
            &format!(
                "开始连接主出口：{} {} ({})",
                chosen.country, chosen.ip, chosen.proto
            ),
        );

        let s = self.get_settings().await;
        let dns = self.default_tunnel_dns(&s);
        let dev = s.routing.main_device.clone();
        let res = start_persistent_openvpn(
            &self.outer,
            &self.paths,
            &s.openvpn.binary,
            self.openvpn_version,
            &s.openvpn.username,
            &s.openvpn.password,
            s.openvpn.ready_timeout_secs,
            s.openvpn.connect_timeout_secs,
            &self.owner_id,
            &chosen.config_text,
            &chosen.ip,
            &dev,
            "main",
            &dns,
        )
        .await;

        let (ovpn, dns_servers) = match res {
            Ok(v) => v,
            Err(e) => {
                let short_err = e
                    .to_string()
                    .replace('\n', " ")
                    .chars()
                    .take(180)
                    .collect::<String>();
                let cd = s.routing.bad_node_cooldown_secs.clamp(60, 180);
                let retry_in = 5u64;
                self.main_bad_nodes
                    .lock()
                    .unwrap()
                    .insert(chosen.id.clone(), now_ts() + cd as f64);
                {
                    let mut nodes = self.nodes.write().await;
                    if let Some(dst) = nodes.iter_mut().find(|n| n.id == chosen.id) {
                        dst.probe_status = "unavailable".to_string();
                        dst.probe_message = format!("主连接拨号未通过（冷却 {} 秒）", cd);
                        dst.probed_at = now_ts();
                    }
                }
                self.persist_nodes().await;
                self.routing.down("main").await;
                let msg = format!(
                    "连接失败，冷却 {} 秒（{} 秒后换其他节点重试）: {}",
                    cd, retry_in, short_err
                );
                self.log("WARNING", "Main", &msg);
                {
                    let mut st = self.main_state.write().await;
                    st.status = "connecting".to_string();
                    st.message = msg.clone();
                    st.egress_ok = false;
                    st.fail_count = 0;
                }
                return Err(anyhow!(msg));
            }
        };

        let plan = RoutingPlan {
            key: "main".to_string(),
            device: dev.clone(),
            table: s.routing.main_table,
            fwmark: s.routing.main_mark,
            pref_base: Self::main_pref_base(),
        };
        if let Err(e) = self.routing.up(plan).await {
            ovpn.stop().await;
            let mut st = self.main_state.write().await;
            st.status = "error".to_string();
            st.message = format!("策略路由建立失败: {e}");
            return Err(anyhow!("策略路由建立失败: {e}"));
        }

        if let Some(binding) = self
            .main_proxy
            .lock()
            .await
            .as_ref()
            .map(|h| h.binding.clone())
        {
            *binding.write().await = TunnelBinding {
                ready: true,
                device: dev.clone(),
                mark: s.routing.main_mark,
                dns_servers,
                scope_label: "主出口".to_string(),
            };
        }
        *self.main_tunnel.lock().await = Some(ovpn);

        let auth = s.proxy.auth_pair();
        let eg = check_egress_via_socks(s.proxy.main_port, auth.as_ref(), 8).await;
        // Match Guli Fork 1.0.1: reset downstream proxy connections after verified switch so xray/x-ui recovers without restart.
        let n_reset = if let Some(h) = self.main_proxy.lock().await.as_ref() {
            h.registry.reset_all()
        } else {
            0
        };

        {
            let mut st = self.main_state.write().await;
            st.status = "up".to_string();
            st.egress_ok = eg.ok;
            if eg.ok {
                st.exit_ip = eg.exit_ip.clone();
            }
            st.since = now_ts();
            st.fail_count = 0;
            st.message = if eg.ok {
                format!("出口正常（切换后已重置 {n_reset} 条旧连接）")
            } else {
                format!(
                    "握手成功，首次出口检测未通过，后台将持续复验: {}",
                    eg.message
                )
            };
        }
        {
            let mut nodes = self.nodes.write().await;
            if let Some(dst) = nodes.iter_mut().find(|n| n.id == chosen.id) {
                if eg.ok {
                    dst.probe_status = "available".to_string();
                    dst.probe_exit_ip = eg.exit_ip.clone();
                    dst.probed_at = now_ts();
                }
            }
        }
        self.persist_nodes().await;
        self.log(
            "INFO",
            "Main",
            &format!(
                "主出口已就绪 {} {}，实测出口 IP={}，egress_ok={}",
                chosen.country, chosen.ip, eg.exit_ip, eg.ok
            ),
        );
        Ok(json!({
            "ok": true,
            "node_id": chosen.id,
            "ip": chosen.ip,
            "exit_ip": eg.exit_ip,
            "egress_ok": eg.ok,
            "message": "主连接已建立",
        }))
    }

    pub async fn disconnect_main(&self) -> Result<Value> {
        self.update_settings(|s| {
            s.routing.enabled = false;
        })
        .await?;
        let _op = self.main_op_lock.lock().await;
        self.teardown_main_tunnel_only().await;
        {
            let mut st = self.main_state.write().await;
            st.status = "disconnected".to_string();
            st.egress_ok = false;
            st.message = "主连接已手动断开".to_string();
        }
        self.log("INFO", "Main", "主连接已断开（connection_enabled=false）");
        Ok(json!({"ok": true, "message": "已断开主连接"}))
    }

    async fn main_health_tick(&self) {
        let s = self.get_settings().await;
        if !s.routing.enabled || self.main_op_lock.try_lock().is_err() {
            return;
        }
        let alive = self
            .main_tunnel
            .lock()
            .await
            .as_ref()
            .map(|p| p.status().exited.is_none())
            .unwrap_or(false);
        if !alive {
            self.log("WARNING", "Main", "主隧道进程不在运行，尝试自动恢复…");
            let _ = self.connect_main(None, true).await;
            return;
        }
        let eg = check_egress_via_socks(s.proxy.main_port, s.proxy.auth_pair().as_ref(), 8).await;
        let mut should_drift = false;
        {
            let mut st = self.main_state.write().await;
            st.egress_ok = eg.ok;
            if eg.ok {
                st.exit_ip = eg.exit_ip.clone();
                st.fail_count = 0;
                st.message = "出口正常".to_string();
                return;
            }
            st.fail_count += 1;
            st.message = format!(
                "出口检测失败 {}/{}: {}",
                st.fail_count, s.routing.egress_fail_threshold, eg.message
            );
            if st.fail_count >= s.routing.egress_fail_threshold {
                st.fail_count = 0;
                should_drift = true;
            }
        }
        if should_drift {
            let nid = self.main_state.read().await.node_id.clone();
            if !nid.is_empty() {
                let now = now_ts();
                let mut bad = self.main_bad_nodes.lock().unwrap();
                bad.retain(|_, until| *until > now);
                bad.insert(nid.clone(), now + s.routing.bad_node_cooldown_secs as f64);
                self.log(
                    "WARNING",
                    "Main",
                    &format!(
                        "主出口节点 {nid} 出口连续不通，加入冷却 {} 秒",
                        s.routing.bad_node_cooldown_secs
                    ),
                );
            }
            if s.routing.auto_drift && s.routing.mode != "fixed_ip" {
                self.log("WARNING", "Main", "主出口自动漂移到新节点…");
                let _ = self.connect_main(None, true).await;
            } else if !nid.is_empty() {
                self.log(
                    "WARNING",
                    "Main",
                    "主出口出口连续不通，正在重连当前节点（不切换节点）…",
                );
                {
                    let mut st = self.main_state.write().await;
                    st.message = "出口连续不通，正在重连当前节点…".to_string();
                }
                let _ = self.connect_main(Some(nid.clone()), true).await;
            } else {
                {
                    let mut st = self.main_state.write().await;
                    st.message = "出口连续不通，正在尝试重连…".to_string();
                }
                let _ = self.connect_main(None, true).await;
            }
        }
    }

    pub async fn main_view(&self) -> Value {
        let s = self.get_settings().await;
        let st = self.main_state.read().await;
        json!({
            "status": st.status,
            "enabled": s.routing.enabled,
            "device": s.routing.main_device,
            "proxy_host": s.proxy.main_host,
            "proxy_port": s.proxy.main_port,
            "proxy_url": socks5_url(&s.proxy.main_host, s.proxy.main_port, s.proxy.auth_pair().as_ref()),
            "node_id": st.node_id,
            "country": st.country,
            "country_short": st.country_short,
            "ip": st.ip,
            "exit_ip": st.exit_ip,
            "ip_type": st.ip_type,
            "location": st.location,
            "owner": st.owner,
            "latency_ms": st.latency_ms,
            "egress_ok": st.egress_ok,
            "message": st.message,
            "since": st.since,
        })
    }
}

impl Engine {
    fn slot_device_name(&self, settings: &Settings, slot: u32) -> String {
        format!("tun{}", settings.multi_exit.dev_base + slot)
    }

    async fn is_slot_tunnel_alive(&self, slot: u32) -> bool {
        self.slot_tunnels
            .lock()
            .await
            .get(&slot)
            .map(|p| p.status().exited.is_none())
            .unwrap_or(false)
    }

    pub async fn supervise_slots_once(self: &Arc<Self>) {
        if self.supervise_busy.swap(true, Ordering::SeqCst) {
            return;
        }
        let _guard = BusyFlagGuard {
            flag: &self.supervise_busy,
        };

        let s = self.get_settings().await;
        let active: BTreeSet<u32> = s.multi_exit.active_slots.iter().copied().collect();
        let mut known: BTreeSet<u32> = BTreeSet::new();
        for k in self.slot_live.read().await.keys() {
            known.insert(*k);
        }
        for k in self.slot_proxies.lock().await.keys() {
            known.insert(*k);
        }
        for k in self.slot_tunnels.lock().await.keys() {
            known.insert(*k);
        }

        for i in known.difference(&active).copied().collect::<Vec<_>>() {
            let lock = self.get_slot_lock(i);
            if let Ok(_g) = lock.try_lock() {
                self.teardown_slot_runtime(i, true).await;
            };
        }

        for i in active.iter().copied().collect::<Vec<_>>() {
            let lock = self.get_slot_lock(i);
            let Ok(_g) = lock.try_lock() else { continue };
            if s.multi_exit.paused_slots.contains(&i) {
                if self.is_slot_tunnel_alive(i).await
                    || self.slot_proxies.lock().await.contains_key(&i)
                {
                    self.teardown_slot_runtime(i, true).await;
                }
                self.slot_live.write().await.insert(i, paused_slot_view(i));
                continue;
            }
            if self.is_slot_tunnel_alive(i).await {
                continue;
            }
            self.teardown_slot_runtime(i, false).await;
            self.bring_up_next_for_slot_locked(i).await;
        }
    }

    async fn bring_up_next_for_slot_locked(self: &Arc<Self>, i: u32) {
        let s = self.get_settings().await;
        let nodes = self.nodes.read().await.clone();
        let mut used = self.current_slot_node_ids(Some(i)).await;
        if s.multi_exit.exclude_main_node {
            let main_nid = self.main_state.read().await.node_id.clone();
            if !main_nid.is_empty() {
                used.insert(main_nid);
            }
        }
        let bad = self.slot_bad_nodes.lock().unwrap().clone();
        let now = now_ts();
        let spec = SlotFilterSpec {
            country: s.effective_slot_country(i),
            ip_type: s.effective_slot_ip_type(i),
            isp: s.effective_slot_isp(i),
        };
        let pin = s
            .multi_exit
            .pin
            .get(&i.to_string())
            .cloned()
            .unwrap_or_default();
        let chosen = pick_slot_node(&nodes, &pin, &used, &bad, &spec, now).cloned();
        match chosen {
            Some(node) => {
                if let Err(e) = self.bring_up_slot_with_node(i, &node).await {
                    let cooldown = (s.multi_exit.bad_node_cooldown_secs / 2).clamp(60, 300);
                    self.slot_bad_nodes
                        .lock()
                        .unwrap()
                        .insert(node.id.clone(), now_ts() + cooldown as f64);
                    self.log(
                        "WARNING",
                        "MultiExit",
                        &format!(
                            "槽位 #{i} 节点 {} 拨号失败，冷却 {} 秒后更换其他节点: {}",
                            node.id,
                            cooldown,
                            e.to_string()
                                .replace('\n', " ")
                                .chars()
                                .take(100)
                                .collect::<String>()
                        ),
                    );
                    let mut v = SlotLive::from_node(
                        i,
                        "pending",
                        &node,
                        &format!(
                            "连接节点失败，稍后自动换其他候选重试: {}",
                            e.to_string()
                                .replace('\n', " ")
                                .chars()
                                .take(120)
                                .collect::<String>()
                        ),
                    );
                    v.latency_ms = node.latency_ms;
                    self.slot_live.write().await.insert(i, v);
                }
            }
            None => {
                let msg =
                    format!(
                    "暂无匹配条件的可用节点（地区={}，IP类型={}，ISP={}），正在检测/补齐节点池…",
                    if spec.country.is_empty() { "不限".to_string() } else { spec.country.clone() },
                    spec.ip_type.label(),
                    if spec.isp.is_empty() { "不限".to_string() } else { spec.isp.clone() }
                );
                self.slot_live
                    .write()
                    .await
                    .insert(i, SlotLive::pending(i, msg));
                let last = self.last_targeted_probe_epoch.load(Ordering::Relaxed);
                let now_sec = now as u64;
                if now_sec.saturating_sub(last) >= 30 && !self.probe_busy.load(Ordering::Relaxed) {
                    self.last_targeted_probe_epoch
                        .store(now_sec, Ordering::Relaxed);
                    let eng = self.clone();
                    tokio::spawn(async move {
                        let _ = eng.probe_round().await;
                    });
                }
            }
        }
    }

    async fn current_slot_node_ids(&self, exclude_slot: Option<u32>) -> HashSet<String> {
        let mut out = HashSet::new();
        for (i, s) in self.slot_live.read().await.iter() {
            if Some(*i) == exclude_slot {
                continue;
            }
            if !s.node_id.is_empty() && s.status != "paused" && s.status != "disabled" {
                out.insert(s.node_id.clone());
            }
        }
        out
    }

    async fn teardown_slot_runtime(&self, i: u32, stop_proxy: bool) {
        let old_proc = self.slot_tunnels.lock().await.remove(&i);
        if let Some(p) = old_proc {
            p.stop().await;
        }
        self.routing.down(&Self::slot_key(i)).await;
        if stop_proxy {
            let h = self.slot_proxies.lock().await.remove(&i);
            if let Some(h) = h {
                h.stop().await;
            }
        } else {
            let pair = self
                .slot_proxies
                .lock()
                .await
                .get(&i)
                .map(|h| (h.binding.clone(), h.registry.clone()));
            if let Some((binding, reg)) = pair {
                binding.write().await.ready = false;
                reg.reset_all();
            }
        }
        let s = self.get_settings().await;
        let dev = self.slot_device_name(&s, i);
        self.tunnel_resolver.purge_device(&dev);
        self.slot_live.write().await.remove(&i);
    }

    async fn ensure_slot_proxy(
        &self,
        i: u32,
    ) -> Result<(Arc<RwLock<TunnelBinding>>, Arc<crate::proxy::ConnRegistry>)> {
        {
            let map = self.slot_proxies.lock().await;
            if let Some(h) = map.get(&i) {
                return Ok((h.binding.clone(), h.registry.clone()));
            }
        }
        let s = self.get_settings().await;
        let port = s.proxy.slot_port(i);
        let dns = self.default_tunnel_dns(&s);
        let dev = self.slot_device_name(&s, i);
        let mark = Self::slot_mark_for(i);
        let initial = TunnelBinding::disconnected(&dev, mark, &dns).with_scope(format!("槽位#{i}"));
        let handle =
            start_proxy_server(&s.proxy.slot_host, port, initial, self.proxy_shared.clone())
                .await?;
        let pair = (handle.binding.clone(), handle.registry.clone());
        let mut map = self.slot_proxies.lock().await;
        let existing_pair = map
            .get(&i)
            .map(|existing| (existing.binding.clone(), existing.registry.clone()));
        if let Some(pair) = existing_pair {
            drop(map);
            handle.stop().await;
            return Ok(pair);
        }
        map.insert(i, handle);
        Ok(pair)
    }

    async fn bring_up_slot_with_node(&self, i: u32, node: &Node) -> Result<Value> {
        let mut n = node.clone();
        ensure_config_text_for(&mut n);
        if n.config_text.is_empty() {
            return Err(anyhow!("节点 {} 缺少 OpenVPN 配置", n.id));
        }
        self.teardown_slot_runtime(i, false).await;
        self.slot_live.write().await.insert(
            i,
            SlotLive::from_node(i, "connecting", &n, "正在建立槽位隧道…"),
        );

        let s = self.get_settings().await;
        let dns = self.default_tunnel_dns(&s);
        let dev = self.slot_device_name(&s, i);
        let res = start_persistent_openvpn(
            &self.outer,
            &self.paths,
            &s.openvpn.binary,
            self.openvpn_version,
            &s.openvpn.username,
            &s.openvpn.password,
            s.openvpn.ready_timeout_secs,
            s.openvpn.connect_timeout_secs,
            &self.owner_id,
            &n.config_text,
            &n.ip,
            &dev,
            &Self::slot_key(i),
            &dns,
        )
        .await;

        let (ovpn, dns_servers) = match res {
            Ok(v) => v,
            Err(e) => {
                self.routing.down(&Self::slot_key(i)).await;
                {
                    let mut nodes = self.nodes.write().await;
                    if let Some(dst) = nodes.iter_mut().find(|x| x.id == n.id) {
                        dst.probe_status = "unavailable".to_string();
                        dst.probe_message = format!(
                            "槽位 #{} 拨号未通过: {}",
                            i,
                            e.to_string()
                                .replace('\n', " ")
                                .chars()
                                .take(80)
                                .collect::<String>()
                        );
                        dst.probed_at = now_ts();
                    }
                }
                self.persist_nodes().await;
                return Err(e);
            }
        };

        let plan = RoutingPlan {
            key: Self::slot_key(i),
            device: dev.clone(),
            table: self.slot_table_for(&s, i),
            fwmark: Self::slot_mark_for(i),
            pref_base: Self::slot_pref_base(i),
        };
        if let Err(e) = self.routing.up(plan.clone()).await {
            ovpn.stop().await;
            return Err(anyhow!("槽位策略路由建立失败: {e}"));
        }

        let (binding, registry) = self.ensure_slot_proxy(i).await?;
        *binding.write().await = TunnelBinding {
            ready: true,
            device: dev.clone(),
            mark: plan.fwmark,
            dns_servers,
            scope_label: format!("槽位#{i}"),
        };
        self.slot_tunnels.lock().await.insert(i, ovpn);
        registry.reset_all();

        let port = s.proxy.slot_port(i);
        let eg = check_egress_via_socks(port, s.proxy.auth_pair().as_ref(), 8).await;
        {
            let mut live = self.slot_live.write().await;
            let mut v = SlotLive::from_node(i, "up", &n, "");
            v.egress_ok = eg.ok;
            v.exit_ip = eg.exit_ip.clone();
            v.since = now_ts();
            v.message = if eg.ok {
                "出口正常".to_string()
            } else {
                format!(
                    "隧道已建立，首次出口检测未通过，后台继续检测: {}",
                    eg.message
                )
            };
            live.insert(i, v);
        }
        if eg.ok {
            let mut nodes = self.nodes.write().await;
            if let Some(dst) = nodes.iter_mut().find(|x| x.id == n.id) {
                dst.probe_status = "available".to_string();
                dst.probe_exit_ip = eg.exit_ip.clone();
                dst.probed_at = now_ts();
            }
            drop(nodes);
            self.persist_nodes().await;
        }
        self.log(
            "INFO",
            "MultiExit",
            &format!(
                "[多出口] 槽位 #{i} 就绪: {} {} -> 代理端口 {} (设备 {}) exit_ip={} egress_ok={}",
                n.country, n.ip, port, dev, eg.exit_ip, eg.ok
            ),
        );
        Ok(
            json!({"ok": true, "slot": i, "port": port, "ip": n.ip, "exit_ip": eg.exit_ip, "egress_ok": eg.ok}),
        )
    }

    pub async fn list_slots_json(&self) -> Value {
        let s = self.get_settings().await;
        let live = self.slot_live.read().await;
        let mut slots = Vec::new();
        for i in &s.multi_exit.active_slots {
            let paused = s.multi_exit.paused_slots.contains(i);
            let pin = s
                .multi_exit
                .pin
                .get(&i.to_string())
                .cloned()
                .unwrap_or_default();
            let base = live.get(i).cloned().unwrap_or_else(|| {
                if paused {
                    paused_slot_view(*i)
                } else {
                    SlotLive::pending(*i, "等待调度")
                }
            });
            let port = s.proxy.slot_port(*i);
            let proxy_host = s.proxy.slot_host.clone();
            slots.push(SlotView {
                slot: *i,
                active: true,
                paused,
                device: self.slot_device_name(&s, *i),
                table: self.slot_table_for(&s, *i),
                port,
                status: base.status,
                node_id: base.node_id,
                country: base.country,
                country_short: base.country_short,
                ip: base.ip,
                exit_ip: base.exit_ip,
                ip_type: base.ip_type,
                location: base.location,
                owner: base.owner,
                latency_ms: base.latency_ms,
                egress_ok: base.egress_ok,
                pinned: !pin.is_empty(),
                pin_node_id: pin,
                message: base.message,
                since: base.since,
                effective_country: s.effective_slot_country(*i),
                effective_ip_type: s.effective_slot_ip_type(*i),
                effective_isp: s.effective_slot_isp(*i),
                proxy_host: proxy_host.clone(),
                socks5_url: socks5_url(&proxy_host, port, s.proxy.auth_pair().as_ref()),
            });
        }
        json!({
            "ok": true,
            "config": {
                "count": s.multi_exit.active_slots.len(),
                "active": s.multi_exit.active_slots,
                "paused": s.multi_exit.paused_slots,
                "country": s.multi_exit.country,
                "isp": s.multi_exit.isp,
                "ip_type": s.multi_exit.ip_type,
                "slot_country": s.multi_exit.slot_country,
                "slot_ip_type": s.multi_exit.slot_ip_type,
                "slot_isp": s.multi_exit.slot_isp,
                "residential_only": s.multi_exit.ip_type == IpTypeMode::Residential,
                "max_slots": s.multi_exit.max_slots,
            },
            "slots": slots,
        })
    }

    pub async fn add_one_slot(self: &Arc<Self>) -> Result<Value> {
        let mut new_slot = u32::MAX;
        self.update_settings(|s| {
            for c in 0..s.multi_exit.max_slots {
                if !s.multi_exit.active_slots.contains(&c) {
                    new_slot = c;
                    break;
                }
            }
            if new_slot != u32::MAX {
                s.multi_exit.active_slots.push(new_slot);
                s.multi_exit.paused_slots.retain(|&x| x != new_slot);
            }
        })
        .await?;
        if new_slot == u32::MAX {
            return Err(anyhow!("已达到最大出口槽位数量"));
        }
        let eng = self.clone();
        tokio::spawn(async move {
            eng.supervise_slots_once().await;
        });
        let s = self.get_settings().await;
        let port = s.proxy.slot_port(new_slot);
        Ok(
            json!({"ok": true, "slot": new_slot, "port": port, "message": format!("已新增槽位 #{new_slot}（端口 {port}），后台正在选点连接")}),
        )
    }

    pub async fn delete_slot(&self, slot: u32) -> Result<Value> {
        let lock = self.get_slot_lock(slot);
        let _g = lock.lock().await;
        self.update_settings(|s| {
            s.multi_exit.active_slots.retain(|&x| x != slot);
            s.multi_exit.paused_slots.retain(|&x| x != slot);
            let k = slot.to_string();
            s.multi_exit.slot_country.remove(&k);
            s.multi_exit.slot_ip_type.remove(&k);
            s.multi_exit.slot_isp.remove(&k);
            s.multi_exit.pin.remove(&k);
        })
        .await?;
        self.teardown_slot_runtime(slot, true).await;
        self.log(
            "INFO",
            "MultiExit",
            &format!("槽位 #{slot} 已删除（其他槽位索引与端口保持不变）"),
        );
        Ok(json!({"ok": true, "message": format!("已删除槽位 #{slot}")}))
    }

    pub async fn stop_slot(&self, slot: u32) -> Result<Value> {
        let s = self.get_settings().await;
        if !s.multi_exit.active_slots.contains(&slot) {
            return Err(anyhow!("槽位 #{slot} 不存在"));
        }
        self.update_settings(|s| {
            if !s.multi_exit.paused_slots.contains(&slot) {
                s.multi_exit.paused_slots.push(slot);
            }
        })
        .await?;
        let lock = self.get_slot_lock(slot);
        let _g = lock.lock().await;
        self.teardown_slot_runtime(slot, true).await;
        self.slot_live
            .write()
            .await
            .insert(slot, paused_slot_view(slot));
        self.log(
            "INFO",
            "MultiExit",
            &format!("槽位 #{slot} 已停止（进入暂停集合）"),
        );
        Ok(json!({"ok": true, "message": format!("已停止槽位 #{slot}"), "paused": true}))
    }

    pub async fn start_slot(self: &Arc<Self>, slot: u32) -> Result<Value> {
        let s = self.get_settings().await;
        if !s.multi_exit.active_slots.contains(&slot) {
            return Err(anyhow!("槽位 #{slot} 不存在"));
        }
        self.update_settings(|s| {
            s.multi_exit.paused_slots.retain(|&x| x != slot);
        })
        .await?;
        let lock = self.get_slot_lock(slot);
        let _g = lock.lock().await;
        if !self.is_slot_tunnel_alive(slot).await {
            self.bring_up_next_for_slot_locked(slot).await;
        }
        let live = self.slot_live.read().await.get(&slot).cloned();
        Ok(
            json!({"ok": true, "status": live.as_ref().map(|l| l.status.as_str()).unwrap_or("pending"), "message": live.map(|l| l.message).unwrap_or_default()}),
        )
    }

    pub async fn switch_exit_slot(&self, slot: u32) -> Result<Value> {
        let lock = self.get_slot_lock(slot);
        let _g = lock.lock().await;
        let s_before = self.get_settings().await;
        if !s_before.multi_exit.active_slots.contains(&slot) {
            return Err(anyhow!("槽位 #{slot} 不存在"));
        }
        if s_before.multi_exit.paused_slots.contains(&slot) {
            return Err(anyhow!("槽位 #{slot} 已停止，请先启动再换 IP"));
        }
        // Manual switch drops pin (Guli parity) and tries up to 4 distinct matching candidates.
        self.update_settings(|s| {
            s.multi_exit.pin.remove(&slot.to_string());
        })
        .await?;
        let s = self.get_settings().await;
        let spec = SlotFilterSpec {
            country: s.effective_slot_country(slot),
            ip_type: s.effective_slot_ip_type(slot),
            isp: s.effective_slot_isp(slot),
        };
        let bad = self.slot_bad_nodes.lock().unwrap().clone();
        let mut tried: Vec<String> = Vec::new();
        let mut last_err = String::new();

        for _round in 0..4 {
            let nodes = self.nodes.read().await.clone();
            let mut used = self.current_slot_node_ids(None).await;
            if s.multi_exit.exclude_main_node {
                let main_nid = self.main_state.read().await.node_id.clone();
                if !main_nid.is_empty() {
                    used.insert(main_nid);
                }
            }
            // Also exclude nodes already attempted in this switch action and cooled-down nodes.
            for id in &tried {
                used.insert(id.clone());
            }
            let bad_now = self.slot_bad_nodes.lock().unwrap().clone();
            let _ = bad;
            let picks = select_slot_nodes(&nodes, &used, &bad_now, &spec, now_ts());
            let Some(chosen) = picks.first().map(|n| (*n).clone()) else {
                break;
            };
            tried.push(chosen.id.clone());
            self.log(
                "INFO",
                "MultiExit",
                &format!(
                    "槽位 #{slot} 手动换 IP 尝试候选 {} ({})",
                    chosen.id,
                    tried.len()
                ),
            );
            match self.bring_up_slot_with_node(slot, &chosen).await {
                Ok(mut v) => {
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert(
                            "message".into(),
                            Value::String(format!(
                                "已切换到新节点（尝试了 {} 个候选）",
                                tried.len()
                            )),
                        );
                    }
                    return Ok(v);
                }
                Err(e) => {
                    let cd = (s.multi_exit.bad_node_cooldown_secs / 2).clamp(60, 300);
                    self.slot_bad_nodes
                        .lock()
                        .unwrap()
                        .insert(chosen.id.clone(), now_ts() + cd as f64);
                    last_err = e.to_string().replace('\n', " ");
                    last_err = last_err.chars().take(140).collect();
                }
            }
        }
        let msg = if tried.is_empty() {
            format!(
                "没有其他符合筛选条件的可用节点可切换（地区={}，类型={}，可放宽过滤或稍后重试）",
                if spec.country.is_empty() {
                    "不限".into()
                } else {
                    spec.country
                },
                spec.ip_type.label()
            )
        } else {
            format!(
                "本次尝试的 {} 个候选均连接失败（{last_err}），已加入短期冷却并由供给器继续补齐",
                tried.len()
            )
        };
        // Ensure runtime entry is pending with informative state if all failed.
        let v = SlotLive::pending(slot, msg.clone());
        self.slot_live.write().await.insert(slot, v);
        Err(anyhow!(msg))
    }

    pub async fn assign_node_to_slot(
        &self,
        slot: u32,
        node_id: &str,
        activate_new: bool,
    ) -> Result<Value> {
        let node = {
            let nodes = self.nodes.read().await;
            nodes.iter().find(|n| n.id == node_id).cloned()
        };
        let Some(n) = node else {
            return Err(anyhow!("未找到节点 {node_id}"));
        };
        if !activate_new {
            let s = self.get_settings().await;
            if !s.multi_exit.active_slots.contains(&slot) {
                return Err(anyhow!(
                    "槽位 #{slot} 不存在（可使用 add_slot_with_node 新增槽位）"
                ));
            }
        }
        {
            let live = self.slot_live.read().await;
            for (i, v) in live.iter() {
                if *i != slot && v.node_id == node_id {
                    return Err(anyhow!("该节点已被槽位 #{i} 使用，无法重复分配"));
                }
            }
        }
        self.update_settings(|s| {
            if activate_new && !s.multi_exit.active_slots.contains(&slot) {
                s.multi_exit.active_slots.push(slot);
            }
            s.multi_exit.paused_slots.retain(|&x| x != slot);
            s.multi_exit
                .pin
                .insert(slot.to_string(), node_id.to_string());
        })
        .await?;
        let lock = self.get_slot_lock(slot);
        let _g = lock.lock().await;
        self.bring_up_slot_with_node(slot, &n).await
    }

    pub async fn add_slot_with_node(&self, node_id: &str) -> Result<Value> {
        let mut new_slot = u32::MAX;
        let s0 = self.get_settings().await;
        for c in 0..s0.multi_exit.max_slots {
            if !s0.multi_exit.active_slots.contains(&c) {
                new_slot = c;
                break;
            }
        }
        if new_slot == u32::MAX {
            return Err(anyhow!("已达到最大槽位数"));
        }
        self.assign_node_to_slot(new_slot, node_id, true).await
    }

    pub async fn set_slot_filter_field(&self, slot: u32, kind: &str, value: &str) -> Result<Value> {
        let slot_key = slot.to_string();
        match kind {
            "country" => {
                let v = value.trim().to_uppercase();
                self.update_settings(move |s| {
                    if v.is_empty() {
                        s.multi_exit.slot_country.remove(&slot_key);
                    } else {
                        s.multi_exit.slot_country.insert(slot_key, v);
                    }
                })
                .await?;
            }
            "isp" => {
                let v = value.trim().to_string();
                self.update_settings(move |s| {
                    if v.is_empty() {
                        s.multi_exit.slot_isp.remove(&slot_key);
                    } else {
                        s.multi_exit.slot_isp.insert(slot_key, v);
                    }
                })
                .await?;
            }
            "ip_type" => {
                let v = value.trim().to_ascii_lowercase();
                self.update_settings(move |s| match v.as_str() {
                    "all" => {
                        s.multi_exit.slot_ip_type.insert(slot_key, IpTypeMode::All);
                    }
                    "residential" => {
                        s.multi_exit
                            .slot_ip_type
                            .insert(slot_key, IpTypeMode::Residential);
                    }
                    "hosting" => {
                        s.multi_exit
                            .slot_ip_type
                            .insert(slot_key, IpTypeMode::Hosting);
                    }
                    _ => {
                        s.multi_exit.slot_ip_type.remove(&slot_key);
                    }
                })
                .await?;
            }
            _ => return Err(anyhow!("未知的槽位筛选类型 {kind}")),
        }
        let s = self.get_settings().await;
        self.log(
            "INFO",
            "MultiExit",
            &format!(
                "槽位 #{slot} 更新 {kind} 过滤 -> 生效国家={} 类型={} ISP={}",
                s.effective_slot_country(slot),
                s.effective_slot_ip_type(slot).label(),
                s.effective_slot_isp(slot)
            ),
        );
        if kind == "ip_type" && matches!(value, "hosting" | "residential") {
            self.trigger_ip_type_probe(value.to_string());
        }
        Ok(json!({
            "ok": true,
            "country_map": s.multi_exit.slot_country,
            "isp_map": s.multi_exit.slot_isp,
            "ip_type_map": s.multi_exit.slot_ip_type,
            "effective": {
                "country": s.effective_slot_country(slot),
                "ip_type": s.effective_slot_ip_type(slot),
                "isp": s.effective_slot_isp(slot),
            }
        }))
    }

    pub async fn update_exit_slots_global(self: &Arc<Self>, payload: &Value) -> Result<Value> {
        self.update_settings(|s| {
            if let Some(c) = payload.get("country").and_then(|v| v.as_str()) {
                s.multi_exit.country = c.trim().to_uppercase();
            }
            if let Some(isp) = payload.get("isp").and_then(|v| v.as_str()) {
                s.multi_exit.isp = isp.trim().to_string();
            }
            if let Some(t) = payload.get("ip_type").and_then(|v| v.as_str()) {
                s.multi_exit.ip_type = match t {
                    "all" => IpTypeMode::All,
                    "hosting" => IpTypeMode::Hosting,
                    _ => IpTypeMode::Residential,
                };
            } else if let Some(b) = payload.get("residential_only").and_then(|v| v.as_bool()) {
                s.multi_exit.ip_type = if b {
                    IpTypeMode::Residential
                } else {
                    IpTypeMode::All
                };
            }
            if let Some(arr) = payload.get("active").and_then(|v| v.as_array()) {
                s.multi_exit.active_slots = arr
                    .iter()
                    .filter_map(|x| x.as_u64().map(|n| n as u32))
                    .collect();
            } else if let Some(count) = payload.get("count").and_then(|v| v.as_u64()) {
                let count = (count as u32).min(s.multi_exit.max_slots);
                s.multi_exit.active_slots = (0..count).collect();
            }
            if let Some(arr) = payload.get("paused").and_then(|v| v.as_array()) {
                s.multi_exit.paused_slots = arr
                    .iter()
                    .filter_map(|x| x.as_u64().map(|n| n as u32))
                    .collect();
            }
        })
        .await?;
        let eng = self.clone();
        tokio::spawn(async move {
            eng.supervise_slots_once().await;
        });
        Ok(self.list_slots_json().await)
    }

    pub async fn build_3xui_outbounds(&self) -> Value {
        let s = self.get_settings().await;
        let live = self.slot_live.read().await;
        let mut outbounds = Vec::new();
        let mut rules = Vec::new();
        let mut slots_meta = Vec::new();
        let auth = s.proxy.auth_pair();
        let address = match s.proxy.slot_host.as_str() {
            "0.0.0.0" | "::" | "" => "127.0.0.1".to_string(),
            h => h.to_string(),
        };
        for i in &s.multi_exit.active_slots {
            let Some(st) = live.get(i) else { continue };
            if st.status != "up" {
                continue;
            }
            let cc = if st.country_short.is_empty() {
                "xx".to_string()
            } else {
                st.country_short.to_ascii_lowercase()
            };
            let tag = format!("res-{i}-{cc}");
            let port = s.proxy.slot_port(*i);
            let mut server = json!({"address": address, "port": port});
            if let Some((u, p)) = &auth {
                server["users"] = json!([{"user": u, "pass": p}]);
            }
            outbounds.push(json!({
                "tag": tag,
                "protocol": "socks",
                "settings": {"servers": [server]}
            }));
            rules.push(json!({"type": "field", "inboundTag": [format!("inbound-{i}")], "outboundTag": tag}));
            slots_meta.push(json!({
                "slot": i, "tag": tag, "port": port, "ip_type": st.ip_type,
                "country": st.country, "country_short": st.country_short,
                "exit_ip": st.exit_ip, "proxy_url": socks5_url(&s.proxy.slot_host, port, auth.as_ref()),
            }));
        }
        json!({
            "_note": "将 outbounds 合并进 3x-ui 的 Xray 配置；routing.rules 里的 inboundTag 改成你的实际入站标签（或使用 slots_meta 中的代理地址手动添加出站）。",
            "outbounds": outbounds,
            "routing": {"rules": rules},
            "slots_meta": slots_meta,
        })
    }

    pub async fn export_socks5(&self, payload: &Value) -> Value {
        let s = self.get_settings().await;
        let format = payload
            .get("format")
            .and_then(|v| v.as_str())
            .unwrap_or("url");
        let format = match format {
            "url" | "hostport" | "ipauth" => format,
            _ => "url",
        };
        let filter = payload
            .get("filter")
            .and_then(|v| v.as_str())
            .unwrap_or("all");
        let include_main = payload
            .get("include_main")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let include_auth = payload
            .get("include_auth")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let include_cc = payload
            .get("include_cc")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let tag_lang = payload
            .get("tag_lang")
            .and_then(|v| v.as_str())
            .unwrap_or("zh");

        let raw_override = payload
            .get("host_override")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .trim_start_matches("socks5://")
            .trim_start_matches("http://")
            .trim_end_matches('/');
        let host_override = raw_override.trim_matches(['[', ']']);
        if !host_override.is_empty() {
            let bad_chars = host_override
                .chars()
                .any(|c| c.is_whitespace() || c == '/' || c == '@');
            let ipv6_ok = host_override.parse::<std::net::Ipv6Addr>().is_ok();
            if bad_chars || (host_override.contains(':') && !ipv6_ok) {
                return json!({
                    "ok": false,
                    "error": "地址覆盖请只填 IP 或域名（IPv6 直接填地址），不要带端口、账号或路径"
                });
            }
        }

        let slot_filter: Option<std::collections::BTreeSet<u32>> =
            payload.get("slots").and_then(|v| v.as_array()).map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_u64())
                    .map(|n| n as u32)
                    .collect()
            });

        let pass_filter = |status: &str, egress_ok: bool, paused: bool| match filter {
            "up" => status == "up" && !paused,
            "egress_ok" => status == "up" && egress_ok && !paused,
            _ => true,
        };

        let auth = s.proxy.auth_pair();
        let mut lines = Vec::new();
        let mut items = Vec::new();

        if include_main {
            let m = self.main_view().await;
            let st_status = m.get("status").and_then(|v| v.as_str()).unwrap_or("");
            let eg_ok = m
                .get("egress_ok")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if pass_filter(st_status, eg_ok, false) {
                let cc_raw = m
                    .get("country_short")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_uppercase();
                let zh_raw = m.get("country").and_then(|v| v.as_str()).unwrap_or("");
                let zh_name = crate::country::translate_country(if zh_raw.trim().is_empty() {
                    cc_raw.as_str()
                } else {
                    zh_raw
                });
                let tag = export_tag_text(&zh_name, &cc_raw, None, tag_lang);
                let port = s.proxy.main_port;
                let default_host = s.proxy.main_host.as_str();
                let eff_host = if host_override.is_empty() {
                    default_host
                } else {
                    host_override
                };
                let base =
                    format_socks5_endpoint(eff_host, port, auth.as_ref(), format, include_auth);
                let val = if include_cc {
                    append_export_tag(&base, &tag, format)
                } else {
                    base
                };
                lines.push(val.clone());
                items.push(json!({
                    "kind": "main", "slot": Value::Null, "label": "主代理", "host": eff_host, "port": port,
                    "country": zh_name, "country_short": cc_raw,
                    "tag": tag, "exit_ip": m.get("exit_ip").and_then(|v| v.as_str()).unwrap_or(""),
                    "status": st_status, "egress_ok": eg_ok, "paused": false, "value": val
                }));
            }
        }

        let live = self.slot_live.read().await;
        for i in &s.multi_exit.active_slots {
            if let Some(set) = &slot_filter {
                if !set.contains(i) {
                    continue;
                }
            }
            let paused = s.multi_exit.paused_slots.contains(i);
            let (st_status, country, cc_raw, exit_ip, eg_ok) = match live.get(i) {
                Some(st) => (
                    st.status.clone(),
                    st.country.clone(),
                    st.country_short.trim().to_ascii_uppercase(),
                    st.exit_ip.clone(),
                    st.egress_ok,
                ),
                None => (
                    "pending".to_string(),
                    String::new(),
                    String::new(),
                    String::new(),
                    false,
                ),
            };
            if !pass_filter(&st_status, eg_ok, paused) {
                continue;
            }
            let zh_name = crate::country::translate_country(if country.trim().is_empty() {
                cc_raw.as_str()
            } else {
                country.as_str()
            });
            let tag = export_tag_text(&zh_name, &cc_raw, Some(*i), tag_lang);
            let port = s.proxy.slot_port(*i);
            let default_host = s.proxy.slot_host.as_str();
            let eff_host = if host_override.is_empty() {
                default_host
            } else {
                host_override
            };
            let base = format_socks5_endpoint(eff_host, port, auth.as_ref(), format, include_auth);
            let val = if include_cc {
                append_export_tag(&base, &tag, format)
            } else {
                base
            };
            lines.push(val.clone());
            items.push(json!({
                "kind": "slot", "slot": i, "label": format!("槽位 #{i}"), "host": eff_host, "port": port,
                "country": zh_name, "country_short": cc_raw, "tag": tag, "exit_ip": exit_ip,
                "status": st_status, "egress_ok": eg_ok, "paused": paused, "value": val
            }));
        }

        json!({
            "ok": true,
            "count": lines.len(),
            "text": lines.join("\n"),
            "items": items,
            "proxy_auth_enabled": auth.is_some(),
            "include_cc": include_cc,
            "tag_lang": tag_lang,
            "format": format,
        })
    }

    async fn check_all_slots_egress(&self) {
        let s = self.get_settings().await;
        let mut targets = Vec::new();
        for i in &s.multi_exit.active_slots {
            if s.multi_exit.paused_slots.contains(i) {
                continue;
            }
            if self.is_slot_tunnel_alive(*i).await {
                targets.push(*i);
            }
        }
        if targets.is_empty() {
            return;
        }
        let sem = Arc::new(tokio::sync::Semaphore::new(4));
        let auth = s.proxy.auth_pair();
        let mut set = JoinSet::new();
        for i in targets {
            let sem_c = sem.clone();
            let auth_c = auth.clone();
            let port = s.proxy.slot_port(i);
            set.spawn(async move {
                let Ok(_p) = sem_c.acquire_owned().await else {
                    return (i, EgressResult::default());
                };
                (i, check_egress_via_socks(port, auth_c.as_ref(), 8).await)
            });
        }
        while let Some(joined) = set.join_next().await {
            let Ok((i, eg)) = joined else { continue };
            let mut act_after = None;
            {
                let mut live = self.slot_live.write().await;
                if let Some(st) = live.get_mut(&i) {
                    st.egress_ok = eg.ok;
                    if eg.ok {
                        st.exit_ip = eg.exit_ip.clone();
                        st.fail_count = 0;
                        st.status = "up".to_string();
                        st.message = "出口正常".to_string();
                        continue;
                    }
                    st.fail_count += 1;
                    st.message = format!(
                        "出口检测失败 {}/{}: {}",
                        st.fail_count, s.multi_exit.egress_fail_threshold, eg.message
                    );
                    if st.fail_count >= s.multi_exit.egress_fail_threshold {
                        st.fail_count = 0;
                        act_after = Some(st.node_id.clone());
                    }
                }
            }
            if let Some(nid) = act_after {
                if !nid.is_empty() {
                    let now = now_ts();
                    let mut bad = self.slot_bad_nodes.lock().unwrap();
                    bad.retain(|_, u| *u > now);
                    bad.insert(nid, now + s.multi_exit.bad_node_cooldown_secs as f64);
                }
                let is_pinned = s
                    .multi_exit
                    .pin
                    .get(&i.to_string())
                    .map(|p| !p.is_empty())
                    .unwrap_or(false);
                if is_pinned {
                    self.log(
                        "WARNING",
                        "MultiExit",
                        &format!("槽位 #{i} 锁定节点出口不通；按锁定规则不强切，请手动换 IP"),
                    );
                    if let Some(st) = self.slot_live.write().await.get_mut(&i) {
                        st.message =
                            "锁定节点出口不通（锁定保护不自动切换），请手动换 IP 或取消锁定"
                                .to_string();
                    }
                } else {
                    self.log(
                        "WARNING",
                        "MultiExit",
                        &format!("槽位 #{i} 出口连续失败，自动漂移到新节点"),
                    );
                    let lock = self.get_slot_lock(i);
                    if let Ok(_g) = lock.try_lock() {
                        if self.is_slot_tunnel_alive(i).await {
                            self.teardown_slot_runtime(i, false).await;
                        }
                        let nodes = self.nodes.read().await.clone();
                        let mut used = self.current_slot_node_ids(Some(i)).await;
                        if s.multi_exit.exclude_main_node {
                            let main_nid = self.main_state.read().await.node_id.clone();
                            if !main_nid.is_empty() {
                                used.insert(main_nid);
                            }
                        }
                        let bad = self.slot_bad_nodes.lock().unwrap().clone();
                        let spec = SlotFilterSpec {
                            country: s.effective_slot_country(i),
                            ip_type: s.effective_slot_ip_type(i),
                            isp: s.effective_slot_isp(i),
                        };
                        if let Some(n) =
                            pick_slot_node(&nodes, "", &used, &bad, &spec, now_ts()).cloned()
                        {
                            let _ = self.bring_up_slot_with_node(i, &n).await;
                        } else {
                            self.slot_live.write().await.insert(
                                i,
                                SlotLive::pending(i, "出口漂移：暂无可用候选，等待供给器补齐"),
                            );
                        }
                    };
                }
            }
        }
    }

    /// Spawn a targeted background probe batch specifically for a requested IP category.
    pub fn trigger_ip_type_probe(&self, ip_type_kind: String) {
        let Some(eng) = self.me.get().and_then(|w| w.upgrade()) else {
            return;
        };
        tokio::spawn(async move {
            let now = now_ts();
            let ids: Vec<String> = {
                let nodes = eng.nodes.read().await;
                let mut cands: Vec<&Node> = nodes
                    .iter()
                    .filter(|n| {
                        let matches_ty = if ip_type_kind == "hosting" {
                            n.ip_type == "hosting"
                        } else {
                            n.ip_type == "residential" || n.ip_type == "mobile"
                        };
                        matches_ty
                            && n.probe_status != "available"
                            && n.probe_status != "testing"
                            && n.probe_status != "queued"
                    })
                    .collect();
                cands.sort_by(|a, b| {
                    // Prefer recently failed less, higher score first
                    let sa = if a.probe_status == "unavailable" {
                        0
                    } else {
                        1
                    };
                    let sb = if b.probe_status == "unavailable" {
                        0
                    } else {
                        1
                    };
                    sb.cmp(&sa).then_with(|| b.score.cmp(&a.score))
                });
                cands.into_iter().take(16).map(|n| n.id.clone()).collect()
            };
            if !ids.is_empty() {
                eng.log(
                    "INFO",
                    "MultiExit",
                    &format!(
                        "按 IP 类型「{}」定向探测 {} 个候选节点",
                        ip_type_kind,
                        ids.len()
                    ),
                );
                let _ = eng.probe_nodes_internal(ids, 16, false).await;
            }
            let _ = now;
        });
    }
}

fn paused_slot_view(i: u32) -> SlotLive {
    let mut v = SlotLive::pending(i, "槽位已暂停（保留槽位索引与端口）");
    v.status = "paused".to_string();
    v
}

impl Engine {
    pub async fn toggle_favorite(&self, node_id: &str, fav: bool) -> Result<Value> {
        self.update_settings(move |s| {
            s.routing.favorite_node_ids.retain(|id| id != node_id);
            if fav {
                s.routing.favorite_node_ids.push(node_id.to_string());
            }
        })
        .await?;
        Ok(json!({"ok": true, "favorite": fav, "node_id": node_id}))
    }

    pub async fn update_routing(&self, payload: &Value) -> Result<Value> {
        self.update_settings(|s| {
            if let Some(m) = payload.get("routing_mode").and_then(|v| v.as_str()) {
                if matches!(m, "auto" | "fixed_ip" | "fixed_region" | "favorites") {
                    s.routing.mode = m.to_string();
                }
            }
            if let Some(c) = payload.get("force_country").and_then(|v| v.as_str()) {
                s.routing.force_country = c.trim().to_uppercase();
            }
            if let Some(ip) = payload.get("routing_ip_type").and_then(|v| v.as_str()) {
                s.routing.routing_ip_type = match ip {
                    "residential" => IpTypeMode::Residential,
                    "hosting" => IpTypeMode::Hosting,
                    _ => IpTypeMode::All,
                };
            }
            if let Some(isp) = payload.get("routing_isp").and_then(|v| v.as_str()) {
                s.routing.routing_isp = isp.trim().to_string();
            }
            if let Some(arr) = payload
                .get("discovery_countries")
                .and_then(|v| v.as_array())
            {
                s.routing.discovery_countries = arr
                    .iter()
                    .filter_map(|x| x.as_str())
                    .map(|s| s.trim().to_ascii_uppercase())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            if let Some(arr) = payload.get("favorite_node_ids").and_then(|v| v.as_array()) {
                s.routing.favorite_node_ids = arr
                    .iter()
                    .filter_map(|x| x.as_str())
                    .map(|s| s.to_string())
                    .collect();
            }
            if let Some(f) = payload.get("fav_fail_fallback").and_then(|v| v.as_bool()) {
                s.routing.fav_fail_fallback = f;
            }
            if let Some(a) = payload.get("auto_drift").and_then(|v| v.as_bool()) {
                s.routing.auto_drift = a;
            }
            if let Some(en) = payload.get("connection_enabled").and_then(|v| v.as_bool()) {
                s.routing.enabled = en;
            }
            if let Some(fid) = payload.get("fixed_node_id").and_then(|v| v.as_str()) {
                s.routing.fixed_node_id = fid.to_string();
            }
        })
        .await?;
        Ok(json!({"ok": true, "settings": self.get_settings().await.routing}))
    }

    pub async fn rebind_main_proxy(&self) -> Result<()> {
        let old = self.main_proxy.lock().await.take();
        let snap = if let Some(h) = &old {
            Some(h.binding.read().await.clone())
        } else {
            None
        };
        if let Some(h) = old {
            h.stop().await;
        }
        let s = self.get_settings().await;
        let initial = snap.unwrap_or_else(|| {
            TunnelBinding::disconnected(
                &s.routing.main_device,
                s.routing.main_mark,
                &self.default_tunnel_dns(&s),
            )
        });
        let handle = start_proxy_server(
            &s.proxy.main_host,
            s.proxy.main_port,
            initial,
            self.proxy_shared.clone(),
        )
        .await?;
        self.log(
            "INFO",
            "Proxy",
            &format!(
                "主代理重新监听 {}:{}",
                s.proxy.main_host,
                handle.local_addr.port()
            ),
        );
        *self.main_proxy.lock().await = Some(handle);
        Ok(())
    }

    pub async fn update_general_settings(&self, payload: &Value) -> Result<Value> {
        let before = self.get_settings().await;
        let parsed_api_urls: Option<Vec<String>> = if let Some(v) = payload.get("api_urls") {
            let mut urls: Vec<String> = Vec::new();
            if let Some(arr) = v.as_array() {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        let t = s.trim();
                        if !t.is_empty() && !urls.iter().any(|x| x == t) {
                            urls.push(t.to_string());
                        }
                    }
                }
            } else if let Some(s) = v.as_str() {
                for part in s.split(|c: char| c.is_whitespace() || c == ',' || c == '，') {
                    let t = part.trim();
                    if !t.is_empty() && !urls.iter().any(|x| x == t) {
                        urls.push(t.to_string());
                    }
                }
            }
            if urls.is_empty() {
                anyhow::bail!("节点源 URL 不能为空，至少保留 1 个 http:// 或 https:// 地址");
            }
            if urls.len() > 20 {
                anyhow::bail!("节点源 URL 最多 20 个");
            }
            for u in &urls {
                if !(u.starts_with("http://") || u.starts_with("https://")) {
                    anyhow::bail!("无效的节点源 URL（仅支持 http:// 或 https://）: {u}");
                }
            }
            Some(urls)
        } else {
            None
        };
        if let Some(m) = payload.get("fetch_mode").and_then(|v| v.as_str()) {
            if !matches!(m, "merge" | "race") {
                anyhow::bail!("fetch_mode 仅支持 merge 或 race");
            }
        }
        let feed_dirty = parsed_api_urls.is_some()
            || payload.get("fetch_mode").is_some()
            || payload.get("api_merge_window_secs").is_some()
            || payload.get("max_scan_rows").is_some()
            || payload.get("api_fetch_timeout_secs").is_some()
            || payload.get("upstream_http_proxy").is_some();
        self.update_settings(|s| {
            if let Some(p) = payload.get("proxy_port").and_then(|v| v.as_u64()) {
                s.proxy.main_port = p.min(65535) as u16;
            }
            if let Some(h) = payload.get("proxy_host").and_then(|v| v.as_str()) {
                if !h.trim().is_empty() {
                    s.proxy.main_host = h.trim().to_string();
                }
            }
            if let Some(u) = payload.get("proxy_username").and_then(|v| v.as_str()) {
                s.proxy.username = u.trim().to_string();
            }
            if let Some(p) = payload.get("proxy_password").and_then(|v| v.as_str()) {
                s.proxy.password = p.to_string();
            }
            if let Some(arr) = payload.get("tunnel_dns_servers").and_then(|v| v.as_array()) {
                let list: Vec<String> = arr
                    .iter()
                    .filter_map(|x| x.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| s.parse::<Ipv4Addr>().is_ok())
                    .collect();
                if !list.is_empty() {
                    s.proxy.tunnel_dns_servers = list;
                }
            }
            if let Some(n) = payload.get("max_connections").and_then(|v| v.as_u64()) {
                s.proxy.max_connections = (n as usize).clamp(16, 4096);
            }
            if let Some(t) = payload.get("ready_timeout_secs").and_then(|v| v.as_u64()) {
                s.openvpn.ready_timeout_secs = t.clamp(8, 120);
            }
            if let Some(w) = payload.get("probe_batch_size").and_then(|v| v.as_u64()) {
                s.openvpn.probe_batch_size = (w as usize).clamp(4, 32);
            } else if let Some(w) = payload.get("probe_workers").and_then(|v| v.as_u64()) {
                s.openvpn.probe_workers = (w as usize).clamp(1, 8);
            }
            if let Some(t) = payload
                .get("api_fetch_timeout_secs")
                .and_then(|v| v.as_u64())
            {
                s.network.api_fetch_timeout_secs = t.clamp(5, 120);
            }
            if let Some(m) = payload.get("network_mode").and_then(|v| v.as_str()) {
                if matches!(m, "auto" | "ipv6_only" | "dualstack") {
                    s.network.mode = m.to_string();
                }
            }
            if let Some(urls) = &parsed_api_urls {
                s.network.api_urls = urls.clone();
            }
            if let Some(m) = payload.get("fetch_mode").and_then(|v| v.as_str()) {
                if matches!(m, "merge" | "race") {
                    s.network.fetch_mode = m.to_string();
                }
            }
            if let Some(w) = payload
                .get("api_merge_window_secs")
                .and_then(|v| v.as_u64())
            {
                s.network.api_merge_window_secs = w.clamp(3, 60);
            }
            if let Some(n) = payload.get("max_scan_rows").and_then(|v| v.as_u64()) {
                s.network.max_scan_rows = if n == 0 {
                    0
                } else {
                    (n as usize).clamp(20, 5000)
                };
            }
            if let Some(p) = payload.get("upstream_http_proxy").and_then(|v| v.as_str()) {
                s.network.upstream_http_proxy = p.trim().to_string();
            }
        })
        .await?;
        let after = self.get_settings().await;
        if before.proxy.main_port != after.proxy.main_port
            || before.proxy.main_host != after.proxy.main_host
        {
            self.rebind_main_proxy().await?;
        }
        if feed_dirty {
            if let Some(eng) = self.me.get().and_then(|w| w.upgrade()) {
                tokio::spawn(async move {
                    if let Err(e) = eng.refresh_nodes().await {
                        eng.log(
                            "WARNING",
                            "Nodes",
                            &format!("节点源设置保存后自动刷新失败: {e}"),
                        );
                    }
                });
            }
        }
        Ok(
            json!({"ok": true, "feed_refresh_triggered": feed_dirty, "settings": after.public_json()}),
        )
    }

    pub async fn summary_json(&self) -> Value {
        let s = self.get_settings().await;
        let nodes = self.nodes.read().await;
        let total = nodes.len();
        let available = nodes
            .iter()
            .filter(|n| n.probe_status == "available")
            .count();
        let testing = nodes.iter().filter(|n| n.probe_status == "testing").count();
        let unavailable = nodes
            .iter()
            .filter(|n| n.probe_status == "unavailable")
            .count();
        let not_checked = nodes
            .iter()
            .filter(|n| n.probe_status == "not_checked")
            .count();
        let queued = nodes.iter().filter(|n| n.probe_status == "queued").count();
        let residential = nodes
            .iter()
            .filter(|n| n.ip_type == "residential" || n.ip_type == "mobile")
            .count();
        let hosting = nodes.iter().filter(|n| n.ip_type == "hosting").count();
        let mut ccs = BTreeMap::new();
        for n in nodes.iter() {
            if !n.country_short.is_empty() {
                *ccs.entry(n.country_short.clone()).or_insert(0usize) += 1;
            }
        }
        let countries: Vec<Value> = ccs
            .into_iter()
            .map(|(cc, cnt)| {
                let zh = nodes
                    .iter()
                    .find(|n| n.country_short == cc)
                    .map(|n| n.country.clone())
                    .unwrap_or_default();
                json!({"code": cc, "name": zh, "count": cnt})
            })
            .collect();
        let mut scan = self.scan_state.read().await.clone();
        if let Some(o) = scan.as_object_mut() {
            o.insert(
                "busy".to_string(),
                json!(self.feed_busy.load(Ordering::SeqCst)),
            );
            o.insert(
                "backfill_busy".to_string(),
                json!(self.official_backfill_busy.load(Ordering::SeqCst)),
            );
        }
        let dns_info = self.outer.info_json().await;
        let main = self.main_view().await;
        drop(nodes);
        let slots = self.list_slots_json().await;
        json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "main": main,
            "exit_slots": slots,
            "scan": scan,
            "network": dns_info,
            "node_stats": {
                "total": total,
                "available": available,
                "unavailable": unavailable,
                "testing": testing,
                "not_checked": not_checked,
                "queued": queued,
                "pending": testing + queued + not_checked,
                "residential": residential,
                "hosting": hosting,
            },
            "countries": countries,
            "routing": s.routing,
            "settings": s.public_json(),
        })
    }

    pub async fn selfcheck_json(&self) -> Value {
        let s = self.get_settings().await;
        let is_root = {
            #[cfg(unix)]
            unsafe {
                libc::geteuid() == 0
            }
            #[cfg(not(unix))]
            {
                true
            }
        };
        let tun_exists = Path::new("/dev/net/tun").exists();
        let mut items = Vec::new();
        items.push(json!({"name": "root 权限", "ok": is_root}));
        items.push(json!({"name": "/dev/net/tun 设备", "ok": tun_exists}));
        items.push(json!({"name": "openvpn 二进制可执行", "ok": self.openvpn_version.0 > 0, "detail": format!("{}.{}", self.openvpn_version.0, self.openvpn_version.1)}));
        let dns_info = self.outer.info_json().await;
        if self.outer.is_ipv6_only() {
            let servers_len = dns_info
                .get("dns64_servers")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            let prefixes_len = dns_info
                .get("nat64_prefixes")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            items.push(json!({"name": "IPv6-only 环境 DNS64/NAT64 探测", "ok": servers_len > 0 && prefixes_len > 0, "detail": dns_info}));
        }

        // Main slot check if tunnel alive.
        let main_alive = self
            .main_tunnel
            .lock()
            .await
            .as_ref()
            .map(|p| p.status().exited.is_none())
            .unwrap_or(false);
        if main_alive {
            let eg =
                check_egress_via_socks(s.proxy.main_port, s.proxy.auth_pair().as_ref(), 8).await;
            items.push(json!({"name": "主出口真实转发检测", "ok": eg.ok, "exit_ip": eg.exit_ip, "detail": eg.message}));
        }

        let slots_json = self.list_slots_json().await;
        let mut slot_results = Vec::new();
        if let Some(arr) = slots_json.get("slots").and_then(|v| v.as_array()) {
            for sv in arr {
                let slot = sv.get("slot").and_then(|v| v.as_u64()).unwrap_or(0);
                let paused = sv.get("paused").and_then(|v| v.as_bool()).unwrap_or(false);
                let dev = sv.get("device").and_then(|v| v.as_str()).unwrap_or("");
                let port = sv.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
                let table = sv.get("table").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                if paused {
                    slot_results.push(json!({"slot": slot, "status": "paused", "ok": true, "detail": "槽位已暂停"}));
                    continue;
                }
                let link_out = Path::new(&format!("/sys/class/net/{dev}")).exists();
                let routes = RoutingManager::run_ip(
                    &[
                        "route".into(),
                        "show".into(),
                        "table".into(),
                        table.to_string(),
                    ],
                    false,
                )
                .await
                .unwrap_or_default();
                let route_ok = routes.contains("default");
                let listening = tokio::time::timeout(
                    Duration::from_millis(1200),
                    tokio::net::TcpStream::connect(("127.0.0.1", port)),
                )
                .await
                .ok()
                .and_then(|r| r.ok())
                .is_some();
                let eg = if listening {
                    check_egress_via_socks(port, s.proxy.auth_pair().as_ref(), 8).await
                } else {
                    EgressResult {
                        ok: false,
                        exit_ip: String::new(),
                        message: "代理端口未监听".to_string(),
                    }
                };
                let ok = link_out && route_ok && listening && eg.ok;
                slot_results.push(json!({
                    "slot": slot, "ok": ok, "status": sv.get("status").cloned().unwrap_or(Value::String(String::new())), "tun_exists": link_out, "route_ok": route_ok, "port_listening": listening,
                    "egress_ok": eg.ok, "exit_ip": eg.exit_ip, "message": sv.get("message").cloned().unwrap_or(Value::String(String::new())),
                }));
            }
        }
        let active_non_paused = slot_results
            .iter()
            .filter(|r| r.get("status").and_then(|v| v.as_str()) != Some("paused"))
            .count();
        let pass_count = slot_results
            .iter()
            .filter(|r| r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false))
            .count();
        let base_ok = items
            .iter()
            .all(|i| i.get("ok").and_then(|v| v.as_bool()).unwrap_or(false));
        let all_ok = base_ok && (active_non_paused == 0 || pass_count == active_non_paused);
        json!({
            "ok": all_ok,
            "summary": format!("基础检查 {} 项，槽位通过 {}/{}", items.len(), pass_count, active_non_paused),
            "checks": items,
            "slot_results": slot_results,
            "dns64": dns_info,
        })
    }
}

#[cfg(test)]
mod probe_batch_tests {
    use super::*;

    fn sample_node(id: &str, score: i64, status: &str) -> Node {
        Node {
            id: id.to_string(),
            country: "日本".to_string(),
            country_short: "JP".to_string(),
            host_name: String::new(),
            ip: "203.0.113.1".to_string(),
            score,
            ping: 10,
            speed: 0,
            sessions: 0,
            owner: String::new(),
            asn: String::new(),
            as_name: String::new(),
            location: String::new(),
            ip_type: "residential".to_string(),
            quality: String::new(),
            is_proxy: false,
            is_hosting: false,
            is_mobile: false,
            geo_country_short: String::new(),
            ip_type_reason: String::new(),
            latency_ms: 0,
            tcp_rtt_ms: 0,
            tcp_rtt_status: String::new(),
            tcp_rtt_at: 0.0,
            probe_exit_ip: String::new(),
            proto: "tcp".to_string(),
            remote_host: "203.0.113.1".to_string(),
            remote_port: 443,
            config_file: String::new(),
            config_text: String::new(),
            fetched_at: 0.0,
            probe_status: status.to_string(),
            probe_message: String::new(),
            probed_at: 0.0,
        }
    }

    #[test]
    fn explicit_id_batch_selects_requested_ids_once_and_marks_queued() {
        let mut nodes: Vec<Node> = (0..12)
            .map(|i| sample_node(&format!("n{i}"), 100 - i, "not_checked"))
            .collect();
        let scores: Vec<i64> = nodes.iter().map(|n| n.score).collect();
        let ids: HashSet<String> = ["n5".to_string(), "n2".to_string(), "n9".to_string()]
            .into_iter()
            .collect();
        let busy = HashSet::new();
        let first = select_probe_batch(&mut nodes, &scores, &ids, &busy, true, 20, 1000.0);
        let mut got: Vec<String> = first.iter().map(|n| n.id.clone()).collect();
        got.sort();
        assert_eq!(got, vec!["n2", "n5", "n9"]);
        assert_eq!(nodes[5].probe_status, "queued");
        assert_eq!(nodes[2].probe_status, "queued");
        assert_eq!(nodes[9].probe_status, "queued");
        assert_eq!(nodes[0].probe_status, "not_checked");

        // Already queued nodes must not be re-queued.
        let second = select_probe_batch(&mut nodes, &scores, &ids, &busy, true, 20, 1000.0);
        assert!(second.is_empty());
    }

    #[test]
    fn untested_nodes_are_never_starved_by_recooldown_rechecks() {
        // 4 untested nodes with tiny priority scores vs 30 high-score cooldown-expired re-check nodes.
        let mut nodes = Vec::new();
        let mut scores = Vec::new();
        for i in 0..30 {
            let st = if i % 2 == 0 {
                "available"
            } else {
                "unavailable"
            };
            let n = sample_node(&format!("recheck_{i}"), 10_000_000 - i as i64, st);
            nodes.push(n);
            scores.push(10_000_000 - i as i64);
        }
        for i in 0..4 {
            nodes.push(sample_node(&format!("untested_{i}"), 1, "not_checked"));
            scores.push(1);
        }
        let ids = HashSet::new();
        let busy = HashSet::new();
        // now = 1_000_000 makes available (TTL 1200s) and unavailable (600s) cooldown-expired (probed_at = 0).
        let wave1 = select_probe_batch(&mut nodes, &scores, &ids, &busy, false, 4, 1_000_000.0);
        assert_eq!(wave1.len(), 4);
        assert!(
            wave1
                .iter()
                .all(|n| n.probe_message == "排队等待检测…" && n.id.starts_with("untested_")),
            "all untested nodes must be selected before any cooldown re-check: {:?}",
            wave1.iter().map(|n| &n.id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn background_batch_limits_and_skips_recent_available() {
        let mut nodes = vec![
            sample_node("a", 10, "available"),
            sample_node("b", 50, "not_checked"),
            sample_node("c", 40, "not_checked"),
            sample_node("d", 30, "not_checked"),
        ];
        nodes[0].probed_at = 950.0; // 50s ago -> skipped for background
        let scores: Vec<i64> = nodes.iter().map(|n| n.score).collect();
        let ids = HashSet::new();
        let busy = HashSet::new();
        let got = select_probe_batch(&mut nodes, &scores, &ids, &busy, false, 2, 1000.0);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].id, "b");
        assert_eq!(got[1].id, "c");
    }
}

#[cfg(test)]
mod probe_cooldown_tests {
    use super::*;

    pub(super) fn mk_node(id: &str, score: i64, status: &str, age_secs: f64, now: f64) -> Node {
        Node {
            id: id.to_string(),
            country: "日本".to_string(),
            country_short: "JP".to_string(),
            host_name: String::new(),
            ip: "203.0.113.1".to_string(),
            score,
            ping: 10,
            speed: 0,
            sessions: 0,
            owner: String::new(),
            asn: String::new(),
            as_name: String::new(),
            location: String::new(),
            ip_type: "residential".to_string(),
            quality: String::new(),
            is_proxy: false,
            is_hosting: false,
            is_mobile: false,
            geo_country_short: String::new(),
            ip_type_reason: String::new(),
            latency_ms: 0,
            tcp_rtt_ms: 0,
            tcp_rtt_status: String::new(),
            tcp_rtt_at: 0.0,
            probe_exit_ip: String::new(),
            proto: "tcp".to_string(),
            remote_host: "203.0.113.1".to_string(),
            remote_port: 443,
            config_file: String::new(),
            config_text: String::new(),
            fetched_at: 0.0,
            probe_status: status.to_string(),
            probe_message: String::new(),
            probed_at: now - age_secs,
        }
    }

    #[test]
    fn background_respects_failed_cooldown_and_available_ttl_but_explicit_bypasses() {
        let now = 10_000.0;
        let mut nodes = vec![
            mk_node("fresh_ok", 100, "available", 60.0, now),
            mk_node("recent_fail", 90, "unavailable", 120.0, now),
            mk_node("stale_fail", 80, "unavailable", 700.0, now),
            mk_node("never", 10, "not_checked", 0.0, now),
        ];
        let scores: Vec<i64> = nodes.iter().map(|n| n.score).collect();
        let ids = HashSet::new();
        let busy = HashSet::new();
        let bg = select_probe_batch(&mut nodes, &scores, &ids, &busy, false, 10, now);
        let mut ids_bg: Vec<&str> = bg.iter().map(|n| n.id.as_str()).collect();
        ids_bg.sort();
        assert_eq!(ids_bg, vec!["never", "stale_fail"]);

        let explicit_ids: HashSet<String> = ["fresh_ok".to_string(), "recent_fail".to_string()]
            .into_iter()
            .collect();
        let ex = select_probe_batch(&mut nodes, &scores, &explicit_ids, &busy, true, 10, now);
        assert_eq!(ex.len(), 2);
    }
}

#[cfg(test)]
mod socks5_export_tests {
    use super::{append_export_tag, export_tag_text, format_socks5_endpoint};

    #[test]
    fn format_socks5_endpoint_variants() {
        let auth = Some(("alice".to_string(), "p@ss word".to_string()));
        assert_eq!(
            format_socks5_endpoint("127.0.0.1", 17928, auth.as_ref(), "url", true),
            "socks5://alice:p%40ss%20word@127.0.0.1:17928"
        );
        assert_eq!(
            format_socks5_endpoint("127.0.0.1", 17928, auth.as_ref(), "url", false),
            "socks5://127.0.0.1:17928"
        );
        assert_eq!(
            format_socks5_endpoint("0.0.0.0", 7928, None, "hostport", true),
            "127.0.0.1:7928"
        );
        assert_eq!(
            format_socks5_endpoint("::", 17928, None, "url", true),
            "socks5://127.0.0.1:17928"
        );
        assert_eq!(
            format_socks5_endpoint("2a02:180:6:1::697", 17928, None, "url", true),
            "socks5://[2a02:180:6:1::697]:17928"
        );
        assert_eq!(
            format_socks5_endpoint("127.0.0.1", 17929, auth.as_ref(), "ipauth", true),
            "127.0.0.1:17929:alice:p@ss word"
        );
        assert_eq!(
            format_socks5_endpoint("127.0.0.1", 17929, None, "ipauth", true),
            "127.0.0.1:17929"
        );
        assert_eq!(
            format_socks5_endpoint("2a02:180:6:1::697", 17929, auth.as_ref(), "ipauth", true),
            "[2a02:180:6:1::697]:17929:alice:p@ss word"
        );
        assert_eq!(
            append_export_tag("socks5://127.0.0.1:17928", "TH-0", "url"),
            "socks5://127.0.0.1:17928#TH-0"
        );
        assert_eq!(
            append_export_tag("127.0.0.1:17928", "JP-1", "hostport"),
            "127.0.0.1:17928 #JP-1"
        );
        assert_eq!(
            append_export_tag("127.0.0.1:17928:u:p", "US-2", "ipauth"),
            "127.0.0.1:17928:u:p #US-2"
        );
        assert_eq!(
            append_export_tag("socks5://127.0.0.1:7928", "US", "url"),
            "socks5://127.0.0.1:7928#US"
        );
    }

    #[test]
    fn chinese_country_export_tags_default_and_code_option() {
        assert_eq!(export_tag_text("美国", "US", None, "zh"), "美国");
        assert_eq!(export_tag_text("泰国", "TH", Some(0), "zh"), "泰国-0");
        assert_eq!(export_tag_text("", "JP", Some(2), "zh"), "日本-2");
        assert_eq!(export_tag_text("Jordan", "JO", Some(1), "zh"), "约旦-1");
        assert_eq!(export_tag_text("美国", "US", None, "code"), "US");
        assert_eq!(export_tag_text("泰国", "TH", Some(0), "code"), "TH-0");
        assert_eq!(
            append_export_tag(
                "socks5://127.0.0.1:17928",
                &export_tag_text("泰国", "TH", Some(0), "zh"),
                "url"
            ),
            "socks5://127.0.0.1:17928#泰国-0"
        );
        assert_eq!(
            append_export_tag(
                "127.0.0.1:17928",
                &export_tag_text("泰国", "TH", Some(0), "zh"),
                "hostport"
            ),
            "127.0.0.1:17928 #泰国-0"
        );
    }
}

#[cfg(test)]
mod pool_merge_tests {
    use super::*;

    #[tokio::test]
    async fn backfill_union_keeps_mirror_nodes_and_probe_results() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path().join("data"), dir.path().join("config.toml"));
        let mut settings = Settings::default();
        settings.openvpn.binary = "missing-openvpn-for-test".to_string();
        let eng = Engine::new(paths, settings, crate::logging::new_shared_log_buffer())
            .await
            .expect("engine init");

        // Seed existing mirror pool: one mirror-only node (already available) and one shared id.
        let mut m_only =
            probe_cooldown_tests::mk_node("TH_1_1_1_1_443_tcp", 50, "available", 10.0, now_ts());
        m_only.country = "泰国".to_string();
        m_only.country_short = "TH".to_string();
        m_only.ip = "1.1.1.1".to_string();
        m_only.latency_ms = 321;
        m_only.config_text = "client\nremote 1.1.1.1 443\n".to_string();
        let mut shared_old =
            probe_cooldown_tests::mk_node("JP_2_2_2_2_443_tcp", 60, "available", 20.0, now_ts());
        shared_old.latency_ms = 222;
        shared_old.config_text = "client\nremote 2.2.2.2 443\n".to_string();
        {
            let mut g = eng.nodes.write().await;
            *g = vec![m_only, shared_old];
        }

        // Backfill brings official nodes: shared id (with updated config) + one new official-only node.
        let mut off_shared =
            probe_cooldown_tests::mk_node("JP_2_2_2_2_443_tcp", 90, "not_checked", 0.0, now_ts());
        off_shared.config_text = "client\nremote 2.2.2.2 443\n# official version\n".to_string();
        let mut off_new =
            probe_cooldown_tests::mk_node("US_3_3_3_3_443_tcp", 80, "not_checked", 0.0, now_ts());
        off_new.country = "美国".to_string();
        off_new.country_short = "US".to_string();
        off_new.ip = "3.3.3.3".to_string();
        off_new.config_text = "client\nremote 3.3.3.3 443\n".to_string();

        let total = eng
            .apply_fetched_nodes(vec![off_shared, off_new], true, 300)
            .await
            .expect("union apply");
        assert_eq!(
            total, 3,
            "union should contain mirror-only + shared + official-only"
        );

        let g = eng.nodes.read().await;
        let m = g
            .iter()
            .find(|n| n.id == "TH_1_1_1_1_443_tcp")
            .expect("mirror node retained");
        assert_eq!(m.probe_status, "available");
        assert_eq!(m.latency_ms, 321);
        let sh = g
            .iter()
            .find(|n| n.id == "JP_2_2_2_2_443_tcp")
            .expect("shared node");
        assert_eq!(
            sh.probe_status, "available",
            "probe status carried over on backfill"
        );
        assert_eq!(sh.latency_ms, 222);
        assert!(
            sh.config_text.contains("# official version"),
            "official config/metadata wins for shared id"
        );
        assert!(
            g.iter().any(|n| n.id == "US_3_3_3_3_443_tcp"),
            "official-only node added"
        );
        drop(g);

        // Replace mode (non-union) replaces pool cleanly.
        let mut only_off =
            probe_cooldown_tests::mk_node("JP_4_4_4_4_443_tcp", 70, "not_checked", 0.0, now_ts());
        only_off.config_text = "client\nremote 4.4.4.4 443\n".to_string();
        let t2 = eng
            .apply_fetched_nodes(vec![only_off], false, 300)
            .await
            .unwrap();
        assert_eq!(t2, 1);
    }

    #[tokio::test]
    async fn refresh_union_never_drops_or_resets_inflight_testing_nodes() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path().join("data"), dir.path().join("config.toml"));
        let mut settings = Settings::default();
        settings.openvpn.binary = "missing-openvpn-for-test".to_string();
        let eng = Engine::new(paths, settings, crate::logging::new_shared_log_buffer())
            .await
            .expect("engine init");

        let mut inflight =
            probe_cooldown_tests::mk_node("INFLIGHT_1", 100, "testing", 5.0, now_ts());
        inflight.probe_message = "正在检测中…".to_string();
        inflight.config_text = "client\nremote 5.5.5.5 443\n".to_string();
        let untested =
            probe_cooldown_tests::mk_node("OLD_UNTESTED", 50, "not_checked", 0.0, now_ts());
        {
            let mut g = eng.nodes.write().await;
            *g = vec![inflight, untested];
        }

        let mut fresh =
            probe_cooldown_tests::mk_node("FRESH_OFFICIAL", 90, "not_checked", 0.0, now_ts());
        fresh.config_text = "client\nremote 9.9.9.9 443\n".to_string();
        let total = eng
            .apply_fetched_nodes(vec![fresh], true, 300)
            .await
            .unwrap();
        assert_eq!(
            total, 3,
            "existing untested and testing nodes must be kept on refresh"
        );
        {
            let g = eng.nodes.read().await;
            let inf = g.iter().find(|n| n.id == "INFLIGHT_1").unwrap();
            assert_eq!(
                inf.probe_status, "testing",
                "in-flight status must survive refresh"
            );
        }

        {
            let mut list = eng.nodes.write().await;
            if let Some(dst) = list.iter_mut().find(|x| x.id == "INFLIGHT_1") {
                dst.probe_status = "available".to_string();
                dst.probed_at = now_ts();
            }
        }
        let g = eng.nodes.read().await;
        assert_eq!(
            g.iter().filter(|n| n.probe_status == "available").count(),
            1
        );
        assert_eq!(
            g.iter().filter(|n| n.probe_status == "not_checked").count(),
            2
        );
    }
}
