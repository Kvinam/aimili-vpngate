use crate::config::Paths;
use crate::dns::{OuterNetwork, TunnelResolver};
use crate::health::check_egress_via_socks;
use crate::models::Node;
use crate::openvpn::{
    adapt_openvpn_config, build_auth_file_text, build_openvpn_args, map_proto_for_transport,
    parse_openvpn_meta, LaunchSpec, OpenVpnProcess,
};
use crate::proxy::{start_proxy_server, ProxyShared, TunnelBinding};
use crate::routing::{RoutingManager, RoutingPlan};
use crate::util::{random_hex, write_private_text};
use anyhow::{bail, Result};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[derive(Clone)]
pub struct ProbeContext {
    pub paths: Paths,
    pub outer: OuterNetwork,
    pub routing: Arc<RoutingManager>,
    pub proxy_shared: ProxyShared,
    pub openvpn_binary: String,
    pub openvpn_version: (u32, u32),
    pub auth_username: String,
    pub auth_password: String,
    pub ready_timeout_secs: u64,
    pub connect_timeout_secs: u64,
    pub tcp_prescreen_secs: u64,
    pub owner_id: String,
    pub used_test_tuns: Arc<Mutex<HashSet<u32>>>,
    pub default_tunnel_dns: Arc<Mutex<Vec<Ipv4Addr>>>,
}

impl ProbeContext {
    fn default_dns(&self) -> Vec<Ipv4Addr> {
        let d = self.default_tunnel_dns.lock().unwrap().clone();
        if d.is_empty() {
            vec!["8.8.8.8".parse().unwrap(), "1.1.1.1".parse().unwrap()]
        } else {
            d
        }
    }
}

/// Convert VPNGate config remote lines into outer transport SocketAddr candidates (NAT64 IPv6 when ipv6_only).
pub async fn resolve_openvpn_remotes(
    outer: &OuterNetwork,
    config_text: &str,
    fallback_ip: &str,
) -> Result<Vec<(IpAddr, u16)>> {
    let pairs = crate::openvpn::parse_remote_pairs(config_text, fallback_ip);
    let meta = parse_openvpn_meta(config_text, fallback_ip);
    let fallback_port = meta.remote_port;
    let mut out: Vec<(IpAddr, u16)> = Vec::new();
    for (host, port) in pairs.into_iter().take(4) {
        let p = if port == 0 { fallback_port } else { port };
        match outer.outer_socket_addrs(&host, p).await {
            Ok(addrs) => {
                for sa in addrs.into_iter().take(3) {
                    let item = (sa.ip(), sa.port());
                    if !out.contains(&item) {
                        out.push(item);
                    }
                }
            }
            Err(e) => {
                tracing::debug!("remote resolve {host}:{p} failed: {e}");
            }
        }
    }
    if out.is_empty() {
        bail!("无法解析 OpenVPN remote 地址（DNS64/NAT64 或域名解析失败）");
    }
    Ok(out)
}

pub async fn prepare_remote_and_config(
    outer: &OuterNetwork,
    config_text: &str,
    fallback_ip: &str,
    _dev: &str,
) -> Result<(String, Vec<(IpAddr, u16)>)> {
    let meta = parse_openvpn_meta(config_text, fallback_ip);
    let mapped = map_proto_for_transport(&meta.proto, outer.is_ipv6_only()).to_string();
    let remotes = resolve_openvpn_remotes(outer, config_text, fallback_ip).await?;
    Ok((mapped, remotes))
}

#[allow(clippy::too_many_arguments)]
fn build_launch_spec(
    ctx_paths: &Paths,
    work_dir: &Path,
    config_text: &str,
    dev: &str,
    remotes: &[(IpAddr, u16)],
    mapped_proto: &str,
    username: &str,
    password: &str,
    connect_timeout_secs: u64,
    persistent: bool,
    owner_id: &str,
    scope_marker: &str,
) -> Result<(LaunchSpec, PathBuf)> {
    let ovpn_path = work_dir.join(format!("{}.ovpn", dev));
    let auth_path = work_dir.join(format!("auth-{}.txt", dev));
    let pid_path = work_dir.join(format!("{}.pid", dev));
    let text = adapt_openvpn_config(config_text, dev, mapped_proto, remotes);
    write_private_text(&ovpn_path, &text)?;
    write_private_text(&auth_path, &build_auth_file_text(username, password))?;
    let _ = ctx_paths;
    let spec = LaunchSpec {
        config_file: ovpn_path.clone(),
        dev: dev.to_string(),
        auth_file: auth_path,
        pid_file: pid_path,
        proto: mapped_proto.to_string(),
        connect_timeout_secs,
        persistent,
        owner_id: owner_id.to_string(),
        scope_marker: scope_marker.to_string(),
    };
    Ok((spec, ovpn_path))
}

pub struct ProbeTempGuard {
    pub table: u32,
    pub mark: u32,
    pub pref_base: u32,
    pub device: String,
    pub tun_slot: u32,
    pub dir: PathBuf,
    pub used: Arc<Mutex<HashSet<u32>>>,
    pub routing: Arc<RoutingManager>,
    pub resolver: TunnelResolver,
}

impl Drop for ProbeTempGuard {
    fn drop(&mut self) {
        // Probe tun names (tun50..tun89) are recycled across different nodes: never let cached
        // negative/positive DNS results from a previous occupant leak into the next probe.
        self.resolver.purge_device(&self.device);
        self.used.lock().unwrap().remove(&self.tun_slot);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub async fn probe_single_node(ctx: &ProbeContext, mut node: Node) -> Node {
    node.probe_message = "正在检测节点连通性…".to_string();
    // Tier 1: TCP pre-screen only for TCP-protocol nodes (UDP skipped to avoid false kills).
    // Also records the real local TCP handshake RTT so tested nodes never rely on CSV Ping.
    if node.transport_is_tcp() {
        let (rtt_ms, rtt_status) =
            measure_node_tcp_rtt(&ctx.outer, &node, ctx.tcp_prescreen_secs.max(2)).await;
        node.tcp_rtt_ms = rtt_ms;
        node.tcp_rtt_status = rtt_status;
        node.tcp_rtt_at = crate::models::now_ts();
        if node.tcp_rtt_status != "ok" {
            node.probe_status = "unavailable".to_string();
            node.probe_message = "TCP 预筛失败：目标端口不可达，已跳过 OpenVPN 测试".to_string();
            node.probed_at = crate::models::now_ts();
            node.latency_ms = 0;
            return node;
        }
    }

    let start = Instant::now();
    // Allocate isolated test index k in 0..40 -> tun50..tun89, table 400..439, mark 0x400+k, pref 14000+4*k.
    let k = {
        let mut used = ctx.used_test_tuns.lock().unwrap();
        let mut found = None;
        for cand in 0..40u32 {
            if !used.contains(&cand) {
                used.insert(cand);
                found = Some(cand);
                break;
            }
        }
        match found {
            Some(k) => k,
            None => {
                node.probe_status = "unavailable".to_string();
                node.probe_message = "测试槽位暂时占满，稍后重试".to_string();
                node.probed_at = crate::models::now_ts();
                return node;
            }
        }
    };
    let tun = format!("tun{}", 50 + k);
    let table = 400 + k;
    let mark = 0x400 + k;
    let pref_base = 14000 + 4 * k;
    let dir = ctx
        .paths
        .runtime_dir()
        .join(format!("probe-{}-{}", k, random_hex(4)));
    let _ = std::fs::create_dir_all(&dir);

    let guard = ProbeTempGuard {
        table,
        mark,
        pref_base,
        device: tun.clone(),
        tun_slot: k,
        dir: dir.clone(),
        used: ctx.used_test_tuns.clone(),
        routing: ctx.routing.clone(),
        resolver: ctx.proxy_shared.resolver.clone(),
    };
    guard.resolver.purge_device(&tun);
    let key = format!("probe:{}", guard.tun_slot);

    let res = run_openvpn_egress_probe(
        &ctx.outer,
        &ctx.paths,
        &ctx.routing,
        &ctx.proxy_shared,
        &ctx.openvpn_binary,
        ctx.openvpn_version,
        &ctx.auth_username,
        &ctx.auth_password,
        ctx.ready_timeout_secs,
        ctx.connect_timeout_secs,
        &ctx.owner_id,
        &node.config_text,
        &node.ip,
        &node.id,
        &tun,
        table,
        mark,
        pref_base,
        &dir,
        &ctx.default_dns(),
        false,
    )
    .await;

    // Explicit teardown before guard drop removes directory.
    guard.routing.down(&key).await;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    node.probed_at = crate::models::now_ts();

    match res {
        Ok((exit_ip, http_ms)) => {
            node.probe_status = "available".to_string();
            node.probe_exit_ip = exit_ip;
            node.latency_ms = if http_ms > 0 {
                http_ms
            } else {
                elapsed_ms.max(1)
            };
            node.probe_message = format!("OpenVPN + 出口转发验证通过（{} ms）", node.latency_ms);
            node
        }
        Err(e) => {
            let msg = e.to_string().replace('\n', " ");
            node.probe_status = "unavailable".to_string();
            node.probe_latency_reset(&msg);
            node.probed_at = crate::models::now_ts();
            node
        }
    }
}

trait ProbeMessage {
    fn probe_latency_reset(&mut self, msg: &str);
}

impl ProbeMessage for Node {
    fn probe_latency_reset(&mut self, msg: &str) {
        self.latency_ms = 0;
        self.probe_exit_ip.clear();
        self.probe_message = msg.chars().take(240).collect();
    }
}

/// Concurrent TCP connect race across up to 4 candidate socket addresses.
/// timeout_secs is the TOTAL wall-time budget (including DNS/NAT64 resolution).
/// Dropping the JoinSet on first success or outer timeout aborts all remaining attempts immediately.
pub async fn tcp_connect_rtt(
    outer: &OuterNetwork,
    host: &str,
    port: u16,
    timeout_secs: u64,
) -> Option<u64> {
    let dur = Duration::from_secs(timeout_secs.max(2));
    timeout(dur, async {
        let addrs = outer.outer_socket_addrs(host, port).await.ok()?;
        if addrs.is_empty() {
            return None;
        }
        let mut set = tokio::task::JoinSet::new();
        for sa in addrs.into_iter().take(4) {
            set.spawn(async move {
                let t0 = Instant::now();
                match TcpStream::connect(sa).await {
                    Ok(stream) => {
                        let ms = t0.elapsed().as_millis() as u64;
                        drop(stream);
                        Some(ms)
                    }
                    Err(_) => None,
                }
            });
        }
        while let Some(joined) = set.join_next().await {
            if let Ok(Some(ms)) = joined {
                return Some(ms.max(1));
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}

pub async fn measure_node_tcp_rtt(
    outer: &OuterNetwork,
    node: &Node,
    timeout_secs: u64,
) -> (u64, String) {
    if !node.transport_is_tcp() {
        return (0, "udp".to_string());
    }
    let host = if node.remote_host.is_empty() {
        &node.ip
    } else {
        &node.remote_host
    };
    let port = if node.remote_port == 0 {
        1194
    } else {
        node.remote_port
    };
    match tcp_connect_rtt(outer, host, port, timeout_secs).await {
        Some(ms) => (ms, "ok".to_string()),
        None => (0, "fail".to_string()),
    }
}

pub async fn tcp_prescreen(outer: &OuterNetwork, host: &str, port: u16, timeout_secs: u64) -> bool {
    tcp_connect_rtt(outer, host, port, timeout_secs)
        .await
        .is_some()
}

/// Shared helper used by probe tasks AND (with keep alive handled by caller) initial dial validation.
/// This function dials an isolated OpenVPN on `dev`, sets up private routing table, runs a temporary
/// loopback SOCKS proxy, verifies real IPv4 egress, and ALWAYS tears everything down before returning.
#[allow(clippy::too_many_arguments)]
pub async fn run_openvpn_egress_probe(
    outer: &OuterNetwork,
    paths: &Paths,
    routing: &Arc<RoutingManager>,
    proxy_shared: &ProxyShared,
    openvpn_binary: &str,
    openvpn_version: (u32, u32),
    username: &str,
    password: &str,
    ready_timeout_secs: u64,
    connect_timeout_secs: u64,
    owner_id: &str,
    config_text: &str,
    fallback_ip: &str,
    scope_marker: &str,
    dev: &str,
    table: u32,
    mark: u32,
    pref_base: u32,
    work_dir: &Path,
    default_dns: &[Ipv4Addr],
    persistent: bool,
) -> Result<(String, u64)> {
    let (mapped_proto, remotes) =
        prepare_remote_and_config(outer, config_text, fallback_ip, dev).await?;
    let (spec, _ovpn_path) = build_launch_spec(
        paths,
        work_dir,
        config_text,
        dev,
        &remotes,
        &mapped_proto,
        username,
        password,
        connect_timeout_secs,
        persistent,
        owner_id,
        scope_marker,
    )?;
    let args = build_openvpn_args(&spec, openvpn_version, Path::new("/etc/ssl/certs").exists());
    let mut ovpn = OpenVpnProcess::spawn(openvpn_binary, &args, work_dir).await?;
    if let Err(e) = ovpn
        .wait_ready(Duration::from_secs(ready_timeout_secs))
        .await
    {
        ovpn.stop().await;
        return Err(e);
    }
    let plan = RoutingPlan {
        key: scope_marker.to_string(),
        device: dev.to_string(),
        table,
        fwmark: mark,
        pref_base,
    };
    if let Err(e) = routing.up(plan.clone()).await {
        ovpn.stop().await;
        return Err(e);
    }
    let mut dns_servers = ovpn.pushed_dns();
    if dns_servers.is_empty() {
        dns_servers = default_dns.to_vec();
    }
    if dns_servers.is_empty() {
        dns_servers = vec!["8.8.8.8".parse().unwrap(), "1.1.1.1".parse().unwrap()];
    }
    let binding = TunnelBinding {
        ready: true,
        device: dev.to_string(),
        mark,
        dns_servers,
        scope_label: format!("probe:{}", scope_marker),
    };
    let proxy_h = match start_proxy_server("127.0.0.1", 0, binding, proxy_shared.clone()).await {
        Ok(h) => h,
        Err(e) => {
            routing.down(&plan.key).await;
            ovpn.stop().await;
            return Err(e);
        }
    };
    let t0 = Instant::now();
    let auth = proxy_shared.live.read().await.auth.clone();
    let eg = check_egress_via_socks(proxy_h.local_addr.port(), auth.as_ref(), 8).await;
    let http_ms = t0.elapsed().as_millis() as u64;
    proxy_h.stop().await;
    routing.down(&plan.key).await;
    ovpn.stop().await;

    if eg.ok {
        Ok((eg.exit_ip, http_ms))
    } else {
        bail!("握手成功但隧道出口转发失败: {}", eg.message)
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn start_persistent_openvpn(
    outer: &OuterNetwork,
    paths: &Paths,
    openvpn_binary: &str,
    openvpn_version: (u32, u32),
    username: &str,
    password: &str,
    ready_timeout_secs: u64,
    connect_timeout_secs: u64,
    owner_id: &str,
    config_text: &str,
    fallback_ip: &str,
    dev: &str,
    scope_marker: &str,
    default_dns: &[Ipv4Addr],
) -> Result<(OpenVpnProcess, Vec<Ipv4Addr>)> {
    std::fs::create_dir_all(work_dir_for(paths, dev)).ok();
    let work_dir = work_dir_for(paths, dev);
    let (mapped_proto, remotes) =
        prepare_remote_and_config(outer, config_text, fallback_ip, dev).await?;
    let (spec, _ovpn_path) = build_launch_spec(
        paths,
        &work_dir,
        config_text,
        dev,
        &remotes,
        &mapped_proto,
        username,
        password,
        connect_timeout_secs,
        true,
        owner_id,
        scope_marker,
    )?;
    let args = build_openvpn_args(&spec, openvpn_version, Path::new("/etc/ssl/certs").exists());
    let mut ovpn = OpenVpnProcess::spawn(openvpn_binary, &args, &work_dir).await?;
    if let Err(e) = ovpn
        .wait_ready(Duration::from_secs(ready_timeout_secs))
        .await
    {
        ovpn.stop().await;
        return Err(e);
    }
    let mut dns = ovpn.pushed_dns();
    if dns.is_empty() {
        dns = default_dns.to_vec();
    }
    if dns.is_empty() {
        dns = vec!["8.8.8.8".parse().unwrap(), "1.1.1.1".parse().unwrap()];
    }
    Ok((ovpn, dns))
}

fn work_dir_for(paths: &Paths, dev: &str) -> PathBuf {
    paths.runtime_dir().join(dev)
}

#[cfg(test)]
mod tcp_rtt_tests {
    use super::*;
    use crate::config::NetworkSettings;

    fn test_node(ip: &str, port: u16, proto: &str) -> Node {
        Node {
            id: format!("{ip}_{port}"),
            country: String::new(),
            country_short: String::new(),
            host_name: String::new(),
            ip: ip.to_string(),
            score: 0,
            ping: 7,
            speed: 0,
            sessions: 0,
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
            latency_ms: 7,
            tcp_rtt_ms: 0,
            tcp_rtt_status: String::new(),
            tcp_rtt_at: 0.0,
            probe_exit_ip: String::new(),
            proto: proto.to_string(),
            remote_host: ip.to_string(),
            remote_port: port,
            config_file: String::new(),
            config_text: String::new(),
            fetched_at: 0.0,
            probe_status: "not_checked".to_string(),
            probe_message: String::new(),
            probed_at: 0.0,
        }
    }

    #[tokio::test]
    async fn measures_real_tcp_rtt_and_handles_udp_and_closed_port() {
        let outer = OuterNetwork::from_settings(&NetworkSettings {
            mode: "dualstack".to_string(),
            ..Default::default()
        });
        let listener = tokio::net::TcpListener::bind("::1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            if let Ok((s, _)) = listener.accept().await {
                drop(s);
            }
        });
        let n = test_node("::1", addr.port(), "tcp");
        let (rtt, status) = measure_node_tcp_rtt(&outer, &n, 2).await;
        assert_eq!(status, "ok");
        assert!(rtt >= 1);

        let closed_listener = std::net::TcpListener::bind("::1:0").unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);
        let closed_node = test_node("::1", closed_port, "tcp");
        let (rtt_fail, status_fail) = measure_node_tcp_rtt(&outer, &closed_node, 2).await;
        assert_eq!(status_fail, "fail");
        assert_eq!(rtt_fail, 0);

        let udp_node = test_node("::1", addr.port(), "udp");
        let (rtt_udp, status_udp) = measure_node_tcp_rtt(&outer, &udp_node, 2).await;
        assert_eq!(status_udp, "udp");
        assert_eq!(rtt_udp, 0);
        accept_task.abort();
    }
}
