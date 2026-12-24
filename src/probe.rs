use crate::config::Paths;
use crate::dns::OuterNetwork;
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
}

impl Drop for ProbeTempGuard {
    fn drop(&mut self) {
        self.used.lock().unwrap().remove(&self.tun_slot);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub async fn probe_single_node(ctx: &ProbeContext, mut node: Node) -> Node {
    node.probe_message = "正在检测节点连通性…".to_string();
    // Tier 1: TCP pre-screen only for TCP-protocol nodes (UDP skipped to avoid false kills).
    if node.transport_is_tcp() {
        let host = if node.remote_host.is_empty() {
            node.ip.clone()
        } else {
            node.remote_host.clone()
        };
        let port = if node.remote_port == 0 {
            1194
        } else {
            node.remote_port
        };
        let pre_ok = tcp_prescreen(&ctx.outer, &host, port, ctx.tcp_prescreen_secs.max(2)).await;
        if !pre_ok {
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
    };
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

pub async fn tcp_prescreen(outer: &OuterNetwork, host: &str, port: u16, timeout_secs: u64) -> bool {
    let Ok(addrs) = outer.outer_socket_addrs(host, port).await else {
        return false;
    };
    let dur = Duration::from_secs(timeout_secs.max(2));
    for sa in addrs.into_iter().take(4) {
        if timeout(dur, TcpStream::connect(sa))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_some()
        {
            return true;
        }
    }
    false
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
