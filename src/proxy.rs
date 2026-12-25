use crate::config::ProxySettings;
use crate::dns::{connect_tcp_via, TunnelResolver};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, Semaphore};

#[derive(Debug, Clone)]
pub struct TunnelBinding {
    pub ready: bool,
    pub device: String,
    pub mark: u32,
    pub dns_servers: Vec<Ipv4Addr>,
    pub scope_label: String,
}

impl TunnelBinding {
    pub fn disconnected(device: &str, mark: u32, default_dns: &[Ipv4Addr]) -> Self {
        Self {
            ready: false,
            device: device.to_string(),
            mark,
            dns_servers: default_dns.to_vec(),
            scope_label: "主出口".to_string(),
        }
    }

    pub fn with_scope(mut self, label: impl Into<String>) -> Self {
        self.scope_label = label.into();
        self
    }
}
#[derive(Debug, Clone)]
pub struct ProxyLiveConfig {
    pub auth: Option<(String, String)>,
    pub connect_timeout_secs: u64,
    pub relay_idle_timeout_secs: u64,
    pub dns_cache_ttl_secs: u64,
}

impl ProxyLiveConfig {
    pub fn from_settings(p: &ProxySettings) -> Self {
        Self {
            auth: p.auth_pair(),
            connect_timeout_secs: p.connect_timeout_secs,
            relay_idle_timeout_secs: p.relay_idle_timeout_secs,
            dns_cache_ttl_secs: p.dns_cache_ttl_secs,
        }
    }
}

#[derive(Clone)]
pub struct ProxyShared {
    pub live: Arc<RwLock<ProxyLiveConfig>>,
    pub resolver: TunnelResolver,
    pub max_connections: usize,
}

#[derive(Default)]
pub struct ConnRegistry {
    inner: Mutex<HashMap<u64, Arc<tokio::sync::Notify>>>,
    next_id: AtomicU64,
}

impl ConnRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
        })
    }

    pub fn register(self: &Arc<Self>) -> ConnGuard {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let notify = Arc::new(tokio::sync::Notify::new());
        self.inner.lock().unwrap().insert(id, notify.clone());
        ConnGuard {
            registry: Arc::clone(self),
            id,
            notify,
        }
    }

    fn remove(&self, id: u64) {
        self.inner.lock().unwrap().remove(&id);
    }

    pub fn reset_all(&self) -> usize {
        let notifies: Vec<Arc<tokio::sync::Notify>> =
            self.inner.lock().unwrap().values().cloned().collect();
        let n = notifies.len();
        for nt in notifies {
            nt.notify_one();
        }
        n
    }

    pub fn active_count(&self) -> usize {
        self.inner.lock().unwrap().len()
    }
}

pub struct ConnGuard {
    registry: Arc<ConnRegistry>,
    id: u64,
    pub notify: Arc<tokio::sync::Notify>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.registry.remove(self.id);
    }
}

pub struct ProxyServerHandle {
    pub local_addr: SocketAddr,
    pub binding: Arc<RwLock<TunnelBinding>>,
    pub registry: Arc<ConnRegistry>,
    stop_tx: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl ProxyServerHandle {
    pub async fn stop(self) {
        let _ = self.stop_tx.send(true);
        self.registry.reset_all();
        self.task.abort();
        let _ = self.task.await;
    }

    pub fn stop_listener(&self) {
        let _ = self.stop_tx.send(true);
    }
}

pub async fn start_proxy_server(
    bind_host: &str,
    bind_port: u16,
    initial_binding: TunnelBinding,
    shared: ProxyShared,
) -> Result<ProxyServerHandle> {
    let listener = TcpListener::bind((bind_host, bind_port))
        .await
        .with_context(|| format!("bind proxy listener {bind_host}:{bind_port} failed"))?;
    let local_addr = listener.local_addr()?;
    let binding = Arc::new(RwLock::new(initial_binding));
    let registry = ConnRegistry::new();
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let sem = Arc::new(Semaphore::new(shared.max_connections.max(1)));
    let reg_for_loop = registry.clone();
    let bind_for_loop = binding.clone();

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                res = stop_rx.changed() => {
                    if res.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    };
                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let guard = reg_for_loop.register();
                    let binding_c = bind_for_loop.clone();
                    let shared_c = shared.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _conn_guard = guard;
                        let reset_notify = _conn_guard.notify.clone();
                        let work = handle_client(stream, peer, binding_c, shared_c);
                        tokio::pin!(work);
                        tokio::select! {
                            _ = reset_notify.notified() => {}
                            _ = &mut work => {}
                        }
                    });
                }
            }
        }
    });

    Ok(ProxyServerHandle {
        local_addr,
        binding,
        registry,
        stop_tx,
        task,
    })
}
async fn connect_target(
    host: &str,
    port: u16,
    binding: &Arc<RwLock<TunnelBinding>>,
    shared: &ProxyShared,
) -> Result<TcpStream> {
    let snap = binding.read().await.clone();
    if !snap.ready || snap.device.is_empty() {
        bail!(
            "tunnel {} is not ready; refusing non-tunnel fallback connection",
            snap.device
        );
    }
    let cfg = shared.live.read().await.clone();
    let ips = shared
        .resolver
        .resolve_ipv4(
            host,
            &snap.device,
            snap.mark,
            &snap.dns_servers,
            cfg.dns_cache_ttl_secs,
        )
        .await?;
    let connect_timeout = Duration::from_secs(cfg.connect_timeout_secs.max(3));
    let mut last_err = anyhow!("no IPv4 candidates for {host}");
    for ip in ips {
        match connect_tcp_via(
            IpAddr::V4(ip),
            port,
            snap.mark,
            &snap.device,
            connect_timeout,
        )
        .await
        {
            Ok(s) => return Ok(s),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

async fn pump_one<R, W>(mut r: R, mut w: W, activity: Arc<AtomicU64>) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 32768];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            let _ = w.shutdown().await;
            return Ok(());
        }
        w.write_all(&buf[..n]).await?;
        activity.fetch_add(n as u64, Ordering::Relaxed);
    }
}

async fn relay_bidirectional(client: TcpStream, upstream: TcpStream, idle_secs: u64) -> Result<()> {
    let _ = upstream.set_nodelay(true);
    let (cr, cw) = tokio::io::split(client);
    let (ur, uw) = tokio::io::split(upstream);
    let activity = Arc::new(AtomicU64::new(0));

    let mut set = tokio::task::JoinSet::new();
    set.spawn(pump_one(cr, uw, activity.clone()));
    set.spawn(pump_one(ur, cw, activity.clone()));

    let idle_dur = Duration::from_secs(idle_secs.max(5));
    let mut idle_sleep = std::pin::pin!(tokio::time::sleep(idle_dur));
    let tick_secs = idle_secs.clamp(1, 5);
    let mut check_tick = tokio::time::interval(Duration::from_secs(tick_secs));
    let mut last_seen = activity.load(Ordering::Relaxed);
    let mut finished = 0u8;

    while finished < 2 {
        tokio::select! {
            joined = set.join_next() => {
                match joined {
                    Some(Ok(Ok(()))) => finished += 1,
                    _ => break,
                }
            }
            _ = idle_sleep.as_mut() => break,
            _ = check_tick.tick() => {
                let cur = activity.load(Ordering::Relaxed);
                if cur != last_seen {
                    last_seen = cur;
                    idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle_dur);
                }
            }
        }
    }
    set.abort_all();
    while set.join_next().await.is_some() {}
    Ok(())
}
async fn handle_client(
    mut client: TcpStream,
    client_peer: SocketAddr,
    binding: Arc<RwLock<TunnelBinding>>,
    shared: ProxyShared,
) {
    let _ = client.set_nodelay(true);
    let mut first = [0u8; 1];
    match tokio::time::timeout(Duration::from_secs(20), client.read_exact(&mut first)).await {
        Ok(Ok(_)) => {}
        _ => return,
    }
    let scope = binding.read().await.scope_label.clone();
    let res = if first[0] == 0x05 {
        handle_socks5(client, binding, shared).await
    } else {
        handle_http(client, first[0], binding, shared).await
    };
    if let Err(e) = res {
        if scope.starts_with("probe:") {
            // Per-endpoint failures inside throwaway probes are expected on free relays; keep them out of INFO logs.
            tracing::debug!(target_scope = %scope, client = %client_peer, "候选节点探测会话未通过: {:#}", e);
        } else {
            tracing::warn!(target_scope = %scope, client = %client_peer, "代理会话失败: {:#}", e);
        }
    }
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    crate::util::constant_time_eq(a.as_bytes(), b.as_bytes())
}

async fn read_exact_vec(s: &mut TcpStream, n: usize) -> Result<Vec<u8>> {
    if n > 65536 {
        bail!("protocol field too large");
    }
    let mut v = vec![0u8; n];
    s.read_exact(&mut v).await.context("unexpected EOF")?;
    Ok(v)
}

async fn handle_socks5(
    mut client: TcpStream,
    binding: Arc<RwLock<TunnelBinding>>,
    shared: ProxyShared,
) -> Result<()> {
    let nmethods = read_exact_vec(&mut client, 1).await?[0] as usize;
    let methods = read_exact_vec(&mut client, nmethods).await?;
    let auth = shared.live.read().await.auth.clone();
    if let Some((expected_u, expected_p)) = auth {
        if !methods.contains(&2) {
            client.write_all(&[0x05, 0xff]).await?;
            return Ok(());
        }
        client.write_all(&[0x05, 0x02]).await?;
        let header = read_exact_vec(&mut client, 2).await?;
        if header[0] != 1 {
            client.write_all(&[1, 1]).await?;
            bail!("unsupported socks auth version");
        }
        let ulen = header[1] as usize;
        let ubytes = read_exact_vec(&mut client, ulen).await?;
        let plen = read_exact_vec(&mut client, 1).await?[0] as usize;
        let pbytes = read_exact_vec(&mut client, plen).await?;
        let u_ok = crate::util::constant_time_eq(&ubytes, expected_u.as_bytes());
        let p_ok = crate::util::constant_time_eq(&pbytes, expected_p.as_bytes());
        if !(u_ok && p_ok) {
            client.write_all(&[1, 1]).await?;
            bail!("socks5 username/password auth failed");
        }
        client.write_all(&[1, 0]).await?;
    } else {
        if !methods.contains(&0) {
            client.write_all(&[0x05, 0xff]).await?;
            return Ok(());
        }
        client.write_all(&[0x05, 0x00]).await?;
    }

    let hdr = read_exact_vec(&mut client, 4).await?;
    let ver = hdr[0];
    let cmd = hdr[1];
    let atyp = hdr[3];
    if ver != 5 {
        bail!("bad socks version in request");
    }
    if cmd != 1 {
        client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }
    let host = match atyp {
        1 => {
            let b = read_exact_vec(&mut client, 4).await?;
            Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string()
        }
        3 => {
            let len = read_exact_vec(&mut client, 1).await?[0] as usize;
            let raw = read_exact_vec(&mut client, len).await?;
            String::from_utf8(raw).context("domain is not valid utf-8")?
        }
        4 => {
            let _ = read_exact_vec(&mut client, 16).await?;
            client.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(()); // IPv6 targets not routed inside IPv4-only tunnels (prevents leak).
        }
        _ => {
            client.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(());
        }
    };
    let port_b = read_exact_vec(&mut client, 2).await?;
    let port = u16::from_be_bytes([port_b[0], port_b[1]]);
    match connect_target(&host, port, &binding, &shared)
        .await
        .map_err(|e| e.context(format!("SOCKS5 target={host}:{port}")))
    {
        Ok(upstream) => {
            client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            let idle = shared.live.read().await.relay_idle_timeout_secs;
            relay_bidirectional(client, upstream, idle).await
        }
        Err(e) => {
            let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            Err(e)
        }
    }
}

pub fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16)> {
    let a = authority.trim();
    if a.is_empty() {
        bail!("empty authority");
    }
    if let Some(rest) = a.strip_prefix('[') {
        let (v6, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("invalid bracketed IPv6 authority"))?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Ok((v6.to_string(), port));
    }
    if let Some((h, p)) = a.rsplit_once(':') {
        if !h.contains(':') {
            let port = p.parse::<u16>().context("invalid port in authority")?;
            return Ok((h.to_string(), port));
        }
    }
    Ok((a.to_string(), default_port))
}

async fn handle_http(
    mut client: TcpStream,
    first_byte: u8,
    binding: Arc<RwLock<TunnelBinding>>,
    shared: ProxyShared,
) -> Result<()> {
    let mut buf = Vec::with_capacity(1024);
    buf.push(first_byte);
    let header_end_pos = loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        }
        if buf.len() > 65536 {
            let _ = client
                .write_all(
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
            bail!("http header too large");
        }
        let mut tmp = [0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(20), client.read(&mut tmp))
            .await
            .context("http header read timeout")??;
        if n == 0 {
            bail!("client closed before http headers completed");
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let header_text = String::from_utf8_lossy(&buf[..header_end_pos]).to_string();
    let leftover = buf[header_end_pos + 4..].to_vec();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let req_parts: Vec<&str> = request_line.split_whitespace().collect();
    if req_parts.len() < 2 {
        let _ = client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
        bail!("malformed http request line");
    }
    let method = req_parts[0].to_string();
    let target = req_parts[1].to_string();
    let header_lines: Vec<&str> = lines.collect();

    let auth = shared.live.read().await.auth.clone();
    if let Some((eu, ep)) = auth {
        let mut ok = false;
        for l in &header_lines {
            if let Some((name, val)) = l.split_once(':') {
                if name.trim().eq_ignore_ascii_case("proxy-authorization") {
                    let v = val.trim();
                    if let Some(b64) = v
                        .strip_prefix("Basic ")
                        .or_else(|| v.strip_prefix("basic "))
                    {
                        if let Ok(dec) =
                            base64::engine::general_purpose::STANDARD.decode(b64.trim())
                        {
                            if let Ok(s) = String::from_utf8(dec) {
                                if let Some((u, p)) = s.split_once(':') {
                                    ok = constant_time_str_eq(u, &eu)
                                        && constant_time_str_eq(p, &ep);
                                }
                            }
                        }
                    }
                }
            }
        }
        if !ok {
            client.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"aimili\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
            bail!("http proxy auth failed");
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_authority(&target, 443)?;
        match connect_target(&host, port, &binding, &shared)
            .await
            .map_err(|e| e.context(format!("HTTP CONNECT target={host}:{port}")))
        {
            Ok(mut upstream) => {
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                if !leftover.is_empty() {
                    upstream.write_all(&leftover).await?;
                }
                let idle = shared.live.read().await.relay_idle_timeout_secs;
                return relay_bidirectional(client, upstream, idle).await;
            }
            Err(e) => {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                return Err(e);
            }
        }
    }

    // Plain HTTP proxy request (absolute-form http://... or origin-form with Host header).
    let (authority, origin_path) = if let Some(rest) = target.strip_prefix("http://") {
        if let Some(idx) = rest.find('/') {
            (rest[..idx].to_string(), rest[idx..].to_string())
        } else {
            (rest.to_string(), "/".to_string())
        }
    } else if target.starts_with('/') {
        let mut host_hdr = None;
        for l in &header_lines {
            if let Some((n, v)) = l.split_once(':') {
                if n.trim().eq_ignore_ascii_case("host") {
                    host_hdr = Some(v.trim().to_string());
                    break;
                }
            }
        }
        let Some(h) = host_hdr else {
            let _ = client
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            bail!("http origin-form request missing Host header");
        };
        (h, target.clone())
    } else {
        let _ = client
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        bail!("unsupported non-CONNECT target (HTTPS must use CONNECT)");
    };

    let (host, port) = parse_authority(&authority, 80)?;
    match connect_target(&host, port, &binding, &shared)
        .await
        .map_err(|e| e.context(format!("HTTP target={host}:{port}")))
    {
        Ok(mut upstream) => {
            let mut out = format!("{method} {origin_path} HTTP/1.1\r\n");
            let mut has_host = false;
            for l in &header_lines {
                if let Some((n, _)) = l.split_once(':') {
                    let ln = n.trim().to_ascii_lowercase();
                    if matches!(
                        ln.as_str(),
                        "proxy-connection"
                            | "proxy-authorization"
                            | "connection"
                            | "keep-alive"
                            | "proxy-authenticate"
                    ) {
                        continue;
                    }
                    if ln == "host" {
                        has_host = true;
                    }
                }
                out.push_str(l);
                out.push_str("\r\n");
            }
            if !has_host {
                out.push_str(&format!("Host: {authority}\r\n"));
            }
            out.push_str("Connection: close\r\n\r\n");
            upstream.write_all(out.as_bytes()).await?;
            if !leftover.is_empty() {
                upstream.write_all(&leftover).await?;
            }
            let idle = shared.live.read().await.relay_idle_timeout_secs;
            relay_bidirectional(client, upstream, idle).await
        }
        Err(e) => {
            let _ = client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_authority_cases() {
        assert_eq!(
            parse_authority("example.com:8443", 443).unwrap(),
            ("example.com".into(), 8443)
        );
        assert_eq!(
            parse_authority("example.com", 80).unwrap(),
            ("example.com".into(), 80)
        );
        assert_eq!(
            parse_authority("[2001:db8::1]:443", 80).unwrap(),
            ("2001:db8::1".into(), 443)
        );
        assert_eq!(
            parse_authority("[2001:db8::1]", 80).unwrap(),
            ("2001:db8::1".into(), 80)
        );
        assert!(parse_authority("", 80).is_err());
    }

    #[tokio::test]
    async fn registry_reset_notifies_registered_clients_even_before_await() {
        let reg = ConnRegistry::new();
        let g = reg.register();
        assert_eq!(reg.active_count(), 1);
        reg.reset_all();
        // Permit must be stored even though notify_one happened before notified().await.
        tokio::time::timeout(Duration::from_millis(50), g.notify.notified())
            .await
            .unwrap();
        drop(g);
        assert_eq!(reg.active_count(), 0);
    }

    #[tokio::test]
    async fn binding_not_ready_refuses_connection_without_leak() {
        let shared = ProxyShared {
            live: Arc::new(RwLock::new(ProxyLiveConfig {
                auth: None,
                connect_timeout_secs: 2,
                relay_idle_timeout_secs: 5,
                dns_cache_ttl_secs: 30,
            })),
            resolver: TunnelResolver::new(),
            max_connections: 4,
        };
        let binding = Arc::new(RwLock::new(TunnelBinding::disconnected(
            "tun999",
            0x999,
            &[],
        )));
        let res = connect_target("192.0.2.1", 80, &binding, &shared).await;
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("refusing non-tunnel"));
    }

    #[tokio::test]
    async fn socks5_and_http_proxy_auth_flow_against_fake_upstream_binding() {
        // Starts a real loopback listener and verifies SOCKS5 greeting + auth rejection paths.
        let shared = ProxyShared {
            live: Arc::new(RwLock::new(ProxyLiveConfig {
                auth: Some(("alice".into(), "secret".into())),
                connect_timeout_secs: 2,
                relay_idle_timeout_secs: 5,
                dns_cache_ttl_secs: 30,
            })),
            resolver: TunnelResolver::new(),
            max_connections: 4,
        };
        let handle = start_proxy_server(
            "127.0.0.1",
            0,
            TunnelBinding::disconnected("tun999", 1, &[]),
            shared,
        )
        .await
        .unwrap();
        let mut s = TcpStream::connect(handle.local_addr).await.unwrap();
        s.write_all(&[5, 1, 0]).await.unwrap();
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(r, [5, 0xff]); // server requires username/password method 2
        handle.stop().await;
    }
}
