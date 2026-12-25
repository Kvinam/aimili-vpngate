use anyhow::{anyhow, bail, Context, Result};
use rand::Rng;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::RwLock;
use tokio::task::JoinSet;
use tokio::time::timeout;

pub fn encode_qname(domain: &str) -> Result<Vec<u8>> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        bail!("empty domain name");
    }
    let mut out = Vec::with_capacity(trimmed.len() + 2);
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid DNS label in {domain}");
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    if out.len() > 255 {
        bail!("DNS name too long");
    }
    Ok(out)
}

pub fn build_query(id: u16, domain: &str, qtype: u16) -> Result<Vec<u8>> {
    let qname = encode_qname(domain)?;
    let mut out = Vec::with_capacity(12 + qname.len() + 4);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&qname);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(out)
}

fn skip_name(buf: &[u8], mut pos: usize) -> Result<usize> {
    let mut steps = 0;
    loop {
        let b = *buf.get(pos).ok_or_else(|| anyhow!("truncated DNS name"))?;
        steps += 1;
        if steps > 128 {
            bail!("DNS name label chain too long");
        }
        if b == 0 {
            return Ok(pos + 1);
        }
        if b & 0xC0 == 0xC0 {
            if buf.get(pos + 1).is_none() {
                bail!("truncated DNS pointer");
            }
            return Ok(pos + 2);
        }
        if b & 0xC0 != 0 {
            bail!("unsupported DNS label tag");
        }
        pos = pos
            .checked_add(1 + b as usize)
            .ok_or_else(|| anyhow!("position overflow"))?;
    }
}

pub struct ParsedDnsResponse {
    pub addresses: Vec<IpAddr>,
    pub rcode: u16,
    pub min_ttl: u32,
    pub truncated: bool,
}

pub fn parse_response(buf: &[u8], expected_id: u16, qtype: u16) -> Result<ParsedDnsResponse> {
    if buf.len() < 12 {
        bail!("DNS response shorter than header");
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    if id != expected_id {
        bail!("DNS transaction id mismatch");
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 == 0 {
        bail!("DNS packet is not a response");
    }
    let truncated = flags & 0x0200 != 0;
    let rcode = flags & 0x000F;
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_name(buf, pos)?;
        pos = pos.checked_add(4).ok_or_else(|| anyhow!("overflow"))?;
        if pos > buf.len() {
            bail!("truncated DNS question");
        }
    }
    let mut addresses = Vec::new();
    let mut min_ttl = u32::MAX;
    for _ in 0..ancount {
        pos = skip_name(buf, pos)?;
        if pos + 10 > buf.len() {
            bail!("truncated DNS RR header");
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let _class = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
        let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            bail!("truncated DNS RDATA");
        }
        if rtype == qtype {
            if rtype == 1 && rdlen == 4 {
                addresses.push(IpAddr::V4(Ipv4Addr::new(
                    buf[pos],
                    buf[pos + 1],
                    buf[pos + 2],
                    buf[pos + 3],
                )));
                min_ttl = min_ttl.min(ttl);
            } else if rtype == 28 && rdlen == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[pos..pos + 16]);
                addresses.push(IpAddr::V6(Ipv6Addr::from(octets)));
                min_ttl = min_ttl.min(ttl);
            }
        }
        pos += rdlen;
    }
    if !addresses.is_empty() && min_ttl == u32::MAX {
        min_ttl = 60;
    }
    if !addresses.is_empty() && min_ttl == 0 {
        min_ttl = 5;
    }
    if rcode != 0 && addresses.is_empty() {
        return Ok(ParsedDnsResponse {
            addresses: Vec::new(),
            rcode,
            min_ttl: 0,
            truncated,
        });
    }
    Ok(ParsedDnsResponse {
        addresses,
        rcode,
        min_ttl: if min_ttl == u32::MAX { 60 } else { min_ttl },
        truncated,
    })
}

pub fn embed_ipv4_in_nat64_prefix(
    prefix_base: Ipv6Addr,
    prefix_len: u8,
    ip: Ipv4Addr,
) -> Result<Ipv6Addr> {
    let valid_len = matches!(prefix_len, 32 | 40 | 48 | 56 | 64 | 96);
    if !valid_len {
        bail!("unsupported NAT64 prefix length /{prefix_len} (RFC 6052)");
    }
    let p = u128::from(prefix_base);
    let mask = (!0u128) << (128 - prefix_len);
    if p & !mask != 0 {
        bail!("NAT64 prefix base has host bits set for /{prefix_len}");
    }
    let v = u32::from(ip) as u128;
    // RFC 6052: for prefix lengths other than /96, a reserved 'u' octet occupies bits 64..72.
    let combined = if prefix_len == 96 {
        (p & mask) | v
    } else {
        // RFC 6052 Figure 1: IPv4 bits above 'u' octet go in positions plen..63,
        // remaining low bits go after the zero 'u' octet starting at position 72.
        let low_bits = prefix_len as u32 - 32; // 0, 8, 16, 24, or 32
        let high_part = v >> low_bits;
        let low_mask = (1u128 << low_bits) - 1;
        let low_part = v & low_mask;
        let high_shift = 64u32; // positions plen..63 have least significant bit at LSB position 64
        let low_shift = 88 - prefix_len as u32; // positions 72..(72+low_bits) map to LSB (56-low_bits)..55
        (p & mask) | (high_part << high_shift) | (low_part << low_shift)
    };
    Ok(Ipv6Addr::from(combined))
}

pub fn parse_cidr_ipv6(text: &str) -> Result<(Ipv6Addr, u8)> {
    let (addr_s, len_s) = text
        .trim()
        .split_once('/')
        .ok_or_else(|| anyhow!("CIDR must contain /"))?;
    let addr: Ipv6Addr = addr_s.parse().context("invalid IPv6 in CIDR")?;
    let len: u8 = len_s.parse().context("invalid prefix length in CIDR")?;
    if len > 128 {
        bail!("prefix length > 128");
    }
    Ok((addr, len))
}

/// RFC 7050 verification: AAAA answer for ipv4only.arpa embeds 192.0.0.170 or .171 in its low 32 bits.
pub fn synth_prefix_base_from_tail(v6: Ipv6Addr) -> Option<Ipv6Addr> {
    let v = u128::from(v6);
    let tail = (v & 0xffff_ffff) as u32;
    if tail == 0xc000_00aa || tail == 0xc000_00ab {
        Some(Ipv6Addr::from(v & !0xffff_ffffu128))
    } else {
        None
    }
}
fn set_mark_and_device(sock: &Socket, mark: u32, device: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    unsafe {
        use std::os::unix::io::AsRawFd;
        let fd = sock.as_raw_fd();
        if mark != 0 {
            let m: libc::c_int = mark as libc::c_int;
            let rc = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &m as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            if rc != 0 {
                bail!(
                    "setsockopt(SO_MARK={mark}) failed: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
        if !device.is_empty() {
            let bytes = device.as_bytes();
            if bytes.len() >= libc::IFNAMSIZ {
                bail!("interface name too long: {device}");
            }
            let rc = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                bytes.as_ptr() as *const libc::c_void,
                bytes.len() as libc::socklen_t,
            );
            if rc != 0 {
                bail!(
                    "setsockopt(SO_BINDTODEVICE={device}) failed: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
    }
    let _ = (mark, device);
    Ok(())
}

pub fn make_udp_socket(v6: bool, mark: u32, device: &str) -> Result<UdpSocket> {
    let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock =
        Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).context("create udp socket")?;
    sock.set_nonblocking(true)?;
    set_mark_and_device(&sock, mark, device)?;
    let bind_addr: SocketAddr = if v6 {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    sock.bind(&socket2::SockAddr::from(bind_addr))
        .context("bind udp socket")?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock).context("convert udp socket to tokio")
}

pub async fn connect_tcp_via(
    ip: IpAddr,
    port: u16,
    mark: u32,
    device: &str,
    dur: Duration,
) -> Result<TcpStream> {
    let domain = if ip.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock =
        Socket::new(domain, Type::STREAM, Some(Protocol::TCP)).context("create tcp socket")?;
    sock.set_nonblocking(true)?;
    set_mark_and_device(&sock, mark, device)?;
    let addr: SocketAddr = SocketAddr::new(ip, port);
    match sock.connect(&socket2::SockAddr::from(addr)) {
        Ok(()) => {
            let std_stream: std::net::TcpStream = sock.into();
            let s = TcpStream::from_std(std_stream)?;
            let _ = s.set_nodelay(true);
            Ok(s)
        }
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.raw_os_error() == Some(115) => {
            let std_stream: std::net::TcpStream = sock.into();
            let s = TcpStream::from_std(std_stream)?;
            timeout(dur, s.writable())
                .await
                .context("tcp connect timeout")??;
            if let Some(so_err) = s.take_error()? {
                bail!("tcp connect {ip}:{port} failed: {so_err}");
            }
            let _ = s.set_nodelay(true);
            Ok(s)
        }
        Err(e) => Err(anyhow!("tcp connect start {ip}:{port} failed: {e}")),
    }
}

async fn udp_query(
    server: IpAddr,
    query: &[u8],
    dur: Duration,
    mark: u32,
    device: &str,
) -> Result<Vec<u8>> {
    let v6 = server.is_ipv6();
    let sock = make_udp_socket(v6, mark, device)?;
    let dst = SocketAddr::new(server, 53);
    timeout(dur, sock.send_to(query, dst))
        .await
        .context("dns udp send timeout")??;
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, from) = timeout(dur, sock.recv_from(&mut buf))
            .await
            .context("dns udp recv timeout")??;
        if from.ip() == server && n >= 12 {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

async fn tcp_query(
    server: IpAddr,
    query: &[u8],
    dur: Duration,
    mark: u32,
    device: &str,
) -> Result<Vec<u8>> {
    let stream = connect_tcp_via(server, 53, mark, device, dur).await?;
    let mut stream = stream;
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    timeout(dur, stream.write_all(&framed))
        .await
        .context("dns tcp write timeout")??;
    let mut len_buf = [0u8; 2];
    timeout(dur, stream.read_exact(&mut len_buf))
        .await
        .context("dns tcp len timeout")??;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 || len > 8192 {
        bail!("invalid DNS TCP response length {len}");
    }
    let mut buf = vec![0u8; len];
    timeout(dur, stream.read_exact(&mut buf))
        .await
        .context("dns tcp body timeout")??;
    Ok(buf)
}

async fn query_server(
    server: IpAddr,
    domain: &str,
    qtype: u16,
    dur: Duration,
    mark: u32,
    device: &str,
) -> Result<ParsedDnsResponse> {
    let id: u16 = rand::thread_rng().gen();
    let q = build_query(id, domain, qtype)?;
    let resp = udp_query(server, &q, dur, mark, device).await?;
    let parsed = parse_response(&resp, id, qtype)?;
    if parsed.truncated {
        let resp_tcp = tcp_query(server, &q, dur, mark, device).await?;
        return parse_response(&resp_tcp, id, qtype);
    }
    Ok(parsed)
}

async fn query_server_udp_only(
    server: IpAddr,
    domain: &str,
    qtype: u16,
    dur: Duration,
    mark: u32,
    device: &str,
) -> Result<ParsedDnsResponse> {
    let id: u16 = rand::thread_rng().gen();
    let q = build_query(id, domain, qtype)?;
    let resp = udp_query(server, &q, dur, mark, device).await?;
    parse_response(&resp, id, qtype)
}

async fn query_server_tcp_direct(
    server: IpAddr,
    domain: &str,
    qtype: u16,
    dur: Duration,
    mark: u32,
    device: &str,
) -> Result<ParsedDnsResponse> {
    let id: u16 = rand::thread_rng().gen();
    let q = build_query(id, domain, qtype)?;
    let resp = tcp_query(server, &q, dur, mark, device).await?;
    parse_response(&resp, id, qtype)
}

fn read_system_nameservers() -> Vec<Ipv6Addr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.starts_with('#') && !l.starts_with(';'))
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let key = it.next()?;
            let val = it.next()?;
            if key == "nameserver" {
                val.parse::<IpAddr>().ok()
            } else {
                None
            }
        })
        .filter_map(|ip| match ip {
            IpAddr::V6(v6) => Some(v6),
            _ => None,
        })
        .collect()
}

#[derive(Debug, Clone, Default)]
struct Dns64Cache {
    servers: Vec<Ipv6Addr>,
    prefixes: Vec<Ipv6Addr>, // /96 network bases
    refreshed_at: Option<Instant>,
}

#[derive(Clone)]
pub struct OuterNetwork {
    inner: Arc<OuterInner>,
}

struct OuterInner {
    pub ipv6_only: bool,
    manual_servers: Vec<Ipv6Addr>,
    manual_prefixes: Vec<(Ipv6Addr, u8)>,
    cache: RwLock<Dns64Cache>,
    refresh_lock: tokio::sync::Mutex<()>,
}
pub fn detect_ipv6_only_sync() -> bool {
    // Parse /proc/net/route without spawning a process: destination 00000000 and RTF_UP flag (0x0001).
    if let Ok(text) = std::fs::read_to_string("/proc/net/route") {
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 4 && cols[1].eq_ignore_ascii_case("00000000") {
                if let Ok(flags) = u32::from_str_radix(cols[3], 16) {
                    if flags & 0x0001 != 0 {
                        return false; // has an IPv4 default route
                    }
                }
            }
        }
        return true;
    }
    false
}

impl OuterNetwork {
    pub fn from_settings(cfg: &crate::config::NetworkSettings) -> Self {
        let ipv6_only = match cfg.mode.as_str() {
            "ipv6_only" => true,
            "dualstack" => false,
            _ => detect_ipv6_only_sync(),
        };
        let manual_servers = cfg
            .dns64_servers
            .iter()
            .filter_map(|s| s.trim().parse::<Ipv6Addr>().ok())
            .collect();
        let manual_prefixes = cfg
            .nat64_prefixes
            .iter()
            .filter_map(|s| parse_cidr_ipv6(s).ok())
            .collect();
        Self {
            inner: Arc::new(OuterInner {
                ipv6_only,
                manual_servers,
                manual_prefixes,
                cache: RwLock::new(Dns64Cache::default()),
                refresh_lock: tokio::sync::Mutex::new(()),
            }),
        }
    }

    pub fn is_ipv6_only(&self) -> bool {
        self.inner.ipv6_only
    }

    pub async fn info_json(&self) -> serde_json::Value {
        let c = self.inner.cache.read().await;
        serde_json::json!({
            "ipv6_only": self.inner.ipv6_only,
            "dns64_servers": c.servers.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            "nat64_prefixes": c.prefixes.iter().map(|p| format!("{p}/96")).collect::<Vec<_>>(),
            "manual_prefixes": self.inner.manual_prefixes.iter().map(|(p, l)| format!("{p}/{l}")).collect::<Vec<_>>(),
        })
    }

    pub async fn ensure_discovered(&self, force: bool) -> Result<()> {
        if !self.inner.manual_servers.is_empty() && !self.inner.manual_prefixes.is_empty() && !force
        {
            return Ok(());
        }
        {
            let c = self.inner.cache.read().await;
            let fresh = c
                .refreshed_at
                .map(|t| t.elapsed() < Duration::from_secs(600))
                .unwrap_or(false);
            if fresh && !c.servers.is_empty() && !force {
                return Ok(());
            }
            if fresh && !self.inner.ipv6_only && !force {
                return Ok(());
            }
        }
        let _guard = self.inner.refresh_lock.lock().await;
        self.refresh_dns64().await;
        Ok(())
    }

    async fn refresh_dns64(&self) {
        let candidates: Vec<Ipv6Addr> = if !self.inner.manual_servers.is_empty() {
            self.inner.manual_servers.clone()
        } else {
            let mut s = read_system_nameservers();
            if s.is_empty() {
                s = vec![
                    "2001:67c:2960::64".parse().unwrap(),
                    "2001:67c:2960::6464".parse().unwrap(),
                ];
            }
            s
        };
        let mut servers = Vec::new();
        let mut prefixes: Vec<Ipv6Addr> = Vec::new();
        if !self.inner.ipv6_only {
            // Even in dualstack mode, manual prefixes are kept; discovery is optional.
        }
        let mut set = JoinSet::new();
        for server in candidates {
            set.spawn(async move {
                let res = query_server(
                    IpAddr::V6(server),
                    "ipv4only.arpa",
                    28,
                    Duration::from_millis(1800),
                    0,
                    "",
                )
                .await;
                (server, res)
            });
        }
        while let Some(joined) = set.join_next().await {
            if let Ok((server, Ok(parsed))) = joined {
                let mut found_any = false;
                for addr in &parsed.addresses {
                    if let IpAddr::V6(v6) = addr {
                        if let Some(base) = synth_prefix_base_from_tail(*v6) {
                            found_any = true;
                            if !prefixes.contains(&base) {
                                prefixes.push(base);
                            }
                        }
                    }
                }
                if found_any {
                    servers.push(server);
                }
            }
        }
        let mut cache = self.inner.cache.write().await;
        cache.servers = servers;
        cache.prefixes = prefixes;
        cache.refreshed_at = Some(Instant::now());
    }

    pub async fn nat64_ipv6_for_ipv4(&self, ip: Ipv4Addr) -> Vec<Ipv6Addr> {
        let _ = self.ensure_discovered(false).await;
        let mut out = Vec::new();
        for (base, len) in &self.inner.manual_prefixes {
            if let Ok(v6) = embed_ipv4_in_nat64_prefix(*base, *len, ip) {
                if !out.contains(&v6) {
                    out.push(v6);
                }
            }
        }
        let prefixes = self.inner.cache.read().await.prefixes.clone();
        for base in prefixes {
            if let Ok(v6) = embed_ipv4_in_nat64_prefix(base, 96, ip) {
                if !out.contains(&v6) {
                    out.push(v6);
                }
            }
        }
        out
    }

    pub async fn outer_socket_addrs(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        let host = host.trim().trim_matches(['[', ']']);
        if let Ok(v6) = host.parse::<Ipv6Addr>() {
            return Ok(vec![SocketAddr::new(IpAddr::V6(v6), port)]);
        }
        if let Ok(v4) = host.parse::<Ipv4Addr>() {
            if !self.inner.ipv6_only {
                return Ok(vec![SocketAddr::new(IpAddr::V4(v4), port)]);
            }
            let v6s = self.nat64_ipv6_for_ipv4(v4).await;
            if v6s.is_empty() {
                bail!("no NAT64 prefix discovered for IPv4 literal {v4} (check DNS64 servers)");
            }
            return Ok(v6s
                .into_iter()
                .map(|v6| SocketAddr::new(IpAddr::V6(v6), port))
                .collect());
        }
        if !self.inner.ipv6_only {
            let mut out: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
                .await
                .with_context(|| format!("system lookup {host} failed"))?
                .collect();
            out.sort();
            out.dedup();
            return Ok(out);
        }
        // IPv6-only: query verified DNS64 servers directly over IPv6 UDP, bypassing system rotate resolvers.
        self.ensure_discovered(false).await?;
        let mut servers = self.inner.cache.read().await.servers.clone();
        if servers.is_empty() {
            servers = read_system_nameservers();
        }
        if servers.is_empty() {
            bail!("no IPv6 DNS resolvers available for DNS64 lookup of {host}");
        }
        // Try AAAA first across DNS64 servers concurrently; first non-empty response wins.
        let mut set = JoinSet::new();
        for s in servers.iter().take(8).copied() {
            let host_owned = host.to_string();
            set.spawn(async move {
                (
                    s,
                    query_server(
                        IpAddr::V6(s),
                        &host_owned,
                        28,
                        Duration::from_millis(2500),
                        0,
                        "",
                    )
                    .await,
                )
            });
        }
        let mut v6s: Vec<Ipv6Addr> = Vec::new();
        while let Some(joined) = set.join_next().await {
            if let Ok((_s, Ok(parsed))) = joined {
                for ip in parsed.addresses {
                    if let IpAddr::V6(v6) = ip {
                        if !v6s.contains(&v6) {
                            v6s.push(v6);
                        }
                    }
                }
                if !v6s.is_empty() {
                    break;
                }
            }
        }
        while let Ok(Some(res)) =
            tokio::time::timeout(Duration::from_secs(3), set.join_next()).await
        {
            if let Ok((_s, Ok(parsed))) = res {
                for ip in parsed.addresses {
                    if let IpAddr::V6(v6) = ip {
                        if !v6s.contains(&v6) {
                            v6s.push(v6);
                        }
                    }
                }
            }
        }
        if !v6s.is_empty() {
            return Ok(v6s
                .into_iter()
                .map(|v6| SocketAddr::new(IpAddr::V6(v6), port))
                .collect());
        }
        // Fallback: query A records through DNS64 resolver and synthesize locally.
        let mut v4s: Vec<Ipv4Addr> = Vec::new();
        let mut aset = JoinSet::new();
        for s in servers.iter().take(4).copied() {
            set_spawn_a(&mut aset, s, host.to_string());
        }
        while let Some(joined) = aset.join_next().await {
            if let Ok(Ok(parsed)) = joined {
                for ip in parsed.addresses {
                    if let IpAddr::V4(v4) = ip {
                        if !v4s.contains(&v4) {
                            v4s.push(v4);
                        }
                    }
                }
                if !v4s.is_empty() {
                    break;
                }
            }
        }
        let mut out = Vec::new();
        for v4 in v4s {
            for v6 in self.nat64_ipv6_for_ipv4(v4).await {
                let sa = SocketAddr::new(IpAddr::V6(v6), port);
                if !out.contains(&sa) {
                    out.push(sa);
                }
            }
        }
        if out.is_empty() {
            bail!("DNS64 lookup for {host} returned no AAAA and no synthesizable A record");
        }
        Ok(out)
    }

    pub fn reqwest_client(
        &self,
        timeout_secs: u64,
        connect_timeout_secs: u64,
        upstream_proxy: &str,
    ) -> Result<reqwest::Client> {
        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .dns_resolver(Arc::new(Nat64Resolver { net: self.clone() }))
            .connect_timeout(Duration::from_secs(connect_timeout_secs.max(3)))
            .timeout(Duration::from_secs(timeout_secs.max(5)))
            .user_agent("Mozilla/5.0 aimili-rs/3.0");
        let proxy = upstream_proxy.trim();
        if !proxy.is_empty() {
            builder =
                builder.proxy(reqwest::Proxy::all(proxy).context("invalid upstream HTTP proxy")?);
        } else {
            builder = builder.no_proxy();
        }
        builder.build().context("build reqwest client")
    }
}

fn set_spawn_a(set: &mut JoinSet<Result<ParsedDnsResponse>>, server: Ipv6Addr, host: String) {
    set.spawn(async move {
        query_server(IpAddr::V6(server), &host, 1, Duration::from_secs(3), 0, "").await
    });
}

struct Nat64Resolver {
    net: OuterNetwork,
}

fn cap_nat64_resolver_addrs(addrs: Vec<SocketAddr>, max: usize) -> Vec<SocketAddr> {
    addrs
        .into_iter()
        .take(max)
        .map(|a| SocketAddr::new(a.ip(), 0))
        .collect()
}

impl Resolve for Nat64Resolver {
    fn resolve(&self, name: Name) -> Resolving {
        let net = self.net.clone();
        let fut = async move {
            let host = name.as_str().to_string();
            match net.outer_socket_addrs(&host, 0).await {
                Ok(addrs) => {
                    // hyper-util divides connect_timeout by address count; outer_socket_addrs can return
                    // 30-40 IPv6 addresses across many DNS64 prefixes, shrinking per-address timeout to ~200ms.
                    // Cap to the first 8 (from fastest answering DNS64) so each address keeps a usable timeout.
                    let mapped: Vec<SocketAddr> = cap_nat64_resolver_addrs(addrs, 8);
                    if mapped.is_empty() {
                        Err(Box::new(std::io::Error::other(format!(
                            "empty resolution for {host}"
                        )))
                            as Box<dyn std::error::Error + Send + Sync>)
                    } else {
                        Ok(Box::new(mapped.into_iter()) as Addrs)
                    }
                }
                Err(e) => Err(Box::new(std::io::Error::other(e.to_string()))
                    as Box<dyn std::error::Error + Send + Sync>),
            }
        };
        Box::pin(fut) as Resolving
    }
}

#[derive(Clone)]
struct DnsCacheEntry {
    ips: Vec<Ipv4Addr>,
    err: String,
    expires_at: Instant,
}

type DnsCacheMap = HashMap<(String, String), DnsCacheEntry>;

/// Build a deduplicated tunnel DNS race list interleaving pushed servers with public fallback resolvers.
/// Prevents many broken pushed DNS entries from crowding public fallbacks out of the queried subset.
/// Loopback (127.x) and unspecified (0.0.0.0) pushed entries are skipped since inside a tunnel they point to self.
pub fn build_tunnel_dns_race_list(servers: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    let public: Vec<Ipv4Addr> = [
        "8.8.8.8",
        "1.1.1.1",
        "9.9.9.9",
        "8.8.4.4",
        "1.0.0.1",
        "149.112.112.112",
    ]
    .iter()
    .map(|s| s.parse::<Ipv4Addr>().unwrap())
    .collect();
    let mut pushed: Vec<Ipv4Addr> = Vec::new();
    for s in servers.iter().copied() {
        if s.is_loopback() || s.is_unspecified() || pushed.contains(&s) {
            continue;
        }
        pushed.push(s);
    }
    let mut out: Vec<Ipv4Addr> = Vec::new();
    let push_unique = |out: &mut Vec<Ipv4Addr>, v: Ipv4Addr| {
        if !out.contains(&v) {
            out.push(v);
        }
    };
    for i in 0..3 {
        if let Some(&p) = pushed.get(i) {
            push_unique(&mut out, p);
        }
        if let Some(&pub_ip) = public.get(i) {
            push_unique(&mut out, pub_ip);
        }
    }
    for p in pushed.iter().skip(3).copied() {
        push_unique(&mut out, p);
    }
    for p in public.iter().skip(3).copied() {
        push_unique(&mut out, p);
    }
    out
}

#[derive(Clone, Default)]
pub struct TunnelResolver {
    /// cache key -> (ips, expiry instant)
    cache: Arc<Mutex<DnsCacheMap>>,
}

pub fn classify_tunnel_dns_failure(
    host: &str,
    saw_response: bool,
    saw_nxdomain: bool,
    last_err: &str,
) -> String {
    if saw_nxdomain {
        format!("隧道 DNS 返回 NXDOMAIN（域名 {host} 不存在或被该 DNS 拒绝）")
    } else if saw_response {
        format!("域名 {host} 在隧道 DNS 中无 IPv4 A 记录（可能是纯 IPv6 域名）")
    } else {
        format!("TIMEOUT:隧道内 DNS 全部无响应（多个 DNS 的 UDP/TCP 并发查询均失败: {last_err}）")
    }
}

impl TunnelResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn resolve_ipv4(
        &self,
        host: &str,
        device: &str,
        mark: u32,
        servers: &[Ipv4Addr],
        default_ttl_secs: u64,
    ) -> Result<Vec<Ipv4Addr>> {
        let clean = host.trim().trim_end_matches('.').to_string();
        if let Ok(v4) = clean.parse::<Ipv4Addr>() {
            return Ok(vec![v4]);
        }
        if clean.parse::<Ipv6Addr>().is_ok() {
            bail!("IPv6 literal {clean} rejected on IPv4-only tunnel {device} (no egress leak allowed)");
        }
        let key = (device.to_string(), clean.clone());
        if let Some(entry) = self.cache.lock().unwrap().get(&key).cloned() {
            if entry.expires_at > Instant::now() {
                if entry.ips.is_empty() {
                    bail!("{}", entry.err);
                }
                return Ok(entry.ips);
            }
        }
        let budget = Duration::from_secs(6);
        let res = timeout(budget, self.query_tunnel_a(&clean, device, mark, servers)).await;
        match res {
            Ok(Ok((ips, ttl))) => {
                let cache_ttl = (ttl.min(default_ttl_secs as u32)).max(5) as u64;
                self.cache.lock().unwrap().insert(
                    key,
                    DnsCacheEntry {
                        ips: ips.clone(),
                        err: String::new(),
                        expires_at: Instant::now() + Duration::from_secs(cache_ttl),
                    },
                );
                Ok(ips)
            }
            Ok(Err(raw_reason)) => {
                let (neg_ttl, clean_reason) = if let Some(msg) = raw_reason.strip_prefix("TIMEOUT:")
                {
                    (15u64, msg.to_string())
                } else {
                    (30u64, raw_reason)
                };
                self.cache.lock().unwrap().insert(
                    key,
                    DnsCacheEntry {
                        ips: Vec::new(),
                        err: clean_reason.clone(),
                        expires_at: Instant::now() + Duration::from_secs(neg_ttl),
                    },
                );
                bail!("{}", clean_reason)
            }
            Err(_) => {
                let reason = format!(
                    "隧道内 DNS 查询整体超时（{}，已并发尝试多个 DNS 的 UDP/TCP）",
                    clean
                );
                self.cache.lock().unwrap().insert(
                    key,
                    DnsCacheEntry {
                        ips: Vec::new(),
                        err: reason.clone(),
                        expires_at: Instant::now() + Duration::from_secs(10),
                    },
                );
                bail!("{}", reason)
            }
        }
    }

    async fn query_tunnel_a(
        &self,
        host: &str,
        device: &str,
        mark: u32,
        servers: &[Ipv4Addr],
    ) -> std::result::Result<(Vec<Ipv4Addr>, u32), String> {
        let list = build_tunnel_dns_race_list(servers);
        if list.is_empty() {
            return Err("TIMEOUT:未配置任何隧道 DNS 服务器".to_string());
        }
        let mut set = JoinSet::new();
        for server in list.into_iter().take(6) {
            let h1 = host.to_string();
            let dev1 = device.to_string();
            set.spawn(async move {
                (
                    server,
                    query_server_udp_only(
                        IpAddr::V4(server),
                        &h1,
                        1,
                        Duration::from_millis(3500),
                        mark,
                        &dev1,
                    )
                    .await,
                )
            });
            let h2 = host.to_string();
            let dev2 = device.to_string();
            set.spawn(async move {
                (
                    server,
                    query_server_tcp_direct(
                        IpAddr::V4(server),
                        &h2,
                        1,
                        Duration::from_millis(3500),
                        mark,
                        &dev2,
                    )
                    .await,
                )
            });
        }
        let mut saw_response = false;
        let mut saw_nxdomain = false;
        let mut last_net_err = String::new();
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok((_server, Ok(parsed))) => {
                    saw_response = true;
                    if parsed.rcode == 3 {
                        saw_nxdomain = true;
                    }
                    let ips: Vec<Ipv4Addr> = parsed
                        .addresses
                        .into_iter()
                        .filter_map(|i| match i {
                            IpAddr::V4(v4) => Some(v4),
                            _ => None,
                        })
                        .collect();
                    if !ips.is_empty() {
                        set.abort_all();
                        return Ok((ips, parsed.min_ttl));
                    }
                }
                Ok((_server, Err(e))) => {
                    last_net_err = e.to_string();
                }
                Err(_) => {}
            }
        }
        Err(classify_tunnel_dns_failure(
            host,
            saw_response,
            saw_nxdomain,
            &last_net_err,
        ))
    }

    pub fn purge_device(&self, device: &str) {
        let mut c = self.cache.lock().unwrap();
        c.retain(|(dev, _), _| dev != device);
    }

    pub fn len(&self) -> usize {
        self.cache.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn tunnel_dns_failure_classification_distinguishes_nxdomain_empty_and_timeout() {
        assert!(classify_tunnel_dns_failure("x.test", true, true, "").contains("NXDOMAIN"));
        let empty_err = classify_tunnel_dns_failure("ipv6.google.com", true, false, "");
        assert!(empty_err.contains("无 IPv4 A 记录") && !empty_err.starts_with("TIMEOUT:"));
        assert!(
            classify_tunnel_dns_failure("x.test", false, false, "timeout").starts_with("TIMEOUT:")
        );
    }
    use super::*;

    #[test]
    fn rfc6052_table1_vectors() {
        let v4: Ipv4Addr = "192.0.2.33".parse().unwrap();
        let cases = [
            ("2001:db8::/32", "2001:db8:c000:221::"),
            ("2001:db8:100::/40", "2001:db8:1c0:2:21::"),
            ("2001:db8:122::/48", "2001:db8:122:c000:2:2100::"),
            ("2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"),
            ("2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100::"),
            ("2001:db8:122:344::/96", "2001:db8:122:344::c000:221"),
            ("64:ff9b::/96", "64:ff9b::c000:221"),
        ];
        for (cidr, expected) in cases {
            let (base, len) = parse_cidr_ipv6(cidr).unwrap();
            let got = embed_ipv4_in_nat64_prefix(base, len, v4).unwrap();
            assert_eq!(
                got,
                expected.parse::<Ipv6Addr>().unwrap(),
                "failed case {cidr}"
            );
        }
    }

    #[test]
    fn dns_query_and_compressed_response_parse() {
        let q = build_query(0x1234, "example.com", 1).unwrap();
        assert_eq!(q[0], 0x12);
        assert_eq!(u16::from_be_bytes([q[4], q[5]]), 1);
        // Build response: header + original question + two compressed A answers (192.0.2.1, 192.0.2.2)
        let mut r = Vec::new();
        r.extend_from_slice(&0x1234u16.to_be_bytes());
        r.extend_from_slice(&0x8180u16.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&2u16.to_be_bytes());
        r.extend_from_slice(&0u16.to_be_bytes());
        r.extend_from_slice(&0u16.to_be_bytes());
        r.extend_from_slice(&q[12..]);
        for last in [1u8, 2u8] {
            r.extend_from_slice(&[0xc0, 0x0c]);
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&120u32.to_be_bytes());
            r.extend_from_slice(&4u16.to_be_bytes());
            r.extend_from_slice(&[192, 0, 2, last]);
        }
        let parsed = parse_response(&r, 0x1234, 1).unwrap();
        assert_eq!(
            parsed.addresses,
            vec![
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "192.0.2.2".parse::<IpAddr>().unwrap()
            ]
        );
        assert_eq!(parsed.min_ttl, 120);
        assert!(!parsed.truncated);
        assert!(parse_response(&r, 0x9999, 1).is_err());
    }

    #[test]
    fn synth_prefix_from_tail_accepts_only_well_known_tail() {
        let v6: Ipv6Addr = "2001:67c:2960:6464::c000:aa".parse().unwrap();
        assert_eq!(
            synth_prefix_base_from_tail(v6),
            Some("2001:67c:2960:6464::".parse().unwrap())
        );
        let wrong: Ipv6Addr = "2001:67c:2960:6464::1".parse().unwrap();
        assert_eq!(synth_prefix_base_from_tail(wrong), None);
    }

    #[tokio::test]
    async fn outer_ipv4_literal_synthesizes_with_manual_prefix_without_dns() {
        let cfg = crate::config::NetworkSettings {
            mode: "ipv6_only".to_string(),
            nat64_prefixes: vec!["2001:67c:2960:6464::/96".to_string()],
            ..Default::default()
        };
        let net = OuterNetwork::from_settings(&cfg);
        let addrs = net.outer_socket_addrs("192.0.2.33", 1194).await.unwrap();
        assert_eq!(
            addrs[0],
            "[2001:67c:2960:6464::c000:221]:1194"
                .parse::<SocketAddr>()
                .unwrap()
        );
    }

    #[test]
    fn ipv4_default_route_parse_logic_smoke() {
        // On non-Linux CI without /proc/net/route it returns false safely; on Linux verify it is deterministic.
        let a = detect_ipv6_only_sync();
        let b = detect_ipv6_only_sync();
        assert_eq!(a, b);
    }
}

#[cfg(test)]
mod dns_race_tests {
    #[test]
    fn nat64_resolver_addr_cap_keeps_bounded_count_and_zero_port() {
        let addrs: Vec<std::net::SocketAddr> = (1..=40u16)
            .map(|i| {
                std::net::SocketAddr::new(
                    std::net::IpAddr::V6(format!("2001:db8::{i}").parse().unwrap()),
                    443,
                )
            })
            .collect();
        let capped = super::cap_nat64_resolver_addrs(addrs, 8);
        assert_eq!(capped.len(), 8);
        assert!(capped.iter().all(|a| a.port() == 0));
    }

    use super::build_tunnel_dns_race_list;
    use std::net::Ipv4Addr;

    #[test]
    fn public_fallbacks_not_crowded_out_by_many_pushed_servers() {
        let pushed: Vec<Ipv4Addr> = [
            "192.168.1.1",
            "10.0.0.2",
            "172.16.0.1",
            "10.1.1.1",
            "10.2.2.2",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
        let list = build_tunnel_dns_race_list(&pushed);
        let queried: Vec<Ipv4Addr> = list.into_iter().take(6).collect();
        assert!(queried.contains(&"8.8.8.8".parse().unwrap()));
        assert!(queried.contains(&"1.1.1.1".parse().unwrap()));
        assert!(queried.contains(&pushed[0]));
        assert!(queried.contains(&pushed[1]));
    }

    #[test]
    fn loopback_and_duplicates_filtered_from_pushed() {
        let pushed: Vec<Ipv4Addr> = ["127.0.0.1", "0.0.0.0", "10.8.0.1", "10.8.0.1"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let list = build_tunnel_dns_race_list(&pushed);
        assert!(!list.contains(&"127.0.0.1".parse().unwrap()));
        assert!(!list.contains(&"0.0.0.0".parse().unwrap()));
        assert_eq!(
            list.iter()
                .filter(|&&ip| ip == "10.8.0.1".parse::<Ipv4Addr>().unwrap())
                .count(),
            1
        );
        assert_eq!(list.first().copied(), Some("10.8.0.1".parse().unwrap()));
    }
}
