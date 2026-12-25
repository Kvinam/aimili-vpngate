use anyhow::{anyhow, bail, Context, Result};
use std::collections::{BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, watch};
use tokio::time::{interval, timeout};

pub const OWNER_ENV: &str = "AIMILI_RS_OWNER";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvpnMeta {
    pub remote_host: String,
    pub remote_port: u16,
    pub proto: String,
}

pub fn is_comment_or_empty(line: &str) -> bool {
    let s = line.trim();
    s.is_empty() || s.starts_with('#') || s.starts_with(';')
}

fn directive_key(line: &str) -> Option<String> {
    let s = line.trim();
    if is_comment_or_empty(s) || s.starts_with('<') {
        return None;
    }
    let first = s.split_whitespace().next()?;
    Some(first.trim_start_matches('-').to_ascii_lowercase())
}

pub fn parse_openvpn_meta(config: &str, fallback_ip: &str) -> OvpnMeta {
    let mut meta = OvpnMeta {
        remote_host: fallback_ip.to_string(),
        remote_port: 0,
        proto: "udp".to_string(),
    };
    for line in config.lines() {
        if let Some(key) = directive_key(line) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if key == "proto" && parts.len() >= 2 {
                meta.proto = parts[1].to_ascii_lowercase();
            } else if key == "remote" && parts.len() >= 3 {
                meta.remote_host = parts[1].to_string();
                meta.remote_port = parts[2].parse::<u16>().unwrap_or(0);
                if parts.len() >= 4 {
                    meta.proto = parts[3].to_ascii_lowercase();
                }
            }
        }
    }
    if meta.remote_port == 0 {
        meta.remote_port = if meta.proto.contains("tcp") {
            443
        } else {
            1194
        };
    }
    meta
}

pub fn parse_remote_pairs(config: &str, fallback_ip: &str) -> Vec<(String, u16)> {
    let meta = parse_openvpn_meta(config, fallback_ip);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in config.lines() {
        if directive_key(line).as_deref() != Some("remote") {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            let port = parts
                .get(2)
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(meta.remote_port);
            let key = (parts[1].to_string(), port);
            if seen.insert(key.clone()) {
                out.push(key);
            }
        }
    }
    if out.is_empty() && !meta.remote_host.is_empty() {
        out.push((meta.remote_host, meta.remote_port));
    }
    out
}

pub fn map_proto_for_transport(original_proto: &str, ipv6_only: bool) -> &'static str {
    let p = original_proto.to_ascii_lowercase();
    if p.contains("tcp") {
        if ipv6_only {
            "tcp6-client"
        } else {
            "tcp-client"
        }
    } else {
        if ipv6_only {
            "udp6"
        } else {
            "udp"
        }
    }
}

/// Rewrite a VPNGate .ovpn file for our own tun device and pre-resolved outer transport IPs.
/// Preserves inline cert/key blocks and certificate verification options.
pub fn adapt_openvpn_config(
    config: &str,
    dev: &str,
    mapped_proto: &str,
    remotes: &[(IpAddr, u16)],
) -> String {
    let drop_keys = [
        "client",
        "dev",
        "dev-type",
        "dev-node",
        "proto",
        "remote",
        "remote-random",
        "port",
        "local",
        "auth-user-pass",
        "daemon",
        "writepid",
        "pid-file",
        "log",
        "log-append",
        "management",
        "route",
        "route-gateway",
        "route-metric",
        "route-delay",
        "route-nopull",
        "route-noexec",
        "redirect-gateway",
        "redirect-private",
        "pull-filter",
        "dhcp-option",
        "dhcp-renew",
        "dhcp-release",
        "dns",
        "up",
        "down",
        "route-up",
        "route-pre-down",
        "iproute",
        "script-security",
    ];
    let mut body = Vec::new();
    let mut in_block = false;
    for line in config.lines() {
        let t = line.trim();
        if in_block {
            body.push(line.to_string());
            if t.starts_with("</") && t.ends_with('>') {
                in_block = false;
            }
            continue;
        }
        if t.starts_with('<') {
            body.push(line.to_string());
            if !t.starts_with("</") && t.ends_with('>') {
                in_block = true;
            }
            continue;
        }
        if let Some(k) = directive_key(line) {
            if drop_keys.contains(&k.as_str()) {
                continue;
            }
        }
        body.push(line.to_string());
    }
    let mut out = Vec::new();
    out.push("client".to_string());
    out.push(format!("dev {dev}"));
    out.push("dev-type tun".to_string());
    out.push(format!("proto {mapped_proto}"));
    for (ip, port) in remotes {
        out.push(format!("remote {ip} {port}"));
    }
    out.push("nobind".to_string());
    out.extend(body);
    out.join("\n") + "\n"
}

pub fn build_auth_file_text(username: &str, password: &str) -> String {
    format!("{username}\n{password}\n")
}

#[derive(Debug, Clone)]
pub struct LaunchSpec {
    pub config_file: PathBuf,
    pub dev: String,
    pub auth_file: PathBuf,
    pub pid_file: PathBuf,
    pub proto: String,
    pub connect_timeout_secs: u64,
    pub persistent: bool,
    pub owner_id: String,
    pub scope_marker: String, // e.g. AIMILI_RS_SCOPE = main / slot:0 / probe:...
}

pub fn build_openvpn_args(
    spec: &LaunchSpec,
    version_minor: (u32, u32),
    capath_exists: bool,
) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "--config".into(),
        spec.config_file.to_string_lossy().into_owned(),
        "--dev".into(),
        spec.dev.clone(),
        "--dev-type".into(),
        "tun".into(),
        "--proto".into(),
        spec.proto.clone(),
        "--pull-filter".into(),
        "ignore".into(),
        "route-ipv6".into(),
        "--pull-filter".into(),
        "ignore".into(),
        "ifconfig-ipv6".into(),
        "--pull-filter".into(),
        "ignore".into(),
        "redirect-gateway".into(),
        "--pull-filter".into(),
        "ignore".into(),
        "redirect-gateway-ipv6".into(),
        "--pull-filter".into(),
        "ignore".into(),
        "dhcp-option".into(),
        "--route-nopull".into(),
        "--connect-retry".into(),
        "5".into(),
        "--connect-timeout".into(),
        spec.connect_timeout_secs.max(5).to_string(),
        "--auth-user-pass".into(),
        spec.auth_file.to_string_lossy().into_owned(),
        "--auth-nocache".into(),
        "--remote-cert-tls".into(),
        "server".into(),
    ];
    if spec.persistent {
        a.extend(["--connect-retry-max".into(), "infinite".into()]);
    } else {
        a.extend(["--connect-retry-max".into(), "1".into()]);
    }
    if version_minor >= (2, 5) {
        a.extend([
            "--data-ciphers".into(),
            "AES-128-CBC:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305".into(),
        ]);
    } else {
        a.extend([
            "--ncp-ciphers".into(),
            "AES-128-CBC:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305".into(),
        ]);
    }
    if capath_exists {
        a.extend(["--capath".into(), "/etc/ssl/certs".into()]);
    }
    a.extend([
        "--writepid".into(),
        spec.pid_file.to_string_lossy().into_owned(),
    ]);
    a.extend(["--setenv".into(), OWNER_ENV.into(), spec.owner_id.clone()]);
    a.extend([
        "--setenv".into(),
        "AIMILI_RS_SCOPE".into(),
        spec.scope_marker.clone(),
    ]);
    a.extend(["--verb".into(), "3".into()]);
    a
}

pub fn parse_pushed_dns_ipv4(log_lines: &[String]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for line in log_lines {
        let norm = line.replace(',', " ");
        let words: Vec<&str> = norm.split_whitespace().collect();
        for w in words.windows(3) {
            if w[0].eq_ignore_ascii_case("dhcp-option") && w[1].eq_ignore_ascii_case("DNS") {
                let clean_ip = w[2].trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
                if let Ok(ip) = clean_ip.parse::<Ipv4Addr>() {
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
        }
    }
    out
}

pub async fn detect_openvpn_version(binary: &str) -> (u32, u32) {
    let fut = Command::new(binary)
        .arg("--version")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output();
    if let Ok(Ok(out)) = timeout(Duration::from_secs(5), fut).await {
        let s = String::from_utf8_lossy(&out.stdout);
        for token in s.split_whitespace() {
            if token
                .chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
                && token.contains('.')
            {
                let nums: Vec<u32> = token
                    .split('.')
                    .filter_map(|x| x.parse::<u32>().ok())
                    .collect();
                if nums.len() >= 2 {
                    return (nums[0], nums[1]);
                }
            }
        }
    }
    (2, 5)
}

#[derive(Debug, Clone, Default)]
pub struct OvpnStatus {
    pub ready: bool,
    pub exited: Option<i32>,
    pub fatal: Option<String>,
}

pub struct OpenVpnProcess {
    pub pid: u32,
    child: Arc<tokio::sync::Mutex<Child>>,
    state_rx: watch::Receiver<OvpnStatus>,
    pub logs: Arc<Mutex<VecDeque<String>>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl OpenVpnProcess {
    pub async fn spawn(binary: &str, args: &[String], cwd: &Path) -> Result<Self> {
        let mut cmd = Command::new(binary);
        cmd.args(args)
            .current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn openvpn binary {binary} failed"))?;
        let pid = child
            .id()
            .ok_or_else(|| anyhow!("openvpn child has no pid"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("missing stdout pipe"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| anyhow!("missing stderr pipe"))?;
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let mut tasks = Vec::new();

        let tx1 = tx.clone();
        tasks.push(tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if tx1.send(line).is_err() {
                    break;
                }
            }
        }));
        let tx2 = tx;
        tasks.push(tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if tx2.send(line).is_err() {
                    break;
                }
            }
        }));

        let logs: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::with_capacity(256)));
        let child_arc = Arc::new(tokio::sync::Mutex::new(child));
        let (st_tx, st_rx) = watch::channel(OvpnStatus::default());
        let logs_for_mon = logs.clone();
        let child_for_mon = child_arc.clone();
        let mon_task = tokio::spawn(async move {
            let mut ticker = interval(Duration::from_millis(250));
            let mut ticker_first = true;
            loop {
                tokio::select! {
                    maybe_line = rx.recv() => {
                        match maybe_line {
                            Some(line) => {
                                {
                                    let mut l = logs_for_mon.lock().unwrap();
                                    if l.len() >= 256 { l.pop_front(); }
                                    l.push_back(line.clone());
                                }
                                let lower = line.to_ascii_lowercase();
                                if lower.contains("initialization sequence completed") {
                                    let mut s = st_tx.borrow().clone();
                                    s.ready = true;
                                    let _ = st_tx.send(s);
                                } else if is_fatal_openvpn_line(&lower) {
                                    let mut s = st_tx.borrow().clone();
                                    if !s.ready {
                                        s.fatal = Some(line.chars().take(220).collect());
                                        let _ = st_tx.send(s);
                                    }
                                }
                            }
                            None => {
                                let mut s = st_tx.borrow().clone();
                                if s.exited.is_none() { s.exited = Some(-1); }
                                let _ = st_tx.send(s);
                                break;
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        if ticker_first { ticker_first = false; continue; }
                        let status = { child_for_mon.lock().await.try_wait() };
                        match status {
                            Ok(Some(st)) => {
                                let mut s = st_tx.borrow().clone();
                                s.exited = Some(st.code().unwrap_or(-1));
                                if !s.ready && s.fatal.is_none() {
                                    s.fatal = Some(format!("openvpn exited early (code {})", st.code().unwrap_or(-1)));
                                }
                                let _ = st_tx.send(s);
                                break;
                            }
                            Ok(None) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
        });
        tasks.push(mon_task);
        Ok(Self {
            pid,
            child: child_arc,
            state_rx: st_rx,
            logs,
            tasks,
        })
    }

    pub fn is_ready(&self) -> bool {
        self.state_rx.borrow().ready
    }
    pub fn status(&self) -> OvpnStatus {
        self.state_rx.borrow().clone()
    }

    pub fn tail_logs(&self, n: usize) -> String {
        let l = self.logs.lock().unwrap();
        let start = l.len().saturating_sub(n);
        l.iter().skip(start).cloned().collect::<Vec<_>>().join("\n")
    }

    pub fn pushed_dns(&self) -> Vec<Ipv4Addr> {
        let lines: Vec<String> = self.logs.lock().unwrap().iter().cloned().collect();
        parse_pushed_dns_ipv4(&lines)
    }

    pub async fn wait_ready(&mut self, dur: Duration) -> Result<()> {
        let deadline = tokio::time::sleep(dur);
        tokio::pin!(deadline);
        loop {
            {
                let s = self.state_rx.borrow().clone();
                if s.ready {
                    return Ok(());
                }
                if let Some(code) = s.exited {
                    bail!("OpenVPN exited early (code={code}): {}", self.tail_logs(15));
                }
                if let Some(ref err) = s.fatal {
                    if err.to_ascii_lowercase().contains("auth_failed") {
                        bail!("OpenVPN auth failed: {err}");
                    }
                }
            }
            tokio::select! {
                res = self.state_rx.changed() => {
                    if res.is_err() {
                        bail!("OpenVPN monitor closed: {}", self.tail_logs(12));
                    }
                }
                _ = &mut deadline => {
                    bail!("OpenVPN timeout {}s: {}", dur.as_secs(), self.tail_logs(15));
                }
            }
        }
    }

    pub async fn stop(mut self) {
        #[cfg(target_os = "linux")]
        unsafe {
            libc::kill(self.pid as libc::pid_t, libc::SIGTERM);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut c = self.child.lock().await;
            let _ = c.start_kill();
        }
        let mut waited = 0u32;
        loop {
            {
                let mut c = self.child.lock().await;
                match c.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
            if waited >= 40 {
                let mut c = self.child.lock().await;
                let _ = c.start_kill();
                let _ = timeout(Duration::from_secs(3), c.wait()).await;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            waited += 1;
        }
        for t in self.tasks.drain(..) {
            t.abort();
        }
    }
}

fn is_fatal_openvpn_line(lower: &str) -> bool {
    lower.contains("auth_failed")
        || lower.contains("option error")
        || lower.contains("unrecognized option")
        || lower.contains("cannot open tun")
        || lower.contains("cannot open /dev/net/tun")
        || lower.contains("error opening tun")
        || lower.contains("fatal error")
}

pub async fn cleanup_orphan_processes(owner_id: &str, runtime_dir: &Path) {
    #[cfg(target_os = "linux")]
    {
        let mut pids = Vec::new();
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if !name.chars().all(|c| c.is_ascii_digit()) {
                    continue;
                }
                let pid: i32 = match name.parse() {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                if pid == std::process::id() as i32 {
                    continue;
                }
                let base = format!("/proc/{pid}");
                let comm = std::fs::read_to_string(format!("{base}/comm")).unwrap_or_default();
                if !comm.trim().contains("openvpn") {
                    continue;
                }
                let env_bytes = std::fs::read(format!("{base}/environ")).unwrap_or_default();
                let env_str = String::from_utf8_lossy(&env_bytes);
                let expected_env = format!("{OWNER_ENV}={owner_id}");
                let cmdline = std::fs::read(format!("{base}/cmdline")).unwrap_or_default();
                let cmd_str = String::from_utf8_lossy(&cmdline).replace('\0', " ");
                let rt_prefix = runtime_dir.to_string_lossy().to_string();
                if env_str.contains(&expected_env)
                    || (cmd_str.contains("openvpn") && cmd_str.contains(&rt_prefix))
                {
                    pids.push(pid);
                }
            }
        }
        for &pid in &pids {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGTERM);
            }
        }
        if !pids.is_empty() {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        for pid in pids {
            unsafe {
                if libc::kill(pid as libc::pid_t, 0) == 0 {
                    libc::kill(pid as libc::pid_t, libc::SIGKILL);
                }
            }
        }
    }
    let _ = (owner_id, runtime_dir);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapt_config_preserves_inline_blocks_and_cert_verification() {
        let cfg = "client\ndev tun\nproto udp\nremote 1.2.3.4 1194 udp\nremote 5.6.7.8 443\ncipher AES-128-CBC\nverify-x509-name opengw.net name\nroute 10.0.0.0 255.0.0.0\n<ca>\nline one\nremote not_a_directive\n</ca>\n";
        let remotes = vec![("2001:db8::1".parse::<IpAddr>().unwrap(), 1194u16)];
        let out = adapt_openvpn_config(cfg, "tun120", "udp6", &remotes);
        assert!(out.contains("proto udp6"));
        assert!(out.contains("remote 2001:db8::1 1194"));
        assert!(out.contains("dev tun120"));
        assert!(!out.contains("remote 1.2.3.4"));
        assert!(!out.contains("route 10.0.0.0"));
        assert!(out.contains("verify-x509-name opengw.net name"));
        assert!(out.contains("remote not_a_directive\n</ca>"));
    }

    #[test]
    fn openvpn_args_and_pushed_dns_parsing() {
        let spec = LaunchSpec {
            config_file: PathBuf::from("/tmp/a.ovpn"),
            dev: "tun0".into(),
            auth_file: PathBuf::from("/tmp/auth.txt"),
            pid_file: PathBuf::from("/tmp/a.pid"),
            proto: "tcp6-client".into(),
            connect_timeout_secs: 15,
            persistent: true,
            owner_id: "abc".into(),
            scope_marker: "main".into(),
        };
        let args = build_openvpn_args(&spec, (2, 5), true);
        let joined = args.join(" ");
        assert!(joined.contains("--data-ciphers"));
        assert!(joined.contains("--route-nopull"));
        assert!(joined.contains("--remote-cert-tls server"));
        assert!(joined.contains("infinite"));
        assert!(joined.contains("AIMILI_RS_OWNER abc"));
        let logs = vec!["PUSH: Received control message: 'PUSH_REPLY,route-gateway 10.0.0.1,dhcp-option DNS 10.8.0.1,dhcp-option DNS 1.1.1.1'".to_string()];
        assert_eq!(
            parse_pushed_dns_ipv4(&logs),
            vec![
                "10.8.0.1".parse::<Ipv4Addr>().unwrap(),
                "1.1.1.1".parse::<Ipv4Addr>().unwrap()
            ]
        );
        assert_eq!(map_proto_for_transport("tcp-client", true), "tcp6-client");
        assert_eq!(map_proto_for_transport("udp-client", false), "udp");
    }
}
