use crate::config::{Paths, Settings};
use crate::dns::OuterNetwork;
use crate::feed::valid_snapshot_rows;
use crate::util::{hex_encode, write_private_text};
use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "aimili",
    version,
    about = "AimiliVPN Rust 多出口网关（兼容 Guli 多出口与 IPv6-only/DNS64）"
)]
pub struct Cli {
    #[arg(
        long,
        env = "AIMILI_CONFIG",
        default_value = "/etc/aimili/config.toml",
        global = true
    )]
    pub config: PathBuf,
    #[arg(long, env = "AIMILI_DATA_DIR", global = true)]
    pub data_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// 前台运行守护进程（systemd 调用）
    Run,
    #[command(hide = true, name = "__menu")]
    MlMenu,
    /// 查看主连接与多出口槽位状态
    Status,
    /// 多出口自检（检查 tun、策略路由、监听端口和真实出口 IP）
    Selfcheck,
    /// 环境检查（OpenVPN、TUN、策略路由权限、DNS64/NAT64 探测，不要求服务运行）
    Doctor,
    /// 启动 systemd 服务
    Start,
    /// 停止 systemd 服务
    Stop,
    /// 重启 systemd 服务
    Restart,
    /// 查看服务日志
    Logs {
        #[arg(short = 'n', long, default_value_t = 100)]
        lines: usize,
        #[arg(short = 'f', long)]
        follow: bool,
        #[arg(long)]
        clear: bool,
    },
    /// 重设 Web 面板账号/密码
    Password {
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password: Option<String>,
    },
    /// 打印主代理或指定槽位的代理 URL
    ProxyUrl {
        #[arg(long)]
        slot: Option<u32>,
    },
    /// 初始化或离线更新配置文件（供安装脚本调用，不启动服务）
    InitConfig {
        #[arg(long)]
        ui_host: Option<String>,
        #[arg(long)]
        ui_port: Option<u16>,
        #[arg(long)]
        main_port: Option<u16>,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password: Option<String>,
        #[arg(long, value_parser = clap::builder::BoolishValueParser::new())]
        trust_loopback: Option<bool>,
        #[arg(long)]
        default_slots: Option<u32>,
    },
    /// 卸载 AimiliVPN 程序与 systemd 服务（默认保留配置，--purge 连同配置数据删除）
    Uninstall {
        #[arg(long)]
        purge: bool,
        #[arg(long)]
        yes: bool,
    },
    /// 拉取官方 VPNGate CSV 并刷新本地镜像文件
    MirrorUpdate {
        #[arg(long, default_value = "mirror")]
        output_dir: PathBuf,
    },
}

pub fn paths_for(cli: &Cli) -> Paths {
    let default_data = std::env::var("AIMILI_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            if let Ok(v) = std::env::var("VPNGATE_DATA_DIR") {
                PathBuf::from(v)
            } else {
                PathBuf::from("/var/lib/aimili")
            }
        });
    Paths::new(
        cli.data_dir.clone().unwrap_or(default_data),
        cli.config.clone(),
    )
}

pub fn apply_legacy_env_overrides(s: &mut Settings) {
    if let Ok(v) = std::env::var("UI_HOST") {
        if !v.trim().is_empty() {
            s.ui.host = v;
        }
    }
    if let Ok(v) = std::env::var("UI_PORT") {
        if let Ok(n) = v.parse::<u16>() {
            s.ui.port = n;
        }
    }
    if let Ok(v) = std::env::var("LOCAL_PROXY_HOST") {
        if !v.trim().is_empty() {
            s.proxy.main_host = v;
        }
    }
    if let Ok(v) = std::env::var("LOCAL_PROXY_PORT") {
        if let Ok(n) = v.parse::<u16>() {
            s.proxy.main_port = n;
        }
    }
    if let Ok(v) = std::env::var("SLOT_PROXY_HOST") {
        if !v.trim().is_empty() {
            s.proxy.slot_host = v;
        }
    }
    if let Ok(v) = std::env::var("SLOT_PORT_BASE") {
        if let Ok(n) = v.parse::<u16>() {
            s.proxy.slot_port_base = n;
        }
    }
    if let Ok(v) = std::env::var("MULTI_EXIT_SLOTS") {
        if let Ok(n) = v.parse::<u32>() {
            if s.multi_exit.active_slots.is_empty() && n > 0 {
                s.multi_exit.active_slots = (0..n.min(64)).collect();
            }
        }
    }
    if let Ok(v) = std::env::var("SLOT_DEV_BASE") {
        if let Ok(n) = v.parse::<u32>() {
            s.multi_exit.dev_base = n;
        }
    }
    if let Ok(v) = std::env::var("SLOT_TABLE_BASE") {
        if let Ok(n) = v.parse::<u32>() {
            s.multi_exit.table_base = n;
        }
    }
    if let Ok(v) = std::env::var("OPENVPN_CMD") {
        if !v.trim().is_empty() {
            s.openvpn.binary = v;
        }
    }
    if let Ok(v) = std::env::var("OPENVPN_AUTH_USER") {
        s.openvpn.username = v;
    }
    if let Ok(v) = std::env::var("OPENVPN_AUTH_PASS") {
        s.openvpn.password = v;
    }
    s.normalize();
}

fn local_api_base(settings: &Settings) -> String {
    let host = match settings.ui.host.as_str() {
        "0.0.0.0" | "::" | "" => "127.0.0.1".to_string(),
        h if h.contains(':') => format!("[{h}]"),
        h => h.to_string(),
    };
    format!("http://{}:{}", host, settings.ui.port)
}

fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(70))
        .connect_timeout(Duration::from_secs(3))
        .build()
        .context("create local http client")
}

pub async fn local_api_call(
    settings: &Settings,
    data_dir: &Path,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
) -> Result<serde_json::Value> {
    let client = http_client()?;
    let url = format!("{}{}", local_api_base(settings), path);
    let mut req = match method {
        "GET" => client.get(&url),
        _ => client.post(&url),
    };
    if let Ok(tok) = std::fs::read_to_string(data_dir.join("cli_token")) {
        let t = tok.trim();
        if !t.is_empty() {
            req = req.header("X-Aimili-Token", t);
        }
    }
    if let Some(b) = body {
        req = req.json(b);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("无法连接本地服务 {url}（服务是否已启动？）"))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    let parsed: serde_json::Value = serde_json::from_str(&text).map_err(|_| {
        anyhow!(
            "服务返回非 JSON (HTTP {status}): {}",
            text.chars().take(160).collect::<String>()
        )
    })?;
    if status >= 400 {
        bail!(
            "本地 API 返回 HTTP {status}: {}",
            parsed
                .get("error")
                .and_then(|e| e.as_str())
                .unwrap_or("请求失败")
        );
    }
    Ok(parsed)
}

pub async fn cmd_status(cli: &Cli) -> Result<()> {
    let paths = paths_for(cli);
    let mut settings = paths.load_settings()?;
    apply_legacy_env_overrides(&mut settings);
    match local_api_call(&settings, &paths.data_dir, "GET", "/api/summary", None).await {
        Ok(v) => {
            print_summary(&v, settings.ui.port);
            Ok(())
        }
        Err(_) => {
            println!(
                "服务未运行（或本地 API 未响应）。配置文件：{}",
                paths.config_file.display()
            );
            println!(
                "主代理默认: socks5://{}:{}",
                settings.proxy.main_host, settings.proxy.main_port
            );
            println!("面板默认: http://{}:{}", settings.ui.host, settings.ui.port);
            println!("配置中的启用槽位: {:?}", settings.multi_exit.active_slots);
            Ok(())
        }
    }
}

fn print_summary(v: &serde_json::Value, ui_port: u16) {
    println!("======================================================");
    println!(
        "  AimiliVPN Rust v{}   (管理面板 http://127.0.0.1:{})",
        v.get("version").and_then(|x| x.as_str()).unwrap_or("3"),
        ui_port
    );
    println!("======================================================");
    if let Some(m) = v.get("main") {
        println!(
            "【主连接】 状态={}  egress_ok={}  节点={} ({})  出口IP={}",
            m.get("status").and_then(|x| x.as_str()).unwrap_or(""),
            m.get("egress_ok")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            m.get("country").and_then(|x| x.as_str()).unwrap_or(""),
            m.get("ip").and_then(|x| x.as_str()).unwrap_or(""),
            m.get("exit_ip").and_then(|x| x.as_str()).unwrap_or("")
        );
        println!(
            "          代理={}   IP类型={}",
            m.get("proxy_url").and_then(|x| x.as_str()).unwrap_or(""),
            m.get("ip_type").and_then(|x| x.as_str()).unwrap_or("")
        );
    }
    if let Some(es) = v.get("exit_slots") {
        let cfg = &es["config"];
        println!(
            "【多出口】 启用数={}  全局国家={}  全局IP类型={}  全局ISP={}",
            cfg.get("count").and_then(|x| x.as_u64()).unwrap_or(0),
            cfg.get("country").and_then(|x| x.as_str()).unwrap_or(""),
            cfg.get("ip_type").and_then(|x| x.as_str()).unwrap_or(""),
            cfg.get("isp").and_then(|x| x.as_str()).unwrap_or("")
        );
        if let Some(slots) = es.get("slots").and_then(|s| s.as_array()) {
            for s in slots {
                println!(
                    "  #{} [{}] 端口={}  节点={} {}  出口IP={}  类型={}  锁定={}  {}",
                    s.get("slot").and_then(|x| x.as_u64()).unwrap_or(0),
                    s.get("status").and_then(|x| x.as_str()).unwrap_or(""),
                    s.get("port").and_then(|x| x.as_u64()).unwrap_or(0),
                    s.get("country").and_then(|x| x.as_str()).unwrap_or(""),
                    s.get("ip").and_then(|x| x.as_str()).unwrap_or(""),
                    s.get("exit_ip").and_then(|x| x.as_str()).unwrap_or(""),
                    s.get("ip_type").and_then(|x| x.as_str()).unwrap_or(""),
                    s.get("pinned").and_then(|x| x.as_bool()).unwrap_or(false),
                    s.get("message").and_then(|x| x.as_str()).unwrap_or("")
                );
            }
        }
    }
    if let Some(ns) = v.get("node_stats") {
        println!(
            "【节点池】 总数={} 可用={} 检测中={} 住宅/移动={} 机房={}",
            ns.get("total").and_then(|x| x.as_u64()).unwrap_or(0),
            ns.get("available").and_then(|x| x.as_u64()).unwrap_or(0),
            ns.get("pending")
                .or_else(|| ns.get("testing"))
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            ns.get("residential").and_then(|x| x.as_u64()).unwrap_or(0),
            ns.get("hosting").and_then(|x| x.as_u64()).unwrap_or(0)
        );
    }
    if let Some(nw) = v.get("network") {
        println!(
            "【网络】 IPv6-only={} NAT64前缀={:?}",
            nw.get("ipv6_only")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            nw.get("nat64_prefixes")
        );
    }
}

pub async fn cmd_doctor(cli: &Cli) -> Result<bool> {
    let paths = paths_for(cli);
    let mut settings = paths.load_settings()?;
    apply_legacy_env_overrides(&mut settings);
    let mut all_ok = true;
    println!("=== Aimili Rust 环境检查 (doctor) ===");
    let root_ok = unsafe { libc::geteuid() == 0 };
    println!("[{}] 运行用户 root", if root_ok { "PASS" } else { "WARN" });
    let tun_ok = Path::new("/dev/net/tun").exists();
    println!(
        "[{}] /dev/net/tun 存在",
        if tun_ok { "PASS" } else { "FAIL" }
    );
    if !tun_ok {
        all_ok = false;
    }

    let ovpn_ver = crate::openvpn::detect_openvpn_version(&settings.openvpn.binary).await;
    let ovpn_ok = ovpn_ver.0 > 0;
    println!(
        "[{}] OpenVPN 可执行（{} -> {}.{}）",
        if ovpn_ok { "PASS" } else { "FAIL" },
        settings.openvpn.binary,
        ovpn_ver.0,
        ovpn_ver.1
    );
    if !ovpn_ok {
        all_ok = false;
    }

    let ip_ok = tokio::process::Command::new("ip")
        .arg("-V")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false);
    println!(
        "[{}] iproute2 (ip 命令)",
        if ip_ok { "PASS" } else { "FAIL" }
    );
    if !ip_ok {
        all_ok = false;
    }

    let outer = OuterNetwork::from_settings(&settings.network);
    let _ = outer.ensure_discovered(true).await;
    let info = outer.info_json().await;
    println!(
        "[INFO] IPv6-only={} NAT64前缀={} DNS64服务器={}",
        info["ipv6_only"], info["nat64_prefixes"], info["dns64_servers"]
    );
    if outer.is_ipv6_only() {
        let n = info["nat64_prefixes"]
            .as_array()
            .map(|a| a.len())
            .unwrap_or(0);
        let ok = n > 0;
        println!(
            "[{}] IPv6-only 环境下至少发现一个可用 NAT64 前缀",
            if ok { "PASS" } else { "FAIL" }
        );
        if !ok {
            all_ok = false;
        }
    }

    let sys_ok = tokio::process::Command::new("systemctl")
        .args(["is-active", "aimili"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
        .unwrap_or(false);
    println!("[INFO] systemd aimili 服务运行中 = {}", sys_ok);
    Ok(all_ok)
}

pub async fn cmd_selfcheck(cli: &Cli) -> Result<bool> {
    let paths = paths_for(cli);
    let mut settings = paths.load_settings()?;
    apply_legacy_env_overrides(&mut settings);
    match local_api_call(&settings, &paths.data_dir, "GET", "/api/selfcheck", None).await {
        Ok(v) => {
            println!(
                "=== 多出口自检结果：{} ({}) ===",
                if v["ok"].as_bool().unwrap_or(false) {
                    "PASS"
                } else {
                    "FAIL"
                },
                v["summary"].as_str().unwrap_or("")
            );
            if let Some(arr) = v["checks"].as_array() {
                for c in arr {
                    println!(
                        "[{}] {}",
                        if c["ok"].as_bool().unwrap_or(false) {
                            "PASS"
                        } else {
                            "FAIL"
                        },
                        c["name"].as_str().unwrap_or("")
                    );
                }
            }
            if let Some(arr) = v["slot_results"].as_array() {
                for s in arr {
                    println!(
                        "[{}] 槽位 #{} exit_ip={} tun={} 路由={} 端口={}",
                        if s["ok"].as_bool().unwrap_or(false) {
                            "PASS"
                        } else {
                            "FAIL"
                        },
                        s["slot"].as_u64().unwrap_or(0),
                        s["exit_ip"].as_str().unwrap_or(""),
                        s["tun_exists"]
                            .as_bool()
                            .map(|b| b.to_string())
                            .unwrap_or("-".into()),
                        s["route_ok"]
                            .as_bool()
                            .map(|b| b.to_string())
                            .unwrap_or("-".into()),
                        s["port_listening"]
                            .as_bool()
                            .map(|b| b.to_string())
                            .unwrap_or("-".into())
                    );
                }
            }
            Ok(v["ok"].as_bool().unwrap_or(false))
        }
        Err(e) => {
            println!(
                "运行中的服务自检不可用：{}。改为执行离线环境 doctor 检查：",
                e
            );
            cmd_doctor(cli).await
        }
    }
}

pub async fn cmd_password(
    cli: &Cli,
    username: Option<String>,
    password: Option<String>,
) -> Result<()> {
    let paths = paths_for(cli);
    let mut settings = paths.load_settings()?;
    apply_legacy_env_overrides(&mut settings);
    let new_user = match username {
        Some(u) => Some(u),
        None => {
            print!("面板账号 [{}]: ", settings.ui.username);
            let _ = io::stdout().flush();
            let mut line = String::new();
            io::stdin().lock().read_line(&mut line).ok();
            let t = line.trim().to_string();
            if t.is_empty() {
                None
            } else {
                Some(t)
            }
        }
    };
    let pw = match password {
        Some(p) => p,
        None => {
            print!("新密码（至少 6 位）: ");
            let _ = io::stdout().flush();
            let mut line = String::new();
            io::stdin().lock().read_line(&mut line).ok();
            line.trim_end().to_string()
        }
    };
    if pw.len() < 6 {
        return Err(anyhow!("密码长度至少 6 位"));
    }
    let api_body = serde_json::json!({"username": new_user, "password": pw});
    if local_api_call(
        &settings,
        &paths.data_dir,
        "POST",
        "/api/update_credentials",
        Some(&api_body),
    )
    .await
    .map(|v| v["ok"].as_bool().unwrap_or(false))
    .unwrap_or(false)
    {
        println!("已通过运行中的服务更新面板账号密码。");
        return Ok(());
    }
    settings.set_credentials(new_user.as_deref(), &pw);
    settings.ui.initial_password_file.clear();
    paths.save_settings(&settings)?;
    let _ = std::fs::remove_file(paths.data_dir.join("initial_admin_password.txt"));
    println!(
        "密码已写入 {}（若服务正在运行，重启后加载）",
        paths.config_file.display()
    );
    Ok(())
}

pub async fn cmd_proxy_url(cli: &Cli, slot: Option<u32>) -> Result<()> {
    let paths = paths_for(cli);
    let mut settings = paths.load_settings()?;
    apply_legacy_env_overrides(&mut settings);
    let (host, port) = match slot {
        Some(s) => (
            settings.proxy.slot_host.clone(),
            settings.proxy.slot_port(s),
        ),
        None => (settings.proxy.main_host.clone(), settings.proxy.main_port),
    };
    println!(
        "{}",
        crate::engine::socks5_url(&host, port, settings.proxy.auth_pair().as_ref())
    );
    Ok(())
}

pub async fn cmd_systemctl(action: &str) -> Result<()> {
    let st = tokio::process::Command::new("systemctl")
        .arg(action)
        .arg("aimili")
        .status()
        .await?;
    if !st.success() {
        return Err(anyhow!("systemctl {} aimili 返回非零退出码", action));
    }
    Ok(())
}

pub async fn cmd_logs(lines: usize, follow: bool, clear: bool, cli: &Cli) -> Result<()> {
    let paths = paths_for(cli);
    let log_path = crate::logging::log_file_path(&paths.data_dir);
    if clear {
        let mut settings = paths.load_settings()?;
        apply_legacy_env_overrides(&mut settings);
        if let Ok(v) =
            local_api_call(&settings, &paths.data_dir, "POST", "/api/logs/clear", None).await
        {
            if v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false) {
                println!("日志已清空（面板内存日志与 {}）", log_path.display());
                return Ok(());
            }
        }
        crate::logging::truncate_log_file(&log_path)?;
        println!(
            "本地日志文件已清空: {}（服务当前不可达，内存日志将在下次启动时为空）",
            log_path.display()
        );
        return Ok(());
    }

    // Non-follow: prefer the exact same in-memory log buffer as Web UI so output lines match 1:1.
    if !follow {
        let settings = paths.load_settings()?;
        let api_url = format!("/api/logs?limit={}", lines.clamp(1, 1000));
        if let Ok(v) = local_api_call(&settings, &paths.data_dir, "GET", &api_url, None).await {
            if let Some(arr) = v.get("logs").and_then(|x| x.as_array()) {
                for item in arr {
                    if let Some(raw) = item.get("raw").and_then(|r| r.as_str()) {
                        println!("{}", raw);
                    }
                }
                return Ok(());
            }
        }
    }

    if log_path.exists() {
        let mut cmd = tokio::process::Command::new("tail");
        cmd.arg("-n").arg(lines.to_string());
        if follow {
            cmd.arg("-f");
        }
        cmd.arg(&log_path).stdin(Stdio::null());
        let st = cmd.status().await?;
        if !st.success() {
            return Err(anyhow!("tail 读取日志文件失败"));
        }
        return Ok(());
    }

    let mut cmd = tokio::process::Command::new("journalctl");
    cmd.args(["-u", "aimili", "--no-pager", "-n", &lines.to_string()])
        .stdin(Stdio::null());
    if follow {
        cmd.arg("-f");
    }
    let st = cmd.status().await?;
    if !st.success() {
        return Err(anyhow!("journalctl 执行失败"));
    }
    Ok(())
}

pub async fn cmd_mirror_update(cli: &Cli, output_dir: &Path) -> Result<()> {
    let paths = paths_for(cli);
    let settings = paths.load_settings()?;
    let outer = OuterNetwork::from_settings(&settings.network);
    let client = outer.reqwest_client(
        settings.network.api_fetch_timeout_secs.max(30),
        10,
        &settings.network.upstream_http_proxy,
    )?;
    let mut last_err = None;
    for url in &settings.network.api_urls {
        match client.get(url).send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(bytes) = resp.bytes().await {
                    let text = String::from_utf8_lossy(&bytes).to_string();
                    if let Ok((_nodes, rows)) = valid_snapshot_rows(&text, 5000, &[]) {
                        std::fs::create_dir_all(output_dir)?;
                        std::fs::write(output_dir.join("vpngate.csv"), &bytes)?;
                        let sha = hex_encode(&Sha256::digest(&bytes));
                        let meta = serde_json::json!({"sha256": sha, "size_bytes": bytes.len(), "rows": rows, "source": url, "updated_at_unix": crate::models::now_ts()});
                        write_private_text(
                            &output_dir.join("vpngate.meta.json"),
                            &serde_json::to_string_pretty(&meta)?,
                        )?;
                        println!("已更新镜像 {}（{} 行，SHA256 {}）", url, rows, sha);
                        return Ok(());
                    }
                }
                last_err = Some(format!("{url}: CSV 校验失败"));
            }
            Ok(r) => last_err = Some(format!("{url}: HTTP {}", r.status().as_u16())),
            Err(e) => last_err = Some(format!("{url}: {e}")),
        }
    }
    Err(anyhow!("所有官方源拉取失败: {:?}", last_err))
}

pub async fn interactive_menu(cli: &Cli) -> Result<()> {
    loop {
        println!("\n================ AimiliVPN 管理菜单 (ml) ================");
        println!(" 1) 查看运行状态");
        println!(" 2) 重启服务");
        println!(" 3) 查看日志（最近 200 条）");
        println!(" 4) 修改管理面板密码");
        println!(" 5) 多出口自检");
        println!(" 6) 打印主代理与槽位代理地址");
        println!(" 7) 卸载 AimiliVPN（可选保留或删除配置数据）");
        println!(" 8) 清理日志");
        println!(" 0) 退出");
        print!("请选择 [0-8]: ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        match line.trim() {
            "0" | "q" | "Q" => break,
            "1" => {
                cmd_status(cli).await?;
            }
            "2" => {
                cmd_systemctl("restart").await?;
                println!("服务已重启");
            }
            "3" => {
                cmd_logs(200, false, false, cli).await?;
            }
            "4" => {
                cmd_password(cli, None, None).await?;
            }
            "5" => {
                let _ = cmd_selfcheck(cli).await?;
            }
            "6" => {
                let paths = paths_for(cli);
                let s = paths.load_settings()?;
                println!(
                    "主代理: {}",
                    crate::engine::socks5_url(
                        &s.proxy.main_host,
                        s.proxy.main_port,
                        s.proxy.auth_pair().as_ref()
                    )
                );
                for i in &s.multi_exit.active_slots {
                    println!(
                        "槽位 #{i}: {}",
                        crate::engine::socks5_url(
                            &s.proxy.slot_host,
                            s.proxy.slot_port(*i),
                            s.proxy.auth_pair().as_ref()
                        )
                    );
                }
            }
            "7" => {
                println!("\n---- 卸载选项 ----");
                println!(" 1) 卸载程序与服务，但保留配置和数据（重装可恢复）");
                println!(" 2) 彻底卸载，并删除 /etc/aimili 与 /var/lib/aimili 所有配置数据");
                println!(" 0) 取消返回菜单");
                print!("请选择 [0-2]: ");
                let _ = io::stdout().flush();
                let mut sub = String::new();
                io::stdin().lock().read_line(&mut sub)?;
                match sub.trim() {
                    "1" => {
                        if crate::uninstall::uninstall_aimili(false, false).await? {
                            println!("程序已卸载（配置已保留）。即将退出管理菜单。");
                            break;
                        }
                    }
                    "2" => {
                        if crate::uninstall::uninstall_aimili(true, false).await? {
                            println!("程序与全部配置数据已卸载。即将退出管理菜单。");
                            break;
                        }
                    }
                    _ => println!("已取消卸载，返回主菜单。"),
                }
            }
            "8" => {
                cmd_logs(100, false, true, cli).await?;
            }
            _ => println!("无效选项"),
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn cmd_init_config(
    cli: &Cli,
    ui_host: Option<String>,
    ui_port: Option<u16>,
    main_port: Option<u16>,
    username: Option<String>,
    password: Option<String>,
    trust_loopback: Option<bool>,
    default_slots: Option<u32>,
) -> Result<()> {
    let paths = paths_for(cli);
    let pw_was_set = password.as_ref().map(|s| !s.is_empty()).unwrap_or(false);
    let mut settings = paths.load_settings()?;
    apply_legacy_env_overrides(&mut settings);
    if let Some(h) = ui_host
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        settings.ui.host = h;
    }
    if let Some(p) = ui_port {
        if p == 0 {
            return Err(anyhow!("面板端口不能为 0"));
        }
        settings.ui.port = p;
    }
    if let Some(mp) = main_port {
        if mp == 0 {
            return Err(anyhow!("主代理端口不能为 0"));
        }
        settings.proxy.main_port = mp;
    }
    if let Some(u) = username
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        settings.ui.username = u;
    }
    if let Some(pw) = password.filter(|s| !s.is_empty()) {
        if pw.len() < 6 {
            return Err(anyhow!("面板密码长度至少 6 位"));
        }
        settings.set_password(&pw);
    }
    if let Some(t) = trust_loopback {
        settings.ui.trust_loopback = t;
    }
    if let Some(n) = default_slots {
        settings.multi_exit.active_slots = (0..n.min(64)).collect();
        settings.multi_exit.paused_slots.clear();
    }
    if pw_was_set {
        settings.ui.initial_password_file.clear();
        let pw_file = paths.data_dir.join("initial_admin_password.txt");
        let _ = std::fs::remove_file(pw_file);
    }
    settings.normalize();
    paths.save_settings(&settings)?;
    println!(
        "配置已保存: {} (监听 {}:{}, 回环免登录={})",
        paths.config_file.display(),
        settings.ui.host,
        settings.ui.port,
        settings.ui.trust_loopback
    );
    Ok(())
}
