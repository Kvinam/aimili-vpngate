use anyhow::{anyhow, bail, Result};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const SERVICE_UNIT_PATH: &str = "/etc/systemd/system/aimili.service";
pub const INSTALL_BIN_PATH: &str = "/usr/local/bin/aimili";
pub const ML_LINK_PATH: &str = "/usr/local/bin/ml";
pub const CONF_DIR_PATH: &str = "/etc/aimili";
pub const DATA_DIR_PATH: &str = "/var/lib/aimili";

pub fn environ_has_aimili_rs_marker(env_bytes: &[u8]) -> bool {
    const EXPECTED: &[u8] = b"AIMILI_RS_OWNER=aimili-rs-v3";
    env_bytes.split(|&b| b == 0).any(|entry| entry == EXPECTED)
}

/// Hard guard: only these two exact literal directories may ever be removed recursively.
pub fn ensure_purge_dir_allowed(path: &Path) -> Result<()> {
    if path != Path::new(CONF_DIR_PATH) && path != Path::new(DATA_DIR_PATH) {
        bail!("安全限制：拒绝删除非预期目录 {}", path.display());
    }
    Ok(())
}

pub fn should_remove_ml_entry(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                match std::fs::read_link(path) {
                    Ok(target) => {
                        let ts = target.to_string_lossy();
                        ts == INSTALL_BIN_PATH
                            || target.file_name().map(|n| n == "aimili").unwrap_or(false)
                    }
                    Err(_) => false,
                }
            } else {
                false
            }
        }
        Err(_) => false,
    }
}

fn run_systemctl(args: &[&str]) -> bool {
    std::process::Command::new("systemctl")
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn send_signal(pid: i32, sig: i32) {
    unsafe {
        libc::kill(pid as libc::pid_t, sig);
    }
}

/// Find OpenVPN processes carrying our exact owner marker, never touching other VPN/xray processes.
fn find_marked_openvpn_pids() -> Vec<i32> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !name.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let pid: i32 = match name.parse() {
                Ok(p) if p != std::process::id() as i32 => p,
                _ => continue,
            };
            let base = format!("/proc/{pid}");
            let comm = std::fs::read_to_string(format!("{base}/comm")).unwrap_or_default();
            if !comm.trim().contains("openvpn") {
                continue;
            }
            let env = std::fs::read(format!("{base}/environ")).unwrap_or_default();
            if environ_has_aimili_rs_marker(&env) {
                out.push(pid);
            }
        }
    }
    out
}

/// Remove leftover private ip rules matching our exact preference numbers and private table ranges.
fn cleanup_private_rules_sync() {
    if let Ok(out) = std::process::Command::new("ip")
        .args(["-j", "rule", "show"])
        .output()
    {
        if out.status.success() {
            if let Ok(rules) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                if let Some(arr) = rules.as_array() {
                    for r in arr {
                        let prio = r.get("priority").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                        let table = r.get("table").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                        let is_our_pref = (1000..=1002).contains(&prio)
                            || (11000..=11192).contains(&prio)
                            || (14000..=14159).contains(&prio);
                        let is_our_table = table == 100
                            || (200..300).contains(&table)
                            || (400..442).contains(&table);
                        if is_our_pref && is_our_table {
                            let _ = std::process::Command::new("ip")
                                .args([
                                    "rule",
                                    "del",
                                    "pref",
                                    &prio.to_string(),
                                    "table",
                                    &table.to_string(),
                                ])
                                .stdout(std::process::Stdio::null())
                                .stderr(std::process::Stdio::null())
                                .status();
                        }
                    }
                }
            }
        }
    }
}

pub async fn uninstall_aimili(purge: bool, assume_yes: bool) -> Result<bool> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("卸载需要 root 权限，请用 root 或 sudo 运行。");
    }
    if !assume_yes {
        println!("即将卸载 AimiliVPN Rust 服务：");
        println!("  - 停止并禁用 systemd 服务 aimili，删除 unit 文件");
        println!(
            "  - 删除 {} 和 ml 软链接 {}",
            INSTALL_BIN_PATH, ML_LINK_PATH
        );
        println!("  - 清理带 Aimili RS 标记的残留 OpenVPN 进程与私有路由规则");
        if purge {
            println!(
                "  - 【彻底模式】同时删除配置目录 {} 和数据目录 {}",
                CONF_DIR_PATH, DATA_DIR_PATH
            );
        } else {
            println!(
                "  - 【保留模式】保留配置 {} 与数据 {}（重装后可恢复账号、槽位和过滤设置）",
                CONF_DIR_PATH, DATA_DIR_PATH
            );
        }
        println!("不会触碰 x-ui、xray、nginx 或其他非本程序的进程与配置。");
        print!("确认执行卸载？请输入 yes 继续: ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        if line.trim() != "yes" {
            println!("已取消卸载。");
            return Ok(false);
        }
    }

    println!("[1/5] 停止并禁用 systemd 服务 aimili …");
    run_systemctl(&["stop", "aimili"]);
    run_systemctl(&["disable", "aimili"]);

    println!("[2/5] 清理残留的 Aimili Rust OpenVPN 进程与私有路由规则 …");
    let pids = find_marked_openvpn_pids();
    for &p in &pids {
        send_signal(p, libc::SIGTERM);
    }
    if !pids.is_empty() {
        tokio::time::sleep(Duration::from_secs(2)).await;
        for pid in find_marked_openvpn_pids() {
            send_signal(pid, libc::SIGKILL);
        }
    }
    cleanup_private_rules_sync();

    println!("[3/5] 删除二进制、软链接与 systemd unit …");
    for file in [SERVICE_UNIT_PATH, INSTALL_BIN_PATH] {
        let p = Path::new(file);
        if p.exists() {
            std::fs::remove_file(p).map_err(|e| anyhow!("删除 {} 失败: {}", file, e))?;
        }
    }
    if should_remove_ml_entry(Path::new(ML_LINK_PATH)) {
        let _ = std::fs::remove_file(ML_LINK_PATH);
    }
    run_systemctl(&["daemon-reload"]);
    run_systemctl(&["reset-failed", "aimili"]);

    if purge {
        println!("[4/5] 彻底删除配置与数据目录 …");
        for dir in [CONF_DIR_PATH, DATA_DIR_PATH] {
            let p = PathBuf::from(dir);
            ensure_purge_dir_allowed(&p)?;
            if p.is_dir() {
                std::fs::remove_dir_all(&p).map_err(|e| anyhow!("删除 {} 失败: {}", dir, e))?;
            }
        }
    } else {
        println!(
            "[4/5] 按保留模式跳过删除 {} 与 {} …",
            CONF_DIR_PATH, DATA_DIR_PATH
        );
    }

    println!("[5/5] 卸载完成。现有 x-ui / 网络配置未做任何修改。");
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purge_guard_only_allows_exact_aimili_dirs() {
        assert!(ensure_purge_dir_allowed(Path::new("/etc/aimili")).is_ok());
        assert!(ensure_purge_dir_allowed(Path::new("/var/lib/aimili")).is_ok());
        assert!(ensure_purge_dir_allowed(Path::new("/etc")).is_err());
        assert!(ensure_purge_dir_allowed(Path::new("/")).is_err());
        assert!(ensure_purge_dir_allowed(Path::new("/var/lib/aimili/..")).is_err());
        assert!(ensure_purge_dir_allowed(Path::new("/opt/other")).is_err());
    }

    #[test]
    fn marker_match_requires_exact_env_entry() {
        assert!(environ_has_aimili_rs_marker(
            b"PATH=/usr/bin\0AIMILI_RS_OWNER=aimili-rs-v3\0HOME=/root\0"
        ));
        assert!(environ_has_aimili_rs_marker(
            b"AIMILI_RS_OWNER=aimili-rs-v3\0"
        ));
        assert!(!environ_has_aimili_rs_marker(
            b"AIMILI_RS_OWNER=aimili-rs-v3-evil\0"
        ));
        assert!(!environ_has_aimili_rs_marker(b"AIMILI_RS_OWNER=other\0"));
        assert!(!environ_has_aimili_rs_marker(
            b"FOO=AIMILI_RS_OWNER=aimili-rs-v3\0"
        ));
    }

    #[test]
    fn ml_removal_only_removes_symlink_to_aimili() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("aimili");
        std::fs::write(&target, b"bin").unwrap();
        let link = dir.path().join("ml");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(should_remove_ml_entry(&link));
        }
        let reg = dir.path().join("regular_ml");
        std::fs::write(&reg, b"other").unwrap();
        assert!(!should_remove_ml_entry(&reg));
        assert!(!should_remove_ml_entry(&dir.path().join("missing")));
    }
}
