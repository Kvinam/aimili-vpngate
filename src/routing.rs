use crate::config::ensure_safe_table;
use anyhow::{anyhow, Context, Result};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use tokio::process::Command;
use tokio::time::timeout;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingPlan {
    pub key: String,
    pub device: String,
    pub table: u32,
    pub fwmark: u32,
    pub pref_base: u32,
}

impl RoutingPlan {
    pub fn prefs(&self) -> [u32; 3] {
        [self.pref_base, self.pref_base + 1, self.pref_base + 2]
    }

    pub fn validate(&self) -> Result<()> {
        ensure_safe_table(self.table)?;
        if self.device.is_empty()
            || self.device.len() >= 16
            || self.device.chars().any(|c| c.is_whitespace())
        {
            return Err(anyhow!("invalid interface name '{}'", self.device));
        }
        Ok(())
    }
}

pub fn plan_up_cmds(plan: &RoutingPlan) -> (Vec<Vec<String>>, Vec<Vec<String>>) {
    let [p1, p2, p3] = plan.prefs();
    let t = plan.table.to_string();
    let pre_clean = vec![
        vec!["rule".into(), "del".into(), "pref".into(), p1.to_string()],
        vec!["rule".into(), "del".into(), "pref".into(), p2.to_string()],
        vec!["rule".into(), "del".into(), "pref".into(), p3.to_string()],
        vec!["route".into(), "flush".into(), "table".into(), t.clone()],
    ];
    let must_succeed = vec![
        vec![
            "route".into(),
            "add".into(),
            "default".into(),
            "dev".into(),
            plan.device.clone(),
            "table".into(),
            t.clone(),
        ],
        vec![
            "rule".into(),
            "add".into(),
            "pref".into(),
            p1.to_string(),
            "fwmark".into(),
            format!("0x{:x}", plan.fwmark),
            "table".into(),
            t.clone(),
        ],
        vec![
            "rule".into(),
            "add".into(),
            "pref".into(),
            p2.to_string(),
            "oif".into(),
            plan.device.clone(),
            "table".into(),
            t.clone(),
        ],
        vec![
            "rule".into(),
            "add".into(),
            "pref".into(),
            p3.to_string(),
            "iif".into(),
            plan.device.clone(),
            "table".into(),
            t,
        ],
    ];
    (pre_clean, must_succeed)
}

pub fn plan_down_cmds(plan: &RoutingPlan) -> Vec<Vec<String>> {
    let [p1, p2, p3] = plan.prefs();
    vec![
        vec!["rule".into(), "del".into(), "pref".into(), p1.to_string()],
        vec!["rule".into(), "del".into(), "pref".into(), p2.to_string()],
        vec!["rule".into(), "del".into(), "pref".into(), p3.to_string()],
        vec![
            "route".into(),
            "flush".into(),
            "table".into(),
            plan.table.to_string(),
        ],
    ]
}

struct RpState {
    orig_all: Option<String>,
    orig_default: Option<String>,
}

pub struct RoutingManager {
    lock: tokio::sync::Mutex<()>,
    active: std::sync::Mutex<HashMap<String, RoutingPlan>>,
    rp: std::sync::Mutex<RpState>,
}

impl Default for RoutingManager {
    fn default() -> Self {
        Self::new()
    }
}

impl RoutingManager {
    pub fn new() -> Self {
        Self {
            lock: tokio::sync::Mutex::new(()),
            active: std::sync::Mutex::new(HashMap::new()),
            rp: std::sync::Mutex::new(RpState {
                orig_all: None,
                orig_default: None,
            }),
        }
    }

    pub async fn run_ip(args: &[String], check: bool) -> Result<String> {
        let fut = Command::new("ip")
            .args(args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .output();
        let out = timeout(Duration::from_secs(5), fut)
            .await
            .context("ip command timed out")??;
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if check && !out.status.success() {
            return Err(anyhow!("ip {} failed: {stderr}", args.join(" ")));
        }
        Ok(stdout)
    }

    fn write_rp_filter(path: &PathBuf, value: &str) {
        if path.exists() {
            if let Err(e) = std::fs::write(path, format!("{value}\n")) {
                tracing::warn!("failed to write {} = {}: {}", path.display(), value, e);
            }
        }
    }

    fn read_proc(path: &str) -> Option<String> {
        std::fs::read_to_string(path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub async fn up(&self, plan: RoutingPlan) -> Result<()> {
        plan.validate()?;
        let _guard = self.lock.lock().await;
        {
            let active = self.active.lock().unwrap();
            for (other_key, other) in active.iter() {
                if other_key != &plan.key && other.table == plan.table {
                    return Err(anyhow!(
                        "routing table {} already owned by {} (cannot share across scopes)",
                        plan.table,
                        other_key
                    ));
                }
            }
        }
        let (pre_clean, must_succeed) = plan_up_cmds(&plan);
        for args in pre_clean {
            let _ = Self::run_ip(&args, false).await;
        }
        for args in must_succeed {
            if let Err(e) = Self::run_ip(&args, true).await {
                for clean in plan_down_cmds(&plan) {
                    let _ = Self::run_ip(&clean, false).await;
                }
                return Err(e);
            }
        }

        {
            let mut rp = self.rp.lock().unwrap();
            if active_len(&self.active) == 0 && rp.orig_all.is_none() {
                rp.orig_all = Self::read_proc("/proc/sys/net/ipv4/conf/all/rp_filter")
                    .or(Some("2".to_string()));
                rp.orig_default = Self::read_proc("/proc/sys/net/ipv4/conf/default/rp_filter")
                    .or(Some("0".to_string()));
                Self::write_rp_filter(&PathBuf::from("/proc/sys/net/ipv4/conf/all/rp_filter"), "0");
                Self::write_rp_filter(
                    &PathBuf::from("/proc/sys/net/ipv4/conf/default/rp_filter"),
                    "0",
                );
            }
        }
        Self::write_rp_filter(
            &PathBuf::from(format!("/proc/sys/net/ipv4/conf/{}/rp_filter", plan.device)),
            "0",
        );
        self.active.lock().unwrap().insert(plan.key.clone(), plan);
        Ok(())
    }

    pub async fn down(&self, key: &str) {
        let _guard = self.lock.lock().await;
        self.down_locked(key).await;
        self.restore_rp_if_idle();
    }

    async fn down_locked(&self, key: &str) {
        let plan = self.active.lock().unwrap().remove(key);
        if let Some(p) = plan {
            for args in plan_down_cmds(&p) {
                let _ = Self::run_ip(&args, false).await;
            }
        }
    }

    fn restore_rp_if_idle(&self) {
        if active_len(&self.active) != 0 {
            return;
        }
        let mut rp = self.rp.lock().unwrap();
        if let Some(orig) = rp.orig_all.take() {
            Self::write_rp_filter(
                &PathBuf::from("/proc/sys/net/ipv4/conf/all/rp_filter"),
                &orig,
            );
        }
        if let Some(orig) = rp.orig_default.take() {
            Self::write_rp_filter(
                &PathBuf::from("/proc/sys/net/ipv4/conf/default/rp_filter"),
                &orig,
            );
        }
    }

    pub async fn cleanup_all(&self) {
        let _guard = self.lock.lock().await;
        let keys: Vec<String> = self.active.lock().unwrap().keys().cloned().collect();
        for k in keys {
            self.down_locked(&k).await;
        }
        self.restore_rp_if_idle();
    }
}

fn active_len(m: &std::sync::Mutex<HashMap<String, RoutingPlan>>) -> usize {
    m.lock().unwrap().len()
}

impl RoutingManager {
    /// Remove stale ip rules/routes left by an unclean (e.g. SIGKILL) previous run of our daemon.
    /// Uses ONLY our deterministic priority ranges and validated private tables.
    pub async fn purge_stale_prefs(
        &self,
        main_table: u32,
        main_mark: u32,
        slot_table_base: u32,
        slot_dev_base: u32,
        max_slots: u32,
    ) {
        let _guard = self.lock.lock().await;
        let mut prefs: Vec<u32> = Vec::new();
        for p in 1000..=1002 {
            prefs.push(p);
        }
        for p in 11000..11000 + (max_slots.min(64) + 1) * 3 {
            prefs.push(p);
        }
        for p in 14000..14160 {
            prefs.push(p);
        }
        let _ = main_mark;
        let _ = slot_dev_base;
        for p in prefs {
            let _ = Self::run_ip(
                &["rule".into(), "del".into(), "pref".into(), p.to_string()],
                false,
            )
            .await;
        }
        let mut tables = vec![main_table, main_table + 1];
        for t in slot_table_base..slot_table_base + max_slots.min(64) + 2 {
            tables.push(t);
        }
        for t in 400..442 {
            tables.push(t);
        }
        for t in tables {
            if ensure_safe_table(t).is_ok() {
                let _ = Self::run_ip(
                    &[
                        "route".into(),
                        "flush".into(),
                        "table".into(),
                        t.to_string(),
                    ],
                    false,
                )
                .await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_only_touch_private_tables_and_exact_prefs() {
        let plan = RoutingPlan {
            key: "slot:0".into(),
            device: "tun120".into(),
            table: 200,
            fwmark: 0x200,
            pref_base: 11000,
        };
        plan.validate().unwrap();
        let (pre, must) = plan_up_cmds(&plan);
        let joined = format!("{:?} {:?}", pre, must);
        assert!(joined.contains("11000") && joined.contains("11001") && joined.contains("11002"));
        assert!(joined.contains("0x200"));
        for cmd in pre
            .iter()
            .chain(must.iter())
            .chain(plan_down_cmds(&plan).iter())
        {
            if cmd.first().map(String::as_str) == Some("route") {
                assert!(cmd.contains(&"table".to_string()));
            }
        }
    }

    #[test]
    fn refuses_reserved_and_invalid_devices() {
        let mut p = RoutingPlan {
            key: "x".into(),
            device: "tun0".into(),
            table: 254,
            fwmark: 1,
            pref_base: 1000,
        };
        assert!(p.validate().is_err());
        p.table = 200;
        p.device = "bad name;".into();
        assert!(p.validate().is_err());
    }
}
