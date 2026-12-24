use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum IpTypeMode {
    #[default]
    All,
    Residential,
    Hosting,
}

impl IpTypeMode {
    pub fn matches(&self, ip_type: &str) -> bool {
        match self {
            IpTypeMode::All => true,
            IpTypeMode::Residential => matches!(ip_type, "residential" | "mobile"),
            IpTypeMode::Hosting => ip_type == "hosting",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            IpTypeMode::All => "不限",
            IpTypeMode::Residential => "住宅/移动",
            IpTypeMode::Hosting => "机房",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub country: String,
    pub country_short: String,
    pub host_name: String,
    pub ip: String,
    pub score: i64,
    pub ping: i64,
    pub speed: u64,
    pub sessions: i64,
    pub owner: String,
    pub asn: String,
    pub as_name: String,
    pub location: String,
    pub ip_type: String,
    pub quality: String,
    pub is_proxy: bool,
    pub is_hosting: bool,
    pub is_mobile: bool,
    pub geo_country_short: String,
    pub ip_type_reason: String,
    pub latency_ms: u64,
    /// Real TCP handshake RTT measured from this server to node host:port (0 if untested/unreachable).
    #[serde(default)]
    pub tcp_rtt_ms: u64,
    /// "", "ok", "fail" or "udp".
    #[serde(default)]
    pub tcp_rtt_status: String,
    #[serde(default)]
    pub tcp_rtt_at: f64,
    pub probe_exit_ip: String,
    pub proto: String,
    pub remote_host: String,
    pub remote_port: u16,
    pub config_file: String,
    #[serde(default, skip_serializing)]
    pub config_text: String,
    pub fetched_at: f64,
    pub probe_status: String,
    pub probe_message: String,
    pub probed_at: f64,
}

impl Node {
    pub fn is_available(&self) -> bool {
        self.probe_status == "available"
    }

    pub fn transport_is_tcp(&self) -> bool {
        self.proto.to_ascii_lowercase().contains("tcp")
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SlotView {
    pub slot: u32,
    pub active: bool,
    pub paused: bool,
    pub device: String,
    pub table: u32,
    pub port: u16,
    pub status: String,
    pub node_id: String,
    pub country: String,
    pub country_short: String,
    pub ip: String,
    pub exit_ip: String,
    pub ip_type: String,
    pub location: String,
    pub owner: String,
    pub latency_ms: u64,
    pub egress_ok: bool,
    pub pinned: bool,
    pub pin_node_id: String,
    pub message: String,
    pub since: f64,
    pub effective_country: String,
    pub effective_ip_type: IpTypeMode,
    pub effective_isp: String,
    pub proxy_host: String,
    pub socks5_url: String,
}

#[derive(Debug, Clone)]
pub struct SlotLive {
    pub slot: u32,
    pub status: String,
    pub node_id: String,
    pub country: String,
    pub country_short: String,
    pub ip: String,
    pub exit_ip: String,
    pub ip_type: String,
    pub location: String,
    pub owner: String,
    pub latency_ms: u64,
    pub egress_ok: bool,
    pub message: String,
    pub since: f64,
    pub fail_count: u32,
}

impl SlotLive {
    pub fn pending(slot: u32, message: impl Into<String>) -> Self {
        Self {
            slot,
            status: "pending".to_string(),
            node_id: String::new(),
            country: String::new(),
            country_short: String::new(),
            ip: String::new(),
            exit_ip: String::new(),
            ip_type: String::new(),
            location: String::new(),
            owner: String::new(),
            latency_ms: 0,
            egress_ok: false,
            message: message.into(),
            since: now_ts(),
            fail_count: 0,
        }
    }

    pub fn from_node(slot: u32, status: &str, n: &Node, message: &str) -> Self {
        Self {
            slot,
            status: status.to_string(),
            node_id: n.id.clone(),
            country: n.country.clone(),
            country_short: n.country_short.clone(),
            ip: if n.ip.is_empty() {
                n.remote_host.clone()
            } else {
                n.ip.clone()
            },
            exit_ip: n.probe_exit_ip.clone(),
            ip_type: n.ip_type.clone(),
            location: n.location.clone(),
            owner: n.owner.clone(),
            latency_ms: n.latency_ms,
            egress_ok: false,
            message: message.to_string(),
            since: now_ts(),
            fail_count: 0,
        }
    }
}

pub fn now_ts() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn safe_name(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    out
}
