use crate::country::country_matches;
use crate::models::{IpTypeMode, Node};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotFilterSpec {
    pub country: String,
    pub ip_type: IpTypeMode,
    pub isp: String,
}

pub fn isp_matches(owner: &str, as_name: &str, asn: &str, isp_filter: &str) -> bool {
    let keywords: Vec<String> = isp_filter
        .split([',', ';'])
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if keywords.is_empty() {
        return true;
    }
    let hay = format!("{owner} {as_name} {asn}").to_ascii_lowercase();
    keywords.iter().any(|kw| hay.contains(kw.as_str()))
}

fn sort_latency(l: u64) -> u64 {
    if l == 0 {
        999_999
    } else {
        l
    }
}

pub fn is_slot_candidate(
    n: &Node,
    used_ids: &HashSet<String>,
    bad_cooldown: &HashMap<String, f64>,
    spec: &SlotFilterSpec,
    now: f64,
) -> bool {
    if n.probe_status != "available" {
        return false;
    }
    if used_ids.contains(&n.id) {
        return false;
    }
    if bad_cooldown
        .get(&n.id)
        .map(|until| *until > now)
        .unwrap_or(false)
    {
        return false;
    }
    if !spec.ip_type.matches(&n.ip_type) {
        return false;
    }
    if !country_matches(&n.country_short, &n.country, &spec.country) {
        return false;
    }
    if !isp_matches(&n.owner, &n.as_name, &n.asn, &spec.isp) {
        return false;
    }
    true
}

pub fn select_slot_nodes<'a>(
    nodes: &'a [Node],
    used_ids: &HashSet<String>,
    bad_cooldown: &HashMap<String, f64>,
    spec: &SlotFilterSpec,
    now: f64,
) -> Vec<&'a Node> {
    let mut pool: Vec<&Node> = nodes
        .iter()
        .filter(|n| is_slot_candidate(n, used_ids, bad_cooldown, spec, now))
        .collect();
    pool.sort_by(|a, b| {
        sort_latency(a.latency_ms)
            .cmp(&sort_latency(b.latency_ms))
            .then_with(|| b.score.cmp(&a.score))
            .then_with(|| a.id.cmp(&b.id))
    });
    pool
}

/// Guli semantics: pinned node is preferred as long as it is `available` and not used by another slot,
/// bypassing country/IP-type/ISP/cooldown filters. Otherwise select best from filtered pool.
pub fn pick_slot_node<'a>(
    nodes: &'a [Node],
    pin_node_id: &str,
    used_ids: &HashSet<String>,
    bad_cooldown: &HashMap<String, f64>,
    spec: &SlotFilterSpec,
    now: f64,
) -> Option<&'a Node> {
    if !pin_node_id.is_empty() && !used_ids.contains(pin_node_id) {
        if let Some(n) = nodes
            .iter()
            .find(|n| n.id == pin_node_id && n.probe_status == "available")
        {
            return Some(n);
        }
    }
    select_slot_nodes(nodes, used_ids, bad_cooldown, spec, now)
        .into_iter()
        .next()
}

/// Pre-filter for background probing/enrichment: country and ISP and known ip_type (unknown allowed through
/// so IP enrichment can decide whether it matches the target IP type).
pub fn matches_loose_slot_filter(
    n: &Node,
    spec: &SlotFilterSpec,
    allow_unknown_ip_type: bool,
) -> bool {
    if !country_matches(&n.country_short, &n.country, &spec.country) {
        return false;
    }
    if !isp_matches(&n.owner, &n.as_name, &n.asn, &spec.isp) {
        return false;
    }
    if allow_unknown_ip_type && (n.ip_type.is_empty() || n.ip_type == "unknown") {
        return true;
    }
    spec.ip_type.matches(&n.ip_type)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_node(id: &str, cc: &str, ip_type: &str, lat: u64, score: i64, owner: &str) -> Node {
        Node {
            id: id.into(),
            country: cc.into(),
            country_short: cc.into(),
            host_name: String::new(),
            ip: "203.0.113.1".into(),
            score,
            ping: 0,
            speed: 0,
            sessions: 0,
            owner: owner.into(),
            asn: String::new(),
            as_name: String::new(),
            location: String::new(),
            ip_type: ip_type.into(),
            quality: String::new(),
            is_proxy: false,
            is_hosting: ip_type == "hosting",
            is_mobile: false,
            geo_country_short: String::new(),
            ip_type_reason: String::new(),
            latency_ms: lat,
            tcp_rtt_ms: 0,
            tcp_rtt_status: String::new(),
            tcp_rtt_at: 0.0,
            probe_exit_ip: String::new(),
            proto: "udp".into(),
            remote_host: "203.0.113.1".into(),
            remote_port: 1194,
            config_file: String::new(),
            config_text: String::new(),
            fetched_at: 0.0,
            probe_status: "available".into(),
            probe_message: String::new(),
            probed_at: 1.0,
        }
    }

    #[test]
    fn hosting_only_vs_residential_only_filters() {
        let nodes = vec![
            sample_node("r1", "JP", "residential", 20, 100, "SoftBank"),
            sample_node("m1", "JP", "mobile", 25, 100, "NTT Mobile"),
            sample_node("h1", "JP", "hosting", 10, 100, "IIJ VPS"),
            sample_node("h2", "KR", "hosting", 5, 100, "KT IDC"),
        ];
        let used = HashSet::new();
        let bad = HashMap::new();
        let hosting_jp = SlotFilterSpec {
            country: "JP".into(),
            ip_type: IpTypeMode::Hosting,
            isp: "".into(),
        };
        let picks = select_slot_nodes(&nodes, &used, &bad, &hosting_jp, 0.0);
        assert_eq!(picks.len(), 1);
        assert_eq!(picks[0].id, "h1");

        let res = SlotFilterSpec {
            country: "JP,KR".into(),
            ip_type: IpTypeMode::Residential,
            isp: "".into(),
        };
        let rp = select_slot_nodes(&nodes, &used, &bad, &res, 0.0);
        assert_eq!(
            rp.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(),
            vec!["r1", "m1"]
        );
    }

    #[test]
    fn pin_bypasses_filters_and_manual_switch_excludes_used_and_cooldown() {
        let nodes = vec![
            sample_node("h1", "US", "hosting", 30, 100, "IDC Corp"),
            sample_node("r1", "JP", "residential", 10, 100, "SoftBank"),
        ];
        let spec = SlotFilterSpec {
            country: "JP".into(),
            ip_type: IpTypeMode::Residential,
            isp: "softbank".into(),
        };
        let used = HashSet::new();
        let bad = HashMap::new();
        // Pin selects US hosting node even though slot wants JP residential SoftBank.
        let pin = pick_slot_node(&nodes, "h1", &used, &bad, &spec, 0.0).unwrap();
        assert_eq!(pin.id, "h1");
        // If pin node is unavailable, fallback picks JP SoftBank.
        let mut n2 = nodes.clone();
        n2[0].probe_status = "unavailable".into();
        let fb = pick_slot_node(&n2, "h1", &used, &bad, &spec, 0.0).unwrap();
        assert_eq!(fb.id, "r1");
        // Cooldown blocks unpinned candidate.
        let mut cd = HashMap::new();
        cd.insert("r1".to_string(), 9999.0);
        assert!(pick_slot_node(&nodes, "", &used, &cd, &spec, 10.0).is_none());
    }
}
