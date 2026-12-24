use std::{
    collections::{HashMap, VecDeque},
    fs::File,
    io::{Read, Seek, SeekFrom},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use chrono::{Local, NaiveDateTime, SecondsFormat, TimeZone, Utc};
use routehub_policy::{Destination, Neighbor, Plan as Policy};
use serde::Serialize;
use tokio::time::{self, MissedTickBehavior};

use crate::{config::Plan, dns::DnsControl};

pub const ACCESS_LOG_FILENAME: &str = "xray-access.log";
const RING_CAPACITY: usize = 500;
const MAX_READ_PER_TICK: usize = 64 * 1024;
const TRUNCATE_THRESHOLD: u64 = 256 * 1024;
const MAX_PARTIAL_LINE: usize = 4 * 1024;
const TAIL_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HitLogEntry {
    pub id: String,
    pub at: String,
    pub domain: String,
    pub port: u16,
    pub proto: String,
    pub client_ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    pub outbound_tag: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_domain_ambiguous: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HitLogSnapshot {
    pub enabled: bool,
    pub pending_restart: bool,
    pub entries: Vec<HitLogEntry>,
}

#[derive(Default)]
struct RingState {
    next_id: u64,
    entries: VecDeque<HitLogEntry>,
}

pub(crate) struct HitLog {
    path: PathBuf,
    pending_restart: AtomicBool,
    ring: Mutex<RingState>,
}

impl HitLog {
    pub(crate) fn new(path: PathBuf, pending_restart: bool) -> Self {
        Self {
            path,
            pending_restart: AtomicBool::new(pending_restart),
            ring: Mutex::new(RingState {
                next_id: 1,
                entries: VecDeque::with_capacity(RING_CAPACITY),
            }),
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn set_pending_restart(&self, pending: bool) {
        self.pending_restart.store(pending, Ordering::Release);
    }

    pub(crate) fn is_pending_restart(&self) -> bool {
        self.pending_restart.load(Ordering::Acquire)
    }

    pub(crate) fn clear(&self) -> usize {
        let mut ring = self
            .ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cleared = ring.entries.len();
        ring.entries.clear();
        cleared
    }

    pub(crate) fn snapshot(
        &self,
        limit: usize,
        search: Option<&str>,
        action: Option<&str>,
        device: Option<&str>,
    ) -> HitLogSnapshot {
        let limit = limit.clamp(1, RING_CAPACITY);
        let search_needle = search
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_ascii_lowercase);
        let action_filter = action
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_ascii_lowercase);
        let device_filter = device
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_ascii_lowercase);
        let pending_restart = self.is_pending_restart();
        let ring = self
            .ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entries = ring
            .entries
            .iter()
            .rev()
            .filter(|entry| {
                action_filter
                    .as_deref()
                    .is_none_or(|act| entry.action.eq_ignore_ascii_case(act))
            })
            .filter(|entry| {
                device_filter.as_deref().is_none_or(|dev| {
                    entry.client_ip.to_ascii_lowercase() == dev
                        || entry
                            .device_id
                            .as_deref()
                            .is_some_and(|id| id.to_ascii_lowercase() == dev)
                        || entry
                            .device_name
                            .as_deref()
                            .is_some_and(|name| name.to_ascii_lowercase().contains(dev))
                })
            })
            .filter(|entry| {
                search_needle.as_deref().is_none_or(|needle| {
                    entry.domain.to_ascii_lowercase().contains(needle)
                        || entry.client_ip.to_ascii_lowercase().contains(needle)
                        || entry.outbound_tag.to_ascii_lowercase().contains(needle)
                        || entry
                            .device_name
                            .as_deref()
                            .is_some_and(|name| name.to_ascii_lowercase().contains(needle))
                        || entry
                            .matched_rule_name
                            .as_deref()
                            .is_some_and(|rule| rule.to_ascii_lowercase().contains(needle))
                        || entry
                            .resolved_domain
                            .as_deref()
                            .is_some_and(|dom| dom.to_ascii_lowercase().contains(needle))
                })
            })
            .take(limit)
            .cloned()
            .collect();
        HitLogSnapshot {
            enabled: !pending_restart,
            pending_restart,
            entries,
        }
    }

    pub(crate) fn ingest_lines(
        &self,
        lines: &[String],
        plan: &Plan,
        policy: &Policy,
        neighbors: &[Neighbor],
        dns: Option<&DnsControl>,
    ) {
        self.ingest_lines_with_lookup(lines, plan, policy, neighbors, |client, ip| {
            dns.and_then(|ctrl| ctrl.lookup_ip(client, ip))
        });
    }

    pub(crate) fn ingest_lines_with_lookup(
        &self,
        lines: &[String],
        plan: &Plan,
        policy: &Policy,
        neighbors: &[Neighbor],
        lookup_ip: impl Fn(Option<IpAddr>, IpAddr) -> Option<(String, bool)>,
    ) {
        if lines.is_empty() {
            return;
        }
        let mut device_by_ip: HashMap<&str, (Option<String>, Option<String>)> = HashMap::new();
        for neighbor in neighbors {
            let id = (!neighbor.mac.is_empty()).then(|| neighbor.mac.clone());
            let name = (!neighbor.label.is_empty()).then(|| neighbor.label.clone());
            device_by_ip.insert(neighbor.address.as_str(), (id, name));
        }
        for device in &plan.devices {
            for addr in &device.addresses {
                let entry = device_by_ip
                    .entry(addr.as_str())
                    .or_insert_with(|| (None, None));
                if !device.mac.is_empty() {
                    entry.0 = Some(device.mac.clone());
                }
                if !device.label.is_empty() {
                    entry.1 = Some(device.label.clone());
                }
            }
        }

        let mut parsed_entries = Vec::with_capacity(lines.len());
        for line in lines {
            let Some(parsed) = parse_access_line(line) else {
                continue;
            };
            let (device_id, device_name) = device_by_ip
                .get(parsed.client_ip.as_str())
                .cloned()
                .unwrap_or((None, None));
            let action = classify_action(&parsed.outbound_tag, plan).to_owned();
            let (resolved_domain, resolved_domain_ambiguous) =
                if let Ok(target_ip) = parsed.domain.parse::<IpAddr>() {
                    let client_addr = parsed.client_ip.parse::<IpAddr>().ok();
                    let found = lookup_ip(client_addr, target_ip)
                        .or_else(|| client_addr.and_then(|_| lookup_ip(None, target_ip)));
                    match found {
                        Some((domain, ambiguous)) => (Some(domain), ambiguous.then_some(true)),
                        None => (None, None),
                    }
                } else {
                    (None, None)
                };
            // NEVER feed resolved_domain into policy.evaluate() — always evaluate with actual
            // parsed.domain so matched_rule_name accurately reflects what Xray matched.
            let dest = Destination {
                host: parsed.domain.clone(),
                network: parsed.proto.clone(),
                port: parsed.port,
                client_ip: parsed.client_ip.clone(),
                client_mac: device_id.clone().unwrap_or_default(),
                ..Destination::default()
            };
            let (matched_rule_id, matched_rule_name) = match policy.evaluate(&dest) {
                Ok(decision) if !decision.rule.is_empty() => {
                    (Some(decision.rule.clone()), Some(decision.rule))
                }
                _ => (None, None),
            };
            parsed_entries.push(HitLogEntry {
                id: String::new(),
                at: parsed.at,
                domain: parsed.domain,
                port: parsed.port,
                proto: parsed.proto,
                client_ip: parsed.client_ip,
                device_id,
                device_name,
                outbound_tag: parsed.outbound_tag,
                action,
                matched_rule_id,
                matched_rule_name,
                resolved_domain,
                resolved_domain_ambiguous,
            });
        }
        if parsed_entries.is_empty() {
            return;
        }
        let mut ring = self
            .ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for mut entry in parsed_entries {
            entry.id = ring.next_id.to_string();
            ring.next_id = ring.next_id.saturating_add(1);
            if ring.entries.len() == RING_CAPACITY {
                ring.entries.pop_front();
            }
            ring.entries.push_back(entry);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ParsedAccessLine {
    pub at: String,
    pub client_ip: String,
    pub proto: String,
    pub domain: String,
    pub port: u16,
    pub inbound_tag: String,
    pub outbound_tag: String,
}

fn split_host_port(value: &str) -> Option<(&str, u16)> {
    if let Some(rest) = value.strip_prefix('[') {
        let (host, port_part) = rest.split_once("]:")?;
        let port = port_part.parse::<u16>().ok()?;
        return (!host.is_empty() && port > 0).then_some((host, port));
    }
    let (host, port_part) = value.rsplit_once(':')?;
    let port = port_part.parse::<u16>().ok()?;
    (!host.is_empty() && port > 0).then_some((host, port))
}

fn parse_xray_timestamp(prefix: &str) -> Option<String> {
    parse_xray_timestamp_in_tz(prefix, &Local)
}

fn parse_xray_timestamp_in_tz<Tz: TimeZone>(prefix: &str, tz: &Tz) -> Option<String> {
    let trimmed = prefix.trim();
    if trimmed.is_empty() {
        return None;
    }
    for fmt in [
        "%Y/%m/%d %H:%M:%S%.f",
        "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            let dt = tz
                .from_local_datetime(&naive)
                .earliest()
                .or_else(|| tz.from_local_datetime(&naive).latest())
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(Utc::now);
            return Some(dt.to_rfc3339_opts(SecondsFormat::Millis, true));
        }
    }
    None
}

pub(crate) fn parse_access_line(line: &str) -> Option<ParsedAccessLine> {
    let line = line.trim();
    let (prefix, after_from) = if let Some(rest) = line.strip_prefix("from ") {
        ("", rest)
    } else {
        line.split_once(" from ")?
    };
    let (client_raw, after_accepted) = after_from.split_once(" accepted ")?;
    let client_raw = client_raw.trim();
    let client_addr = client_raw
        .strip_prefix("tcp:")
        .or_else(|| client_raw.strip_prefix("udp:"))
        .unwrap_or(client_raw);
    let (client_ip, _) = split_host_port(client_addr)?;

    let (target_raw, bracket_rest) = after_accepted.split_once(" [")?;
    let (proto, target_addr) = target_raw.trim().split_once(':')?;
    let proto_lower = proto.to_ascii_lowercase();
    if !matches!(proto_lower.as_str(), "tcp" | "udp") {
        return None;
    }
    let (host_raw, port) = split_host_port(target_addr)?;
    let domain = host_raw.trim_end_matches('.').to_ascii_lowercase();

    let (route_inside, _) = bracket_rest.split_once(']')?;
    let (inbound_raw, outbound_raw) = route_inside
        .split_once("->")
        .or_else(|| route_inside.split_once(">>"))?;
    let inbound_tag = inbound_raw.trim();
    let outbound_tag = outbound_raw.trim();
    if inbound_tag.is_empty() || outbound_tag.is_empty() {
        return None;
    }
    // Filter out internal health-probe traffic completely.
    if inbound_tag == "routehub-vpn-health" {
        return None;
    }

    let at = parse_xray_timestamp(prefix)
        .unwrap_or_else(|| Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true));
    Some(ParsedAccessLine {
        at,
        client_ip: client_ip.to_owned(),
        proto: proto_lower,
        domain,
        port,
        inbound_tag: inbound_tag.to_owned(),
        outbound_tag: outbound_tag.to_owned(),
    })
}

pub(crate) fn classify_action(outbound_tag: &str, plan: &Plan) -> &'static str {
    match outbound_tag {
        "direct" => "direct",
        "@block" | "block" => "block",
        "zapret" => "zapret",
        "@vpn" => "vpn",
        tag if tag.starts_with("@rh/member/")
            || tag.starts_with("@rh/group/")
            || plan.profiles.iter().any(|p| p.id == tag)
            || plan.exit_groups.iter().any(|g| g.id == tag) =>
        {
            "vpn"
        }
        _ => "other",
    }
}

#[derive(Default)]
pub(crate) struct TailCursor {
    cursor: u64,
    partial: Vec<u8>,
}

impl TailCursor {
    pub(crate) fn read_chunk(&mut self, path: &Path) -> Vec<String> {
        let Ok(mut file) = File::open(path) else {
            self.cursor = 0;
            self.partial.clear();
            return Vec::new();
        };
        let Ok(meta) = file.metadata() else {
            return Vec::new();
        };
        let len = meta.len();
        if len < self.cursor {
            self.cursor = 0;
            self.partial.clear();
        }
        let mut lines = Vec::new();
        if len > self.cursor && file.seek(SeekFrom::Start(self.cursor)).is_ok() {
            let mut chunk =
                Vec::with_capacity((len - self.cursor).min(MAX_READ_PER_TICK as u64) as usize);
            if let Ok(read_bytes) = file
                .by_ref()
                .take(MAX_READ_PER_TICK as u64)
                .read_to_end(&mut chunk)
                && read_bytes > 0
            {
                self.cursor += read_bytes as u64;
                let mut combined = Vec::with_capacity(self.partial.len() + chunk.len());
                combined.extend_from_slice(&self.partial);
                combined.extend_from_slice(&chunk);
                self.partial.clear();
                let mut start = 0;
                for (idx, &byte) in combined.iter().enumerate() {
                    if byte == b'\n' {
                        let slice = &combined[start..idx];
                        if !slice.is_empty() {
                            lines.push(String::from_utf8_lossy(slice).into_owned());
                        }
                        start = idx + 1;
                    }
                }
                if start < combined.len() {
                    let tail = &combined[start..];
                    if tail.len() <= MAX_PARTIAL_LINE {
                        self.partial.extend_from_slice(tail);
                    }
                }
            }
        }
        if len > TRUNCATE_THRESHOLD
            && let Ok(writable) = File::options().write(true).open(path)
            && writable.set_len(0).is_ok()
        {
            self.cursor = 0;
            self.partial.clear();
        }
        lines
    }
}

pub(crate) async fn run_tailer(app: Arc<crate::server::App>) {
    let mut ticker = time::interval(TAIL_INTERVAL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let cursor = Arc::new(Mutex::new(TailCursor::default()));
    let path = app.hit_log.path().to_path_buf();
    loop {
        ticker.tick().await;
        let path_clone = path.clone();
        let cursor_clone = Arc::clone(&cursor);
        let lines = tokio::task::spawn_blocking(move || {
            let mut guard = cursor_clone
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.read_chunk(&path_clone)
        })
        .await
        .unwrap_or_default();
        if lines.is_empty() {
            continue;
        }
        let snapshot = app.snapshot();
        let neighbors = if app.capture_active {
            app.topology
                .snapshot(&snapshot.plan, true)
                .await
                .neighbors()
                .to_vec()
        } else {
            Vec::new()
        };
        app.hit_log.ingest_lines(
            &lines,
            &snapshot.plan,
            &snapshot.policy,
            &neighbors,
            Some(&app.dns),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geo_cache::GeoCache;
    use routehub_policy::{Device, Rule};
    use routehub_subscriptions::Profile;
    use std::io::Write;

    #[test]
    fn parses_xray_access_lines_and_filters_health_probes() {
        let parsed = parse_access_line(
            "2026/12/23 21:00:01.250000 from 192.168.1.42:54321 accepted tcp:YouTube.com.:443 [lan-transparent -> vpn-nl]",
        )
        .unwrap();
        assert_eq!(
            parsed.at,
            parse_xray_timestamp_in_tz("2026/12/23 21:00:01.250000", &Local).unwrap()
        );
        assert_eq!(parsed.client_ip, "192.168.1.42");
        assert_eq!(parsed.proto, "tcp");
        assert_eq!(parsed.domain, "youtube.com");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.inbound_tag, "lan-transparent");
        assert_eq!(parsed.outbound_tag, "vpn-nl");

        // Xray v26+ prefixed client proto + ipv6 + >> arrow + trailing email
        let v6 = parse_access_line(
            "2026/12/23 21:00:02 from tcp:[::1]:12345 accepted udp:[2001:db8::1]:443 [local-socks >> @block] email: test",
        )
        .unwrap();
        assert_eq!(v6.client_ip, "::1");
        assert_eq!(v6.proto, "udp");
        assert_eq!(v6.domain, "2001:db8::1");
        assert_eq!(v6.port, 443);
        assert_eq!(v6.outbound_tag, "@block");

        // Health probe entries MUST be filtered out.
        assert!(
            parse_access_line(
                "2026/12/23 21:00:03 from 127.0.0.1:41000 accepted tcp:www.gstatic.com:443 [routehub-vpn-health -> vpn-nl]"
            )
            .is_none()
        );
    }

    #[test]
    fn tail_cursor_bounds_reads_resets_on_truncation_and_auto_truncates_over_256k() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(ACCESS_LOG_FILENAME);
        let mut cursor = TailCursor::default();

        // Missing file -> empty
        assert!(cursor.read_chunk(&path).is_empty());

        // Write 2 lines and read them
        {
            let mut f = File::create(&path).unwrap();
            writeln!(
                f,
                "2026/12/23 21:00:01 from 192.168.1.10:1000 accepted tcp:one.example:443 [lan-transparent -> direct]"
            )
            .unwrap();
            writeln!(
                f,
                "2026/12/23 21:00:02 from 192.168.1.10:1001 accepted tcp:two.example:443 [lan-transparent -> direct]"
            )
            .unwrap();
        }
        let first = cursor.read_chunk(&path);
        assert_eq!(first.len(), 2);
        assert!(cursor.read_chunk(&path).is_empty());

        // Simulate external truncation (len < cursor)
        std::fs::write(
            &path,
            "2026/12/23 21:00:03 from 192.168.1.10:1002 accepted tcp:three.example:443 [lan-transparent -> direct]\n",
        )
        .unwrap();
        let after_reset = cursor.read_chunk(&path);
        assert_eq!(after_reset.len(), 1);
        assert!(after_reset[0].contains("three.example"));

        // Write > 256 KiB -> single tick reads <= 64 KiB AND auto-truncates file to 0
        {
            let mut f = File::create(&path).unwrap();
            let line = "2026/12/23 21:00:04 from 192.168.1.10:1003 accepted tcp:bulk.example:443 [lan-transparent -> direct]\n";
            for _ in 0..3000 {
                f.write_all(line.as_bytes()).unwrap();
            }
        }
        assert!(std::fs::metadata(&path).unwrap().len() > TRUNCATE_THRESHOLD);
        let bulk = cursor.read_chunk(&path);
        assert!(!bulk.is_empty());
        assert!(bulk.len() * 100 <= MAX_READ_PER_TICK + 200);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        assert_eq!(cursor.cursor, 0);
    }

    #[test]
    fn hit_log_ring_caps_at_500_enriches_device_and_rule_and_filters() {
        let dir = tempfile::tempdir().unwrap();
        let log = HitLog::new(dir.path().join(ACCESS_LOG_FILENAME), false);
        let plan = Plan {
            profiles: vec![Profile {
                id: "vpn-nl".into(),
                protocol: "vless".into(),
                uri: "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443".into(),
                ..Default::default()
            }],
            rules: vec![Rule {
                name: "Work VPN".into(),
                domain: "work.example".into(),
                target: "vpn-nl".into(),
                ..Default::default()
            }],
            devices: vec![Device {
                mac: "aa:bb:cc:dd:ee:ff".into(),
                label: "MacBook".into(),
                addresses: vec!["192.168.1.42".into()],
                mode: "inherit".into(),
                ..Default::default()
            }],
            ..Plan::default()
        };
        let policy = plan.policy(false, None, &GeoCache::default()).unwrap();

        let mut lines = Vec::new();
        for i in 0..520 {
            lines.push(format!(
                "2026/12/23 21:00:01 from 192.168.1.42:{} accepted tcp:sub{i}.work.example:443 [lan-transparent -> vpn-nl]",
                10000 + i
            ));
        }
        log.ingest_lines(&lines, &plan, &policy, &[], None);
        let snap = log.snapshot(500, None, None, None);
        assert!(snap.enabled);
        assert!(!snap.pending_restart);
        assert_eq!(snap.entries.len(), 500);
        assert_eq!(snap.entries[0].domain, "sub519.work.example");
        assert_eq!(snap.entries[0].action, "vpn");
        assert_eq!(
            snap.entries[0].device_id.as_deref(),
            Some("aa:bb:cc:dd:ee:ff")
        );
        assert_eq!(snap.entries[0].device_name.as_deref(), Some("MacBook"));
        assert_eq!(
            snap.entries[0].matched_rule_name.as_deref(),
            Some("Work VPN")
        );

        let filtered = log.snapshot(10, Some("sub519"), Some("vpn"), Some("MacBook"));
        assert_eq!(filtered.entries.len(), 1);
        assert_eq!(log.clear(), 500);
        assert!(log.snapshot(10, None, None, None).entries.is_empty());
    }

    #[test]
    fn hit_log_entry_omits_none_optional_fields_in_json() {
        let minimal = HitLogEntry {
            id: "1".into(),
            at: "2026-12-23T21:00:00Z".into(),
            domain: "example.com".into(),
            port: 443,
            proto: "tcp".into(),
            client_ip: "192.168.1.10".into(),
            device_id: None,
            device_name: None,
            outbound_tag: "direct".into(),
            action: "direct".into(),
            matched_rule_id: None,
            matched_rule_name: None,
            resolved_domain: None,
            resolved_domain_ambiguous: None,
        };
        let value = serde_json::to_value(&minimal).unwrap();
        let obj = value.as_object().unwrap();
        assert!(!obj.contains_key("deviceId"));
        assert!(!obj.contains_key("deviceName"));
        assert!(!obj.contains_key("matchedRuleId"));
        assert!(!obj.contains_key("matchedRuleName"));
        assert!(!obj.contains_key("resolvedDomain"));
        assert!(!obj.contains_key("resolvedDomainAmbiguous"));

        let enriched = HitLogEntry {
            device_id: Some("aa:bb:cc:dd:ee:ff".into()),
            device_name: Some("Phone".into()),
            matched_rule_id: Some("r1".into()),
            matched_rule_name: Some("VPN rule".into()),
            resolved_domain: Some("cdn.example.com".into()),
            resolved_domain_ambiguous: Some(true),
            ..minimal
        };
        let enriched_val = serde_json::to_value(&enriched).unwrap();
        let enriched_obj = enriched_val.as_object().unwrap();
        assert_eq!(enriched_obj["deviceId"], "aa:bb:cc:dd:ee:ff");
        assert_eq!(enriched_obj["deviceName"], "Phone");
        assert_eq!(enriched_obj["matchedRuleId"], "r1");
        assert_eq!(enriched_obj["matchedRuleName"], "VPN rule");
        assert_eq!(enriched_obj["resolvedDomain"], "cdn.example.com");
        assert_eq!(enriched_obj["resolvedDomainAmbiguous"], true);
    }

    #[test]
    fn xray_timestamp_converts_fixed_offset_to_utc_deterministically() {
        let plus3 = chrono::FixedOffset::east_opt(3 * 3600).unwrap();
        let minus5 = chrono::FixedOffset::west_opt(5 * 3600).unwrap();
        assert_eq!(
            parse_xray_timestamp_in_tz("2026/12/23 21:00:01.250000", &plus3).as_deref(),
            Some("2026-12-23T18:00:01.250Z")
        );
        assert_eq!(
            parse_xray_timestamp_in_tz("2026/12/23 21:00:01.250000", &minus5).as_deref(),
            Some("2026-12-24T02:00:01.250Z")
        );
    }

    #[test]
    fn hit_log_reverse_ip_enrichment_never_fakes_matched_rule_and_is_searchable() {
        let dir = tempfile::tempdir().unwrap();
        let log = HitLog::new(dir.path().join(ACCESS_LOG_FILENAME), false);
        let plan = Plan {
            profiles: vec![Profile {
                id: "vpn-nl".into(),
                protocol: "vless".into(),
                uri: "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443".into(),
                ..Default::default()
            }],
            rules: vec![Rule {
                name: "Domain Only Rule".into(),
                domain: "video.example".into(),
                target: "vpn-nl".into(),
                ..Default::default()
            }],
            ..Plan::default()
        };
        let policy = plan.policy(false, None, &GeoCache::default()).unwrap();

        let lines = vec![
            "2026/12/23 21:00:01 from 192.168.1.42:55000 accepted tcp:93.184.216.34:443 [lan-transparent -> direct]".to_owned(),
            "2026/12/23 21:00:02 from 192.168.1.99:55001 accepted tcp:93.184.216.34:443 [lan-transparent -> direct]".to_owned(),
        ];
        log.ingest_lines_with_lookup(&lines, &plan, &policy, &[], |client, ip| {
            let target: IpAddr = "93.184.216.34".parse().unwrap();
            if ip != target {
                return None;
            }
            match client {
                Some(c) if c == "192.168.1.42".parse::<IpAddr>().unwrap() => {
                    Some(("video.example".into(), false))
                }
                None => Some(("shared.example".into(), true)),
                _ => None,
            }
        });

        let snap = log.snapshot(10, None, None, None);
        assert_eq!(snap.entries.len(), 2);

        // Client .99 missed client-scoped key and fell back to (None, ip) with ambiguity=true
        assert_eq!(snap.entries[0].client_ip, "192.168.1.99");
        assert_eq!(
            snap.entries[0].resolved_domain.as_deref(),
            Some("shared.example")
        );
        assert_eq!(snap.entries[0].resolved_domain_ambiguous, Some(true));

        // Client .42 matched client-scoped key ("video.example", false),
        // AND matched_rule_name MUST remain None (never evaluated with resolved_domain!)
        assert_eq!(snap.entries[1].client_ip, "192.168.1.42");
        assert_eq!(
            snap.entries[1].resolved_domain.as_deref(),
            Some("video.example")
        );
        assert_eq!(snap.entries[1].resolved_domain_ambiguous, None);
        assert_eq!(snap.entries[1].matched_rule_name, None);

        // Search filter matches resolved_domain
        let found = log.snapshot(10, Some("video.example"), None, None);
        assert_eq!(found.entries.len(), 1);
        assert_eq!(found.entries[0].client_ip, "192.168.1.42");
    }
}
