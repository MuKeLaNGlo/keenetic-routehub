use std::{
    collections::{BTreeSet, VecDeque},
    fmt, io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::{
    net::TcpListener,
    sync::watch,
    time::{self, MissedTickBehavior},
};
use url::Url;

use crate::{
    alerts::{AlertDispatcher, AlertKind},
    config::Plan,
    exit_groups::resolve_group_target_with_profiles,
    runtime::Selected,
};

const HEALTH_INTERVAL_SECS: u64 = 120;
const HISTORY_LIMIT: usize = 720; // 720 * 120s = 24h
const HISTORY_WINDOW_SECS: i64 = 86_400;

#[derive(Clone)]
pub struct SocksFallback {
    pub address: SocketAddrV4,
    pub user: String,
    pub password: String,
}

impl fmt::Debug for SocksFallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocksFallback")
            .field("address", &self.address)
            .field("user", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

impl SocksFallback {
    pub fn proxy_url(&self) -> Result<Url> {
        ensure!(
            self.address.ip().is_loopback() && self.address.port() != 0,
            "SOCKS5 fallback должен слушать loopback"
        );
        ensure!(
            !self.user.is_empty() && !self.password.is_empty(),
            "SOCKS5 fallback требует учётные данные"
        );
        let mut url = Url::parse(&format!("socks5h://{}", self.address))?;
        url.set_username(&self.user)
            .map_err(|_| anyhow::anyhow!("некорректный логин SOCKS5"))?;
        url.set_password(Some(&self.password))
            .map_err(|_| anyhow::anyhow!("некорректный пароль SOCKS5"))?;
        Ok(url)
    }

    pub fn as_subscription_proxy(&self) -> routehub_subscriptions::SocksProxy {
        routehub_subscriptions::SocksProxy {
            address: self.address,
            username: self.user.clone(),
            password: self.password.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PingSample {
    pub at: DateTime<Utc>,
    pub profile_id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnHistorySummary {
    pub sample_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime24h_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avg_latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p95_latency_ms: Option<u64>,
    pub outages24h: u32,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnHistorySnapshot {
    pub samples: Vec<PingSample>,
    #[serde(flatten)]
    pub summary: VpnHistorySummary,
}

#[derive(Default)]
struct PingRing {
    samples: VecDeque<PingSample>,
}

impl PingRing {
    fn push(&mut self, sample: PingSample) {
        let cutoff = sample.at - chrono::TimeDelta::seconds(HISTORY_WINDOW_SECS);
        while self.samples.len() >= HISTORY_LIMIT
            || self.samples.front().is_some_and(|old| old.at < cutoff)
        {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }

    fn summary(&self) -> VpnHistorySummary {
        let total = self.samples.len();
        if total == 0 {
            return VpnHistorySummary::default();
        }
        let mut ok_count = 0usize;
        let mut latencies: Vec<u64> = Vec::with_capacity(total);
        let mut outages = 0u32;
        let mut in_outage = false;

        for sample in &self.samples {
            if sample.ok {
                ok_count += 1;
                if let Some(ms) = sample.latency_ms {
                    latencies.push(ms);
                }
                in_outage = false;
            } else if !in_outage {
                outages = outages.saturating_add(1);
                in_outage = true;
            }
        }

        let uptime24h_pct = Some(((ok_count as f64 / total as f64) * 10_000.0).round() / 100.0);
        let (avg_latency_ms, p95_latency_ms) = if latencies.is_empty() {
            (None, None)
        } else {
            let sum: u128 = latencies.iter().map(|&v| u128::from(v)).sum();
            let avg = (sum / latencies.len() as u128) as u64;
            latencies.sort_unstable();
            let idx = ((latencies.len() * 95).div_ceil(100)).saturating_sub(1);
            let p95 = latencies[idx.min(latencies.len() - 1)];
            (Some(avg), Some(p95))
        };

        VpnHistorySummary {
            sample_count: total,
            uptime24h_pct,
            avg_latency_ms,
            p95_latency_ms,
            outages24h: outages,
        }
    }

    fn snapshot(&self) -> VpnHistorySnapshot {
        VpnHistorySnapshot {
            samples: self.samples.iter().cloned().collect(),
            summary: self.summary(),
        }
    }
}

pub struct Health {
    address: SocketAddrV4,
    user: String,
    password: String,
    selection: watch::Sender<Option<Active>>,
    latest: RwLock<Option<Value>>,
    history: Mutex<PingRing>,
}

#[derive(Clone, PartialEq, Eq)]
struct Active {
    id: String,
    group: bool,
}

impl Health {
    pub async fn reserve(avoid: &[u16]) -> Result<(Self, TcpListener)> {
        for _ in 0..8 {
            let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let SocketAddr::V4(address) = reservation.local_addr()? else {
                continue;
            };
            if avoid.contains(&address.port()) {
                continue;
            }
            let mut nonce = [0u8; 32];
            getrandom::fill(&mut nonce).map_err(|error| io::Error::other(error.to_string()))?;
            return Ok((
                Self {
                    address,
                    user: hex::encode(&nonce[..8]),
                    password: hex::encode(&nonce[8..]),
                    selection: watch::channel(None).0,
                    latest: RwLock::new(None),
                    history: Mutex::new(PingRing::default()),
                },
                reservation,
            ));
        }
        anyhow::bail!("не удалось зарезервировать порт проверки VPN");
    }

    pub fn from_adopted(port: u16, user: String, password: String) -> Option<Self> {
        if port == 0 || user.is_empty() || password.is_empty() {
            return None;
        }
        Some(Self {
            address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
            user,
            password,
            selection: watch::channel(None).0,
            latest: RwLock::new(None),
            history: Mutex::new(PingRing::default()),
        })
    }

    pub fn credentials(&self) -> (u16, &str, &str) {
        (self.address.port(), &self.user, &self.password)
    }

    pub fn socks_fallback(&self) -> Option<SocksFallback> {
        if self.selection.borrow().is_none()
            || !self.address.ip().is_loopback()
            || self.address.port() == 0
            || self.user.is_empty()
            || self.password.is_empty()
        {
            return None;
        }
        Some(SocksFallback {
            address: self.address,
            user: self.user.clone(),
            password: self.password.clone(),
        })
    }

    pub fn append_config(&self, config: &mut Value, plan: &Plan) -> Result<()> {
        const ID: &str = "routehub-vpn-health";
        let now = Utc::now();
        let resolved_health = if plan.health_target.is_empty() {
            ""
        } else {
            resolve_group_target_with_profiles(
                &plan.health_target,
                &plan.exit_groups,
                &plan.exit_group_active,
                &plan.profiles,
                now,
            )
        };
        let selected = (!resolved_health.is_empty())
            .then(|| {
                plan.profiles
                    .iter()
                    .find(|profile| profile.id == resolved_health && !profile.is_paused(now))
            })
            .flatten();
        let route = match selected {
            Some(profile) if profile.xray_group.is_some() => {
                let tag = format!("@rh/group/{}", profile.id);
                ensure!(
                    config["routing"]["balancers"]
                        .as_array()
                        .is_some_and(|list| list.iter().any(|entry| entry["tag"] == tag)),
                    "активная группа VPN отсутствует в Xray"
                );
                json!({"type":"field","inboundTag":[ID],"balancerTag":tag})
            }
            Some(profile) => {
                ensure!(
                    config["outbounds"]
                        .as_array()
                        .is_some_and(|list| list.iter().any(|entry| entry["tag"] == profile.id)),
                    "активный выход VPN отсутствует в Xray"
                );
                json!({"type":"field","inboundTag":[ID],"outboundTag":profile.id})
            }
            None => json!({"type":"field","inboundTag":[ID],"outboundTag":"@block"}),
        };

        // Pre-populate deterministic SOCKS5 accounts (`user: "m:<profile_id>"`) and per-member
        // routing rules behind Rule 0 SSRF `@block` for every pre-materialized exit-group member.
        // Because `inbounds` and `outbounds` stay invariant across active-member switches,
        // `Engine::can_reload_rules()` stays true for <50ms zero-downtime `xray api adrules`.
        let mut accounts = vec![json!({"user": self.user, "pass": self.password})];
        let mut member_rules = Vec::new();
        let member_ids: BTreeSet<&str> = plan
            .exit_groups
            .iter()
            .flat_map(|g| g.member_ids.iter().map(String::as_str))
            .collect();
        for member_id in member_ids {
            let Some(profile) = plan.profiles.iter().find(|p| p.id == member_id) else {
                continue;
            };
            let user = format!("m:{member_id}");
            if profile.xray_group.is_some() {
                let tag = format!("@rh/group/{member_id}");
                if config["routing"]["balancers"]
                    .as_array()
                    .is_some_and(|list| list.iter().any(|entry| entry["tag"] == tag))
                {
                    accounts.push(json!({"user": user, "pass": self.password}));
                    member_rules.push(json!({
                        "type": "field",
                        "inboundTag": [ID],
                        "user": [user],
                        "balancerTag": tag,
                    }));
                }
            } else if config["outbounds"]
                .as_array()
                .is_some_and(|list| list.iter().any(|entry| entry["tag"] == member_id))
            {
                accounts.push(json!({"user": user, "pass": self.password}));
                member_rules.push(json!({
                    "type": "field",
                    "inboundTag": [ID],
                    "user": [user],
                    "outboundTag": member_id,
                }));
            }
        }

        config["inbounds"]
            .as_array_mut()
            .expect("Xray inbounds")
            .push(json!({
                "tag":ID,"listen":"127.0.0.1","port":self.address.port(),"protocol":"socks",
                "settings":{"auth":"password","accounts":accounts,"udp":false}
            }));
        // SSRF guard: block private, loopback, link-local, and CGNAT destinations
        // on routehub-vpn-health ahead of per-member and VPN routes so socks5h://
        // fallback and member probes can never dial internal router or LAN addresses.
        let ssrf_block = json!({
            "type": "field",
            "inboundTag": [ID],
            "ip": [
                "127.0.0.0/8",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "100.64.0.0/10",
                "::1/128",
                "fc00::/7",
                "fe80::/10"
            ],
            "outboundTag": "@block"
        });
        let rules = config["routing"]["rules"]
            .as_array_mut()
            .expect("Xray route rules");
        rules.insert(0, route);
        for rule in member_rules.into_iter().rev() {
            rules.insert(0, rule);
        }
        rules.insert(0, ssrf_block);
        Ok(())
    }

    pub fn select(&self, choice: Option<(&Selected, &Plan)>) {
        let now = Utc::now();
        let next = choice
            .filter(|(choice, _)| choice.vpn)
            .and_then(|(choice, plan)| {
                let resolved = resolve_group_target_with_profiles(
                    &choice.profile,
                    &plan.exit_groups,
                    &plan.exit_group_active,
                    &plan.profiles,
                    now,
                );
                plan.profiles
                    .iter()
                    .find(|profile| profile.id == resolved && !profile.is_paused(now))
                    .map(|profile| Active {
                        id: profile.id.clone(),
                        group: profile.xray_group.is_some(),
                    })
            });
        *self
            .latest
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        self.selection.send_replace(next);
    }

    pub fn status(&self) -> Option<Value> {
        self.latest
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn record_sample(&self, sample: PingSample) {
        self.history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(sample);
    }

    pub fn history_snapshot(&self) -> VpnHistorySnapshot {
        self.history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot()
    }

    pub fn history_summary(&self) -> VpnHistorySummary {
        self.history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .summary()
    }

    pub async fn verify(&self, group: bool) -> bool {
        matches!(
            routehub_subscriptions::probe_socks_https(
                self.address,
                &self.user,
                &self.password,
                group
            )
            .await,
            Some((204, _))
        )
    }

    pub async fn probe_member(&self, profile_id: &str, group: bool) -> Option<(u16, u128)> {
        let user = format!("m:{profile_id}");
        routehub_subscriptions::probe_socks_https(self.address, &user, &self.password, group).await
    }

    pub async fn run(&self, alerts: Option<Arc<AlertDispatcher>>) {
        let mut selected = self.selection.subscribe();
        let mut ticker = time::interval(Duration::from_secs(HEALTH_INTERVAL_SECS));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut last_ok: Option<bool> = None;
        loop {
            tokio::select! {
                _ = ticker.tick() => {},
                ready = selected.changed() => {
                    if ready.is_err() { return; }
                    last_ok = None;
                }
            }
            let Some(active) = selected.borrow_and_update().clone() else {
                last_ok = None;
                continue;
            };
            let result = tokio::select! {
                result = routehub_subscriptions::probe_socks_https(self.address, &self.user, &self.password, active.group) => result,
                _ = selected.changed() => {
                    last_ok = None;
                    ticker.reset_immediately();
                    continue;
                },
            };
            let at = Utc::now();
            let (ok, latency_ms, status) = match result {
                Some((204, ms)) => (
                    true,
                    Some(ms.min(u64::MAX as u128) as u64),
                    json!({"status":"verified","latencyMs":ms,"checkedAt":at,
                        "message":"Контрольный HTTPS-запрос прошёл через активный VPN."}),
                ),
                Some(_) => (
                    false,
                    None,
                    json!({"status":"unverified","checkedAt":at,
                        "message":"Контрольный HTTPS-запрос через активный VPN получил неожиданный ответ."}),
                ),
                None => (
                    false,
                    None,
                    json!({"status":"failed","checkedAt":at,
                        "message":"Контрольный HTTPS-запрос через активный VPN не получил ответа."}),
                ),
            };
            if !selected.has_changed().unwrap_or(true) {
                *self
                    .latest
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(status);
                self.record_sample(PingSample {
                    at,
                    profile_id: active.id.clone(),
                    ok,
                    latency_ms,
                });
                if let Some(dispatcher) = &alerts {
                    match (last_ok, ok) {
                        (Some(true) | None, false) => {
                            dispatcher.notify(
                                AlertKind::VpnDown,
                                format!("VPN недоступен ({})", active.id),
                                "Контрольный HTTPS-запрос через активный VPN не прошёл.",
                            );
                        }
                        (Some(false), true) => {
                            let ms_note = latency_ms
                                .map(|ms| format!(" ({ms} мс)"))
                                .unwrap_or_default();
                            dispatcher.notify(
                                AlertKind::VpnRecovered,
                                format!("VPN восстановлен ({})", active.id),
                                format!("Туннель снова отвечает{ms_note}."),
                            );
                        }
                        _ => {}
                    }
                }
                last_ok = Some(ok);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exit_groups::ExitGroup;
    use routehub_subscriptions::Profile;

    #[test]
    fn append_config_inserts_private_ip_block_before_vpn_route() {
        let health = Health::from_adopted(19999, "u".into(), "p".into()).unwrap();
        let plan = Plan {
            health_target: "vpn-1".into(),
            profiles: vec![Profile {
                id: "vpn-1".into(),
                protocol: "vless".into(),
                ..Default::default()
            }],
            ..Plan::default()
        };
        let mut config = json!({
            "inbounds": [],
            "outbounds": [{"tag": "vpn-1", "protocol": "vless"}],
            "routing": {
                "rules": [{"type": "field", "outboundTag": "direct"}]
            }
        });

        health.append_config(&mut config, &plan).unwrap();

        let rules = config["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        // Rule 0 MUST be the @block SSRF guard for routehub-vpn-health
        assert_eq!(rules[0]["inboundTag"], json!(["routehub-vpn-health"]));
        assert_eq!(rules[0]["outboundTag"], json!("@block"));
        let ips = rules[0]["ip"].as_array().unwrap();
        for cidr in [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "100.64.0.0/10",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
        ] {
            assert!(ips.contains(&json!(cidr)), "missing SSRF CIDR {cidr}");
        }
        // Rule 1 MUST be the VPN route for routehub-vpn-health
        assert_eq!(rules[1]["inboundTag"], json!(["routehub-vpn-health"]));
        assert_eq!(rules[1]["outboundTag"], json!("vpn-1"));
        // Rule 2 is the original rule
        assert_eq!(rules[2]["outboundTag"], json!("direct"));
    }

    #[test]
    fn append_config_adds_member_accounts_and_rules_behind_ssrf_guard() {
        let health = Health::from_adopted(19999, "mainuser".into(), "secretpass".into()).unwrap();
        let plan = Plan {
            health_target: "grp1".into(),
            profiles: vec![
                Profile {
                    id: "awg0".into(),
                    protocol: "amneziawg".into(),
                    interface: "nwg2".into(),
                    ..Default::default()
                },
                Profile {
                    id: "vless1".into(),
                    protocol: "vless".into(),
                    ..Default::default()
                },
            ],
            exit_groups: vec![ExitGroup {
                id: "grp1".into(),
                member_ids: vec!["awg0".into(), "vless1".into()],
                ..Default::default()
            }],
            ..Plan::default()
        };
        let mut config = json!({
            "inbounds": [],
            "outbounds": [
                {"tag": "awg0", "protocol": "freedom"},
                {"tag": "vless1", "protocol": "vless"}
            ],
            "routing": {
                "rules": [{"type": "field", "outboundTag": "direct"}]
            }
        });
        health.append_config(&mut config, &plan).unwrap();

        let accounts = config["inbounds"][0]["settings"]["accounts"]
            .as_array()
            .unwrap();
        assert_eq!(accounts.len(), 3);
        assert_eq!(accounts[0]["user"], "mainuser");
        assert_eq!(accounts[1]["user"], "m:awg0");
        assert_eq!(accounts[2]["user"], "m:vless1");

        let rules = config["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["outboundTag"], "@block");
        assert_eq!(rules[1]["user"], json!(["m:awg0"]));
        assert_eq!(rules[1]["outboundTag"], "awg0");
        assert_eq!(rules[2]["user"], json!(["m:vless1"]));
        assert_eq!(rules[2]["outboundTag"], "vless1");
        assert_eq!(rules[3]["outboundTag"], "awg0");
    }

    #[test]
    fn ping_history_ring_caps_at_720_and_computes_uptime_p95_outages() {
        let mut ring = PingRing::default();
        let start = Utc::now() - chrono::TimeDelta::seconds(750 * 60);
        // Push 750 samples (must cap at 720, evicting the oldest 30).
        for i in 0..750u64 {
            let at = start + chrono::TimeDelta::seconds((i * 60) as i64);
            // Create 2 distinct outages inside the kept 720-sample window:
            // indices 100..=104 (5 down) and 400..=402 (3 down) -> 8 down out of 720!
            let down = (100..=104).contains(&i) || (400..=402).contains(&i);
            ring.push(PingSample {
                at,
                profile_id: "vpn-1".into(),
                ok: !down,
                latency_ms: (!down).then_some(50 + (i % 100)),
            });
        }
        assert_eq!(ring.samples.len(), HISTORY_LIMIT);
        let summary = ring.summary();
        assert_eq!(summary.sample_count, 720);
        assert_eq!(summary.outages24h, 2);
        // 712 / 720 * 100 = 98.89%
        assert_eq!(summary.uptime24h_pct, Some(98.89));
        assert!(summary.avg_latency_ms.is_some());
        assert!(summary.p95_latency_ms.unwrap() >= summary.avg_latency_ms.unwrap());
    }

    #[test]
    fn select_and_append_config_respect_paused_profiles_and_exit_groups() {
        let health = Health::from_adopted(19999, "u".into(), "p".into()).unwrap();

        // 1. Single active profile: active -> paused -> unpaused
        let mut plan = Plan {
            health_target: "vpn-1".into(),
            profiles: vec![Profile {
                id: "vpn-1".into(),
                protocol: "vless".into(),
                disabled: false,
                ..Default::default()
            }],
            ..Plan::default()
        };
        let choice = Selected {
            vpn: true,
            profile: "vpn-1".into(),
            ..Default::default()
        };
        health.select(Some((&choice, &plan)));
        assert!(health.socks_fallback().is_some());
        assert_eq!(
            health.selection.borrow().as_ref().map(|a| a.id.as_str()),
            Some("vpn-1")
        );

        plan.profiles[0].disabled = true;
        health.select(Some((&choice, &plan)));
        assert!(
            health.socks_fallback().is_none(),
            "paused active profile must clear socks_fallback"
        );
        assert!(health.selection.borrow().is_none());

        let mut cfg_paused = json!({
            "inbounds": [],
            "outbounds": [{"tag": "vpn-1", "protocol": "vless"}],
            "routing": {"rules": []}
        });
        health.append_config(&mut cfg_paused, &plan).unwrap();
        let rules = cfg_paused["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[1]["outboundTag"], "@block");

        // 2. Exit group: pausing active member switches Health to next unpaused member;
        // pausing all members clears Health selection completely.
        let mut group_plan = Plan {
            health_target: "grp".into(),
            profiles: vec![
                Profile {
                    id: "vpn-a".into(),
                    protocol: "vless".into(),
                    disabled: true,
                    ..Default::default()
                },
                Profile {
                    id: "vpn-b".into(),
                    protocol: "vless".into(),
                    disabled: false,
                    ..Default::default()
                },
            ],
            exit_groups: vec![ExitGroup {
                id: "grp".into(),
                member_ids: vec!["vpn-a".into(), "vpn-b".into()],
                ..Default::default()
            }],
            exit_group_active: std::collections::HashMap::from([("grp".into(), "vpn-a".into())]),
            ..Plan::default()
        };
        let group_choice = Selected {
            vpn: true,
            profile: "grp".into(),
            ..Default::default()
        };
        health.select(Some((&group_choice, &group_plan)));
        assert_eq!(
            health.selection.borrow().as_ref().map(|a| a.id.as_str()),
            Some("vpn-b")
        );
        assert!(health.socks_fallback().is_some());

        let mut cfg_group = json!({
            "inbounds": [],
            "outbounds": [
                {"tag": "vpn-a", "protocol": "vless"},
                {"tag": "vpn-b", "protocol": "vless"}
            ],
            "routing": {"rules": []}
        });
        health.append_config(&mut cfg_group, &group_plan).unwrap();
        let group_rules = cfg_group["routing"]["rules"].as_array().unwrap();
        assert_eq!(group_rules.last().unwrap()["outboundTag"], "vpn-b");

        // Pause remaining member with a future paused_until -> selection clears
        group_plan.profiles[1].disabled = true;
        group_plan.profiles[1].paused_until = Some(
            (Utc::now() + chrono::TimeDelta::hours(1))
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        );
        health.select(Some((&group_choice, &group_plan)));
        assert!(health.selection.borrow().is_none());
        assert!(health.socks_fallback().is_none());

        // Expired paused_until resumes selection automatically
        group_plan.profiles[1].paused_until = Some(
            (Utc::now() - chrono::TimeDelta::minutes(1))
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        );
        health.select(Some((&group_choice, &group_plan)));
        assert_eq!(
            health.selection.borrow().as_ref().map(|a| a.id.as_str()),
            Some("vpn-b")
        );
        assert!(health.socks_fallback().is_some());
    }
}
