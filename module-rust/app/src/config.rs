use crate::{exit_groups::ExitGroup, geo_cache::GeoCache};
use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use routehub_policy::{
    Binding, Config as PolicyConfig, Device, GameRoute, NamedSet, Options, Plan as Compiled, Rule,
};
use routehub_subscriptions::{Profile, Subscription};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
};

const MAX_PLAN_BYTES: u64 = 4 << 20;

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Plan {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub panel_host: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub panel_network: String,
    pub panel_port: u16,
    #[serde(rename = "socksPort")]
    pub socks_port: u16,
    pub zapret: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transparent: Option<Transparent>,
    pub profiles: Vec<Profile>,
    pub rules: Vec<Rule>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub default_target: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<Device>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zapret_services: Option<ZapretServices>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub geo_sources: Vec<Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub named_sets: Vec<NamedSet>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub games: Vec<GamePreset>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub saved_checks: Vec<crate::saved_checks::SavedCheck>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub subscriptions: Vec<Subscription>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exit_groups: Vec<ExitGroup>,
    #[serde(
        rename = "extraSegments",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub extra_segments: Vec<ExtraLanSegment>,
    #[serde(skip)]
    pub health_target: String,
    #[serde(skip)]
    pub exit_group_active: HashMap<String, String>,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            panel_host: "127.0.0.1".into(),
            panel_network: String::new(),
            panel_port: 18952,
            socks_port: 18953,
            zapret: false,
            transparent: None,
            profiles: Vec::new(),
            rules: Vec::new(),
            default_target: "direct".into(),
            devices: Vec::new(),
            zapret_services: None,
            geo_sources: Vec::new(),
            named_sets: Vec::new(),
            games: Vec::new(),
            saved_checks: Vec::new(),
            subscriptions: Vec::new(),
            exit_groups: Vec::new(),
            extra_segments: Vec::new(),
            health_target: String::new(),
            exit_group_active: HashMap::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExtraLanSegment {
    pub iface: String,
    pub cidr: String,
    pub router_ip: String,
    pub enabled: bool,
}

pub fn valid_extra_bridge_name(iface: &str) -> bool {
    let Some(suffix) = iface.strip_prefix("br") else {
        return false;
    };
    (1..=2).contains(&suffix.len()) && suffix.bytes().all(|b| b.is_ascii_digit())
}

pub fn validate_extra_segments(
    segments: &[ExtraLanSegment],
    primary_iface: Option<&str>,
    primary_source: Option<&str>,
) -> Result<()> {
    ensure!(
        segments.len() <= 8,
        "поддерживается не более 8 дополнительных LAN-сегментов"
    );
    let primary_if = primary_iface.unwrap_or("br0");
    let primary_net = primary_source.and_then(|s| s.parse::<ipnet::Ipv4Net>().ok());
    let mut seen_ifaces = HashSet::with_capacity(segments.len());
    let mut seen_ips = HashSet::with_capacity(segments.len());
    let mut seen_nets: Vec<ipnet::Ipv4Net> = Vec::with_capacity(segments.len());
    for seg in segments {
        ensure!(
            valid_extra_bridge_name(&seg.iface) && seg.iface != "br0" && seg.iface != primary_if,
            "интерфейс дополнительного сегмента {:?} должен соответствовать br1..br99 и отличаться от основного моста",
            seg.iface
        );
        ensure!(
            seen_ifaces.insert(seg.iface.as_str()),
            "повторный интерфейс дополнительного сегмента {:?}",
            seg.iface
        );
        let net = seg
            .cidr
            .parse::<ipnet::Ipv4Net>()
            .ok()
            .filter(|n| {
                n.addr() == n.network()
                    && n.addr().is_private()
                    && (8..=30).contains(&n.prefix_len())
            })
            .with_context(|| {
                format!(
                    "некорректная частная IPv4-подсеть {:?} для сегмента {}",
                    seg.cidr, seg.iface
                )
            })?;
        let router_ip = seg
            .router_ip
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|ip| {
                ip.is_private()
                    && net.contains(ip)
                    && *ip != net.network()
                    && *ip != net.broadcast()
            })
            .with_context(|| {
                format!(
                    "routerIp {:?} должен быть IPv4-адресом роутера внутри подсети {}",
                    seg.router_ip, seg.cidr
                )
            })?;
        ensure!(
            seen_ips.insert(router_ip),
            "повторный routerIp {} в дополнительных сегментах",
            router_ip
        );
        if let Some(primary) = primary_net {
            ensure!(
                !primary.contains(&net.network()) && !net.contains(&primary.network()),
                "подсеть сегмента {} пересекается с основной подсетью LAN",
                seg.iface
            );
        }
        ensure!(
            !seen_nets
                .iter()
                .any(|other| other.contains(&net.network()) || net.contains(&other.network())),
            "подсеть сегмента {} пересекается с другим дополнительным сегментом",
            seg.iface
        );
        seen_nets.push(net);
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Transparent {
    pub interface: String,
    pub source: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ZapretServices {
    pub youtube: bool,
    pub discord: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct GamePreset {
    pub id: String,
    pub name: String,
    pub signature_sources: Vec<String>,
    pub version: String,
    pub confidence: String,
    pub families: Vec<String>,
    pub scenarios: Vec<String>,
    pub exclusions: Vec<String>,
    pub enabled: bool,
    pub scope: GameScope,
    pub route_action: GameAction,
    pub priority: String,
    pub signatures: Vec<GameSignature>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct GameScope {
    pub segment_ids: Vec<String>,
    pub device_ids: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct GameAction {
    pub kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub uplink_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GameSignature {
    pub destination: String,
    pub protocol: String,
    pub port: u16,
    pub category: String,
}

pub fn valid_domain(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

pub fn interface_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 15
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

impl Plan {
    pub fn load(path: &Path) -> Result<(Self, GeoCache)> {
        let file = File::open(path)?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.len() <= MAX_PLAN_BYTES,
            "план должен быть обычным файлом размером не более 4 МиБ"
        );
        let mut plan = serde_json::from_reader::<_, Self>(file.take(MAX_PLAN_BYTES + 1))?;
        let geo = GeoCache::load(path.parent().unwrap_or(Path::new(".")), &plan.geo_sources)?;
        plan.normalize(&geo)?;
        Ok((plan, geo))
    }

    pub fn normalize(&mut self, geo: &GeoCache) -> Result<()> {
        if self.panel_host.is_empty() {
            self.panel_host = "127.0.0.1".into();
        }
        if self.default_target.is_empty() {
            self.default_target = "direct".into();
        }
        ensure!(
            self.panel_port != 0 && self.socks_port != 0 && self.panel_port != self.socks_port,
            "панели и SOCKS нужны разные ненулевые порты"
        );
        let host = self
            .panel_host
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|h| h.is_loopback() || h.is_private())
            .context("panelHost должен быть loopback или частным адресом IPv4")?;
        let panel_net = if host.is_private() {
            let network = self
                .panel_network
                .parse::<ipnet::Ipv4Net>()
                .ok()
                .filter(|n| {
                    n.addr() == n.network()
                        && n.addr().is_private()
                        && n.prefix_len() >= 8
                        && n.contains(&host)
                })
                .context("для LAN-панели укажите её частную подсеть panelNetwork")?;
            Some(network)
        } else {
            None
        };
        if let Some(lan) = &self.transparent {
            let network = lan
                .source
                .parse::<ipnet::Ipv4Net>()
                .ok()
                .filter(|n| n.addr() == n.network() && n.prefix_len() >= 8);
            ensure!(
                network.is_some()
                    && interface_name(&lan.interface)
                    && lan.port != 0
                    && lan.port != self.panel_port
                    && lan.port != self.socks_port,
                "transparent требует интерфейс LAN, IPv4 CIDR и отдельный порт"
            );
            match (lan.mode.as_str(), network, panel_net) {
                ("" | "tproxy" | "redirect-tcp", Some(n), Some(p))
                    if p.contains(&n.addr())
                        && n.prefix_len() >= p.prefix_len()
                        && lan.port != 53 => {}
                ("" | "tproxy" | "redirect-tcp", _, _) => bail!(
                    "прозрачный перехват требует частный адрес панели, источник в её подсети и порт, отличный от DNS"
                ),
                _ => bail!("поддерживаются режимы transparent tproxy и redirect-tcp"),
            }
        }
        let mut ids = HashSet::from(["direct".to_owned(), "zapret".to_owned()]);
        for profile in &mut self.profiles {
            ensure!(
                valid_domain(&profile.id)
                    && !profile.id.contains('.')
                    && ids.insert(profile.id.clone()),
                "недопустимый или повторный ID профиля {:?}",
                profile.id
            );
            for name in [&mut profile.label, &mut profile.location] {
                *name = name.trim().to_owned();
                ensure!(
                    name.chars().count() <= 100 && !name.chars().any(char::is_control),
                    "название и локация профиля должны содержать не более 100 символов без управляющих знаков"
                );
            }
            profile.server.clear();
            profile.is_xray_group = false;
            profile.group_size = 0;
            if let Some(group) = &profile.xray_group {
                ensure!(
                    profile.protocol == "vless"
                        && profile.uri.is_empty()
                        && profile.outbound.is_none()
                        && profile.awg_config.is_empty()
                        && profile.interface.is_empty()
                        && profile.awg_version.is_empty(),
                    "проверьте параметры группы Xray {:?}",
                    profile.id
                );
                routehub_subscriptions::validate_xray_profile_group(group)
                    .map_err(anyhow::Error::msg)?;
                continue;
            }
            match profile.protocol.as_str() {
                "vless" | "hysteria2" | "trojan" => ensure!(
                    profile.uri.is_empty() == profile.outbound.is_some()
                        && profile.interface.is_empty()
                        && profile.awg_config.is_empty()
                        && profile.awg_version.is_empty(),
                    "профиль {:?} требует одно из uri или outbound",
                    profile.id
                ),
                "amneziawg" => {
                    ensure!(
                        profile.uri.is_empty()
                            && profile.outbound.is_none()
                            && profile.interface.is_empty() != profile.awg_config.is_empty()
                            && (profile.interface.is_empty() || interface_name(&profile.interface)),
                        "профиль {:?} требует файл AmneziaWG или интерфейс WireGuard ASC",
                        profile.id
                    );
                    if !profile.awg_config.is_empty() {
                        let parsed = routehub_imports::parse_managed_awg(
                            &profile.awg_config,
                            &profile.awg_version,
                        )
                        .map_err(anyhow::Error::msg)?;
                        profile.awg_version = parsed.version;
                    }
                    if let Some(mtu) = profile.awg_mtu {
                        ensure!(
                            (576..=1500).contains(&mtu),
                            "MTU AmneziaWG профиля {:?} должен быть в пределах 576–1500",
                            profile.id
                        );
                    }
                    if let Some(keepalive) = profile.awg_keepalive_sec {
                        ensure!(
                            keepalive <= 3600,
                            "keepaliveSec AmneziaWG профиля {:?} должен быть в пределах 0–3600",
                            profile.id
                        );
                    }
                }
                _ => bail!("неизвестный протокол {:?}", profile.protocol),
            }
            if let Some(until) = profile.paused_until.as_deref() {
                ensure!(
                    chrono::DateTime::parse_from_rfc3339(until).is_ok(),
                    "некорректное время pausedUntil профиля {:?}",
                    profile.id
                );
            }
        }
        validate_extra_segments(
            &self.extra_segments,
            self.transparent.as_ref().map(|t| t.interface.as_str()),
            self.transparent.as_ref().map(|t| t.source.as_str()),
        )?;
        crate::exit_groups::validate_exit_groups(&mut self.exit_groups, &mut ids, &self.profiles)?;
        self.subscriptions = routehub_subscriptions::validate_subscriptions(&self.subscriptions)
            .map_err(anyhow::Error::msg)?;
        crate::saved_checks::normalize(&mut self.saved_checks)?;
        for rule in &mut self.rules {
            rule.group = rule.group.trim().to_owned();
        }
        for device in &mut self.devices {
            for rule in &mut device.rules {
                rule.group = rule.group.trim().to_owned();
            }
        }
        self.policy(true, None, geo)?;
        Ok(())
    }

    pub fn panel(&self) -> Result<SocketAddr> {
        Ok(SocketAddr::new(self.panel_host.parse()?, self.panel_port))
    }

    pub fn socks(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.socks_port)
    }

    pub fn policy(
        &self,
        lan: bool,
        inventory: Option<Vec<Binding>>,
        geo: &GeoCache,
    ) -> Result<Compiled> {
        let mut options = Options {
            inventory,
            ..Default::default()
        };
        options.targets.insert("@vpn".into(), String::new());
        options.targets.extend(
            self.profiles
                .iter()
                .map(|p| (p.id.clone(), p.protocol.clone())),
        );
        options.targets.extend(
            self.exit_groups
                .iter()
                .map(|g| (g.id.clone(), "exit-group".to_owned())),
        );
        geo.apply_options(&mut options);
        if let Some(capture) = self.transparent.as_ref().filter(|_| lan) {
            options.lan = capture.source.parse::<IpNet>().ok();
            options.extra_lans = self
                .extra_segments
                .iter()
                .filter(|seg| seg.enabled)
                .filter_map(|seg| seg.cidr.parse::<IpNet>().ok())
                .collect();
            options.router_ip = self.panel_host.parse().ok();
            options.game_routes = self.game_routes()?;
        }
        let mut rules = Vec::new();
        if let Some(services) = &self.zapret_services {
            for (enabled, title, hosts) in [
                (services.youtube, "YouTube", crate::zapret::YOUTUBE_DOMAINS),
                (services.discord, "Discord", crate::zapret::DISCORD_DOMAINS),
            ] {
                if enabled {
                    for domain in hosts.split(',') {
                        rules.push(Rule {
                            name: format!("Zapret {title} · {domain}"),
                            domain: domain.into(),
                            target: "zapret".into(),
                            ..Default::default()
                        });
                    }
                }
            }
        }
        rules.extend(self.rules.iter().cloned());
        routehub_policy::compile(
            &PolicyConfig {
                default_target: self.default_target.clone(),
                rules,
                devices: self.devices.clone(),
                named_sets: self.named_sets.clone(),
            },
            &options,
        )
        .map_err(anyhow::Error::msg)
    }

    fn game_routes(&self) -> Result<HashMap<String, Vec<GameRoute>>> {
        let mut routes: HashMap<String, Vec<GameRoute>> = HashMap::new();
        for preset in self
            .games
            .iter()
            .filter(|p| p.enabled && p.route_action.kind == "direct")
        {
            for signature in preset
                .signatures
                .iter()
                .filter(|s| matches!(s.protocol.as_str(), "tcp" | "udp" | "tcp,udp"))
            {
                let destination = SocketAddr::new(signature.destination.parse()?, signature.port);
                for mac in &preset.scope.device_ids {
                    routes.entry(mac.clone()).or_default().push(GameRoute {
                        preset_id: preset.id.clone(),
                        name: preset.name.clone(),
                        destination,
                        protocol: signature.protocol.clone(),
                    });
                }
            }
        }
        Ok(routes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zapret::{DISCORD_DOMAINS, YOUTUBE_DOMAINS};
    use serde_json::json;

    #[test]
    fn plan_roundtrips_rule_group_and_injects_expanded_zapret_domains() {
        let long_group = "g".repeat(64);
        let mut plan: Plan = serde_json::from_value(json!({
            "panelHost": "127.0.0.1",
            "panelPort": 18952,
            "socksPort": 18953,
            "zapret": true,
            "zapretServices": { "youtube": true, "discord": true },
            "rules": [
                {
                    "name": "Grouped rule",
                    "domain": "example.com",
                    "target": "direct",
                    "group": "  Work  "
                },
                {
                    "name": "Ungrouped rule",
                    "domain": "example.org",
                    "target": "@block"
                }
            ],
            "devices": [
                {
                    "mac": "aa:bb:cc:dd:ee:ff",
                    "mode": "inherit",
                    "rules": [
                        {
                            "name": "Device grouped rule",
                            "domain": "device.example.com",
                            "target": "direct",
                            "group": format!("  {long_group}  ")
                        }
                    ]
                }
            ]
        }))
        .unwrap();
        let geo = GeoCache::default();
        plan.normalize(&geo).unwrap();

        let serialized = serde_json::to_value(&plan).unwrap();
        assert_eq!(serialized["rules"][0]["group"], "Work");
        assert!(serialized["rules"][1].get("group").is_none());
        assert_eq!(serialized["devices"][0]["rules"][0]["group"], long_group);

        let compiled = plan.policy(false, None, &geo).unwrap();
        let xray = compiled.xray_rules("");
        let zapret_domains: Vec<&str> = xray
            .iter()
            .filter(|rule| rule["outboundTag"] == "zapret")
            .filter_map(|rule| rule["domain"][0].as_str())
            .collect();

        for domain in YOUTUBE_DOMAINS.split(',').chain(DISCORD_DOMAINS.split(',')) {
            let token = format!("domain:{domain}");
            assert!(
                zapret_domains.contains(&token.as_str()),
                "missing synthetic zapret xray rule for {domain}"
            );
        }
    }

    #[test]
    fn extra_segments_validation_enforces_bridge_cidr_router_ip_and_limits() {
        let valid = vec![
            ExtraLanSegment {
                iface: "br2".into(),
                cidr: "192.168.2.0/24".into(),
                router_ip: "192.168.2.1".into(),
                enabled: true,
            },
            ExtraLanSegment {
                iface: "br3".into(),
                cidr: "192.168.3.0/24".into(),
                router_ip: "192.168.3.1".into(),
                enabled: false,
            },
        ];
        validate_extra_segments(&valid, Some("br0"), Some("192.168.1.0/24")).unwrap();

        // Reject primary bridge br0
        assert!(
            validate_extra_segments(
                &[ExtraLanSegment {
                    iface: "br0".into(),
                    cidr: "192.168.2.0/24".into(),
                    router_ip: "192.168.2.1".into(),
                    enabled: true,
                }],
                Some("br0"),
                Some("192.168.1.0/24"),
            )
            .is_err()
        );

        // Reject invalid iface name
        assert!(
            validate_extra_segments(
                &[ExtraLanSegment {
                    iface: "eth2".into(),
                    cidr: "192.168.2.0/24".into(),
                    router_ip: "192.168.2.1".into(),
                    enabled: true,
                }],
                Some("br0"),
                Some("192.168.1.0/24"),
            )
            .is_err()
        );

        // Reject routerIp outside cidr
        assert!(
            validate_extra_segments(
                &[ExtraLanSegment {
                    iface: "br2".into(),
                    cidr: "192.168.2.0/24".into(),
                    router_ip: "192.168.9.1".into(),
                    enabled: true,
                }],
                Some("br0"),
                Some("192.168.1.0/24"),
            )
            .is_err()
        );

        // Reject overlapping primary CIDR
        assert!(
            validate_extra_segments(
                &[ExtraLanSegment {
                    iface: "br2".into(),
                    cidr: "192.168.1.0/24".into(),
                    router_ip: "192.168.1.2".into(),
                    enabled: true,
                }],
                Some("br0"),
                Some("192.168.1.0/24"),
            )
            .is_err()
        );

        // Reject > 8 segments
        let too_many: Vec<ExtraLanSegment> = (1..=9)
            .map(|i| ExtraLanSegment {
                iface: format!("br{i}"),
                cidr: format!("192.168.{}.0/24", i + 10),
                router_ip: format!("192.168.{}.1", i + 10),
                enabled: true,
            })
            .collect();
        assert!(validate_extra_segments(&too_many, Some("br0"), Some("192.168.1.0/24")).is_err());
    }

    #[test]
    fn policy_populates_extra_lans_in_tproxy_mode() {
        let mut plan = Plan {
            panel_host: "192.168.1.1".into(),
            panel_network: "192.168.1.0/24".into(),
            default_target: "vpn-1".into(),
            profiles: vec![Profile {
                id: "vpn-1".into(),
                protocol: "vless".into(),
                uri: "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443".into(),
                ..Default::default()
            }],
            transparent: Some(Transparent {
                interface: "br0".into(),
                source: "192.168.1.0/24".into(),
                port: 18954,
                mode: "tproxy".into(),
            }),
            extra_segments: vec![ExtraLanSegment {
                iface: "br2".into(),
                cidr: "192.168.2.0/24".into(),
                router_ip: "192.168.2.1".into(),
                enabled: true,
            }],
            ..Plan::default()
        };
        let geo = GeoCache::default();
        plan.normalize(&geo).unwrap();
        let compiled = plan.policy(true, None, &geo).unwrap();
        let decision = compiled
            .evaluate(&routehub_policy::Destination {
                host: "192.168.2.42".into(),
                network: "tcp".into(),
                port: 443,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(decision.target, "direct");
    }

    #[test]
    fn tproxy_mode_rejects_loopback_panel_host_and_requires_private_lan() {
        let mut plan = Plan {
            panel_host: "127.0.0.1".into(),
            panel_network: "127.0.0.0/8".into(),
            transparent: Some(Transparent {
                interface: "br0".into(),
                source: "192.168.1.0/24".into(),
                port: 18954,
                mode: "tproxy".into(),
            }),
            ..Plan::default()
        };
        let geo = GeoCache::default();
        let err = plan.normalize(&geo).unwrap_err();
        assert!(
            err.to_string().contains("частный адрес панели"),
            "expected private panelHost validation error, got: {err}"
        );
    }
}
