use crate::{config::Plan, geo_cache::GeoCache};
use anyhow::{Context, Result, bail, ensure};
use routehub_policy::Plan as Policy;
use routehub_subscriptions::{Profile, XrayProfileGroup, profile_uri_outbound};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{File, Permissions},
    io::{BufWriter, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};
use tempfile::{Builder, NamedTempFile, TempDir};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    process::{Child, Command},
    time,
};

fn protocol_for(profile: &Profile) -> &str {
    if profile.protocol == "hysteria2" {
        "hysteria"
    } else {
        &profile.protocol
    }
}

fn outbound(profile: &Profile, managed: &HashMap<String, u16>) -> Result<Value> {
    if profile.protocol == "amneziawg" {
        if !profile.awg_config.is_empty() {
            let port = managed.get(&profile.id).copied().unwrap_or(1);
            return Ok(
                json!({"tag":profile.id,"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":port}]}}),
            );
        }
        return Ok(
            json!({"tag":profile.id,"protocol":"freedom","settings":{"domainStrategy":"UseIPv4"},"streamSettings":{"sockopt":{"interface":profile.interface}}}),
        );
    }
    if !profile.uri.is_empty() {
        return profile_uri_outbound(profile).map_err(anyhow::Error::msg);
    }
    let mut value = profile
        .outbound
        .clone()
        .context("outbound должен содержать соответствующий протокол Xray")?;
    ensure!(
        value.get("protocol").and_then(Value::as_str) == Some(protocol_for(profile)),
        "outbound должен содержать соответствующий протокол Xray"
    );
    value["tag"] = json!(profile.id);
    Ok(value)
}

pub(crate) fn group_outbound(
    id: &str,
    group: &XrayProfileGroup,
) -> Result<(Vec<Value>, Value, Vec<String>)> {
    ensure!(
        (2..=8).contains(&group.members.len()),
        "группа Xray должна содержать от 2 до 8 выходов"
    );
    ensure!(
        matches!(
            group.strategy.as_str(),
            "leastPing" | "leastLoad" | "random" | "roundRobin"
        ),
        "неизвестная стратегия группы Xray"
    );
    ensure!(
        group
            .fallback
            .is_none_or(|index| index < group.members.len()),
        "резервный выход должен принадлежать группе Xray"
    );
    let tag = |index| format!("@rh/member/{id}/{index}/");
    let mut members = Vec::with_capacity(group.members.len());
    let mut selectors = Vec::new();
    for (index, member) in group.members.iter().enumerate() {
        ensure!(
            member.protocol == "vless"
                && member.outbound.get("protocol").and_then(Value::as_str) == Some("vless"),
            "выход группы Xray должен быть самостоятельным VLESS"
        );
        if member.fallback_only {
            ensure!(
                group.fallback == Some(index),
                "выход вне пула может использоваться только как резервный"
            );
        } else {
            selectors.push(tag(index));
        }
        let mut value = member.outbound.clone();
        value["tag"] = json!(tag(index));
        members.push(value);
    }
    ensure!(
        !selectors.is_empty(),
        "выберите хотя бы один выход для балансировки"
    );
    let mut strategy = json!({"type":group.strategy});
    if let Some(settings) = &group.settings {
        let mut serialized = json!({"expected":settings.expected,"tolerance":settings.tolerance});
        if !settings.baselines.is_empty() {
            serialized["baselines"] = json!(settings.baselines);
        }
        if !settings.max_rtt.is_empty() {
            serialized["maxRTT"] = json!(settings.max_rtt);
        }
        let mut seen = HashSet::new();
        let mut weights = Vec::new();
        for cost in &settings.costs {
            ensure!(
                cost.member < members.len()
                    && seen.insert(cost.member)
                    && cost.value.is_finite()
                    && cost.value > 0.0
                    && cost.value <= 2e18,
                "некорректный вес выхода группы Xray"
            );
            weights.push(json!({"regexp":false,"match":tag(cost.member),"value":cost.value}));
        }
        if !weights.is_empty() {
            serialized["costs"] = json!(weights);
        }
        strategy["settings"] = serialized;
    }
    let balancer = json!({
        "tag":format!("@rh/group/{id}"),"selector":selectors,"strategy":strategy,
        "fallbackTag":group.fallback.map_or_else(|| "@block".into(), tag),
    });
    Ok((members, balancer, selectors))
}

pub fn compile(
    plan: &Plan,
    lan: bool,
    policy: &Policy,
    managed: &HashMap<String, u16>,
) -> Result<Value> {
    compile_with_assets(plan, lan, policy, managed, |_| String::new())
}

pub struct RuntimeConfig {
    pub json: Value,
    names: HashMap<String, String>,
}

pub fn compile_runtime(
    plan: &Plan,
    lan: bool,
    policy: &Policy,
    managed: &HashMap<String, u16>,
    geo: &GeoCache,
) -> Result<RuntimeConfig> {
    let mut names = HashMap::new();
    let json = compile_with_assets(plan, lan, policy, managed, |id| {
        let filename = geo.runtime_filename(id);
        if !filename.is_empty() {
            names.insert(id.to_owned(), filename.clone());
        }
        filename
    })?;
    Ok(RuntimeConfig { json, names })
}

const TPROXY_OUTBOUND_MARK: u32 = 0x53000;

fn is_loopback_socks(outbound: &Value) -> bool {
    outbound.get("protocol").and_then(Value::as_str) == Some("socks")
        && outbound
            .get("settings")
            .and_then(|s| s.get("servers"))
            .and_then(Value::as_array)
            .is_some_and(|servers| {
                !servers.is_empty()
                    && servers.iter().all(|srv| {
                        srv.get("address")
                            .and_then(Value::as_str)
                            .and_then(|addr| addr.parse::<std::net::IpAddr>().ok())
                            .is_some_and(|ip| ip.is_loopback())
                    })
            })
}

fn merge_outbound_sockopt_mark(outbound: &mut Value, mark: u32) {
    let tag = outbound
        .get("tag")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let protocol = outbound
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if tag == "zapret" || tag == "@block" || protocol == "blackhole" || is_loopback_socks(outbound)
    {
        return;
    }
    let Some(obj) = outbound.as_object_mut() else {
        return;
    };
    let stream = obj.entry("streamSettings").or_insert_with(|| json!({}));
    if !stream.is_object() {
        *stream = json!({});
    }
    let sockopt = stream
        .as_object_mut()
        .expect("streamSettings object")
        .entry("sockopt")
        .or_insert_with(|| json!({}));
    if !sockopt.is_object() {
        *sockopt = json!({});
    }
    sockopt
        .as_object_mut()
        .expect("sockopt object")
        .insert("mark".into(), json!(mark));
}

const DISCORD_VOICE_UDP_PORTS: &str = "19294-19344,50000-65535";
const DISCORD_VOICE_CIDRS: [&str; 4] = [
    "66.22.192.0/18",
    "104.29.128.0/19",
    "162.159.128.0/17",
    "138.128.136.0/21",
];

fn discord_voice_cidrs(plan: &Plan) -> Vec<String> {
    let mut cidrs: Vec<String> = DISCORD_VOICE_CIDRS
        .iter()
        .map(|cidr| (*cidr).to_owned())
        .collect();
    let mut seen: HashSet<String> = cidrs.iter().cloned().collect();
    if let Some(set) = plan
        .named_sets
        .iter()
        .find(|s| s.id == "vpn-discord-media-ip")
    {
        for raw in &set.entries {
            let trimmed = raw.trim();
            let parsed = trimmed.parse::<ipnet::Ipv4Net>().ok().or_else(|| {
                trimmed
                    .parse::<std::net::Ipv4Addr>()
                    .ok()
                    .map(ipnet::Ipv4Net::from)
            });
            if let Some(net) = parsed {
                let canonical = net.trunc().to_string();
                if seen.insert(canonical.clone()) {
                    cidrs.push(canonical);
                }
            }
        }
    }
    cidrs
}

fn is_synthetic_zapret_discord_rule(rule: &Value) -> bool {
    let Some(obj) = rule.as_object() else {
        return false;
    };
    obj.get("outboundTag").and_then(Value::as_str) == Some("zapret")
        && obj.get("sourceIP").is_none()
        && obj
            .get("domain")
            .and_then(Value::as_array)
            .is_some_and(|domains| {
                domains
                    .iter()
                    .any(|d| d.as_str() == Some("domain:discord.com"))
            })
}

fn insert_discord_voice_udp_rule(plan: &Plan, lan: bool, rules: &mut Vec<Value>) {
    let is_tproxy = lan
        && plan
            .transparent
            .as_ref()
            .is_some_and(|c| c.mode != "redirect-tcp");
    let discord_zapret_enabled = plan.zapret_services.as_ref().is_some_and(|s| s.discord);
    if !(is_tproxy && plan.zapret && discord_zapret_enabled) {
        return;
    }
    let voice_rule = json!({
        "type": "field",
        "inboundTag": ["lan-transparent-udp"],
        "network": "udp",
        "port": DISCORD_VOICE_UDP_PORTS,
        "ip": discord_voice_cidrs(plan),
        "outboundTag": "zapret",
    });
    // Insert right alongside synthetic "Zapret Discord · ..." domain rules,
    // strictly BEFORE user global VPN CIDR rules (e.g. vpn-discord-media-ip / vpn-keenetic-cidr),
    // while keeping leading inter-segment LAN direct bypass and per-device sourceIP rules intact.
    if let Some(pos) = rules.iter().position(is_synthetic_zapret_discord_rule) {
        rules.insert(pos, voice_rule);
    } else {
        let pos = rules
            .iter()
            .position(|r| r.get("sourceIP").is_none())
            .unwrap_or(0);
        rules.insert(pos, voice_rule);
    }
}

fn compile_with_assets(
    plan: &Plan,
    lan: bool,
    policy: &Policy,
    managed: &HashMap<String, u16>,
    file_name: impl FnMut(&str) -> String,
) -> Result<Value> {
    let mut zapret = json!({"tag":"zapret","protocol":"freedom"});
    if plan.zapret {
        zapret["streamSettings"] = json!({"sockopt":{"mark":0x51000}});
    }
    let mut outbounds = vec![
        json!({"tag":"direct","protocol":"freedom"}),
        zapret,
        json!({"tag":"@block","protocol":"blackhole"}),
    ];
    let mut groups = HashMap::new();
    let mut balancers = Vec::new();
    let mut selectors = Vec::new();
    let exit_group_members: HashSet<&str> = plan
        .exit_groups
        .iter()
        .flat_map(|g| g.member_ids.iter().map(String::as_str))
        .collect();
    let referenced: HashSet<&str> = std::iter::once(plan.default_target.as_str())
        .chain(
            plan.rules
                .iter()
                .filter(|r| !r.disabled)
                .map(|r| r.target.as_str()),
        )
        .chain(plan.devices.iter().flat_map(|d| {
            std::iter::once(d.default_target.as_str()).chain(
                d.rules
                    .iter()
                    .filter(|r| !r.disabled)
                    .map(|r| r.target.as_str()),
            )
        }))
        .chain(Some(plan.health_target.as_str()))
        .collect();
    for profile in &plan.profiles {
        let directly_referenced = referenced.contains(profile.id.as_str());
        let in_exit_group = exit_group_members.contains(profile.id.as_str());
        let is_managed_awg = profile.protocol == "amneziawg" && !profile.awg_config.is_empty();
        // Critic H1: Do NOT pre-materialize idle managed_awg standby members;
        // only emit managed_awg outbounds when actively started in `managed` or directly referenced.
        if is_managed_awg && !directly_referenced && !managed.contains_key(&profile.id) {
            continue;
        }
        if profile.catalog_profile && !directly_referenced && !in_exit_group {
            continue;
        }
        if let Some(group) = &profile.xray_group {
            let (members, balancer, tags) = group_outbound(&profile.id, group)?;
            groups.insert(profile.id.clone(), format!("@rh/group/{}", profile.id));
            outbounds.extend(members);
            balancers.push(balancer);
            selectors.extend(tags);
        } else {
            outbounds.push(
                outbound(profile, managed).with_context(|| format!("профиль {:?}", profile.id))?,
            );
        }
    }
    let mut inbounds = vec![
        json!({"tag":"local-socks","listen":"127.0.0.1","port":plan.socks_port,
        "protocol":"socks","settings":{"auth":"noauth","udp":true,"ip":"127.0.0.1"}}),
    ];
    let mut lan_inbound_tags: Vec<String> = Vec::new();
    if lan {
        let capture = plan
            .transparent
            .as_ref()
            .context("флаг -allow-lan требует секцию transparent")?;
        // Both redirect-tcp and Hybrid TPROXY use TCP REDIRECT on panel_host + per-segment router_ip.
        inbounds.push(
            json!({"tag":"lan-transparent","listen":plan.panel_host,"port":capture.port,
            "protocol":"dokodemo-door","settings":{"network":"tcp","followRedirect":true},
            "streamSettings":{"sockopt":{"tproxy":"redirect"}},
            "sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}}),
        );
        lan_inbound_tags.push("lan-transparent".to_owned());
        // Emit ONE TCP REDIRECT dokodemo-door inbound per enabled extra segment bound strictly
        // to that segment's router_ip (NEVER 0.0.0.0!). Works in both redirect-tcp and Hybrid TPROXY.
        for seg in plan.extra_segments.iter().filter(|s| s.enabled) {
            let tag = format!("lan-transparent-{}", seg.iface);
            inbounds.push(
                json!({"tag":tag,"listen":seg.router_ip,"port":capture.port,
                "protocol":"dokodemo-door","settings":{"network":"tcp","followRedirect":true},
                "streamSettings":{"sockopt":{"tproxy":"redirect"}},
                "sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}}),
            );
            lan_inbound_tags.push(tag);
        }
        // Hybrid TPROXY additionally captures UDP transparently on 127.0.0.1:port via xt_TPROXY.
        if capture.mode != "redirect-tcp" {
            inbounds.push(
                json!({"tag":"lan-transparent-udp","listen":"127.0.0.1","port":capture.port,
                "protocol":"dokodemo-door","settings":{"network":"udp","followRedirect":true},
                "streamSettings":{"sockopt":{"tproxy":"tproxy"}},
                "sniffing":{"enabled":true,"destOverride":["quic"],"routeOnly":true}}),
            );
            lan_inbound_tags.push("lan-transparent-udp".to_owned());
        }
    }
    let tproxy_mode = lan
        && plan
            .transparent
            .as_ref()
            .is_some_and(|c| c.mode != "redirect-tcp");
    if tproxy_mode {
        for out in &mut outbounds {
            merge_outbound_sockopt_mark(out, TPROXY_OUTBOUND_MARK);
        }
    }
    let emitted_outbounds: HashSet<String> = outbounds
        .iter()
        .filter_map(|o| o.get("tag").and_then(Value::as_str).map(str::to_owned))
        .collect();
    let tag_refs: Vec<&str> = lan_inbound_tags.iter().map(String::as_str).collect();
    let mut rules = policy.xray_rules_with_inbounds(&tag_refs, file_name);
    for rule in &mut rules {
        if let Some(tag) = rule
            .get("outboundTag")
            .and_then(Value::as_str)
            .map(str::to_owned)
        {
            if let Some(balancer) = groups.get(&tag) {
                let object = rule
                    .as_object_mut()
                    .context("правило Xray должно быть объектом")?;
                object.remove("outboundTag");
                object.insert("balancerTag".into(), json!(balancer));
            } else if !emitted_outbounds.contains(&tag) {
                // Critic M2 defense-in-depth: never emit a dangling outboundTag.
                rule["outboundTag"] = json!("@block");
            }
        }
    }
    insert_discord_voice_udp_rule(plan, lan, &mut rules);
    let mut result = json!({
        "log": {"loglevel": "warning"},
        "policy": {
            "levels": {
                "0": {
                    "handshake": 10,
                    "connIdle": 600,
                    "uplinkOnly": 2,
                    "downlinkOnly": 5
                }
            }
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": compact(rules)}
    });
    if !balancers.is_empty() {
        result["routing"]["balancers"] = json!(balancers);
        result["burstObservatory"] = json!({"subjectSelector":selectors,
            "pingConfig":{"destination":"https://www.gstatic.com/generate_204","interval":"45s","sampling":2,"timeout":"4s","httpMethod":"HEAD"}});
    }
    Ok(result)
}

fn compact(rules: Vec<Value>) -> Vec<Value> {
    let mut result: Vec<Value> = Vec::with_capacity(rules.len());
    for rule in rules {
        let merged = result
            .last_mut()
            .and_then(Value::as_object_mut)
            .zip(rule.as_object())
            .is_some_and(|(previous, next)| {
                if next.len() != previous.len() {
                    return false;
                }
                for key in ["domain", "ip"] {
                    if let Some(items) = next.get(key).and_then(Value::as_array)
                        && previous.get(key).is_some_and(Value::is_array)
                        && previous
                            .iter()
                            .all(|(name, value)| name == key || next.get(name) == Some(value))
                        && let Some(previous) = previous.get_mut(key).and_then(Value::as_array_mut)
                    {
                        previous.extend(items.iter().cloned());
                        return true;
                    }
                }
                false
            });
        if !merged {
            result.push(rule);
        }
    }
    result
}

pub fn write_new(path: &Path, value: &Value) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = File::options()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    let mut file = BufWriter::new(file);
    serde_json::to_writer_pretty(&mut file, value)?;
    file.flush()?;
    Ok(())
}

enum OwnedDir {
    Temp(TempDir),
    Adopted(PathBuf),
}

impl OwnedDir {
    fn path(&self) -> &Path {
        match self {
            Self::Temp(dir) => dir.path(),
            Self::Adopted(path) => path.as_path(),
        }
    }

    fn forget(self) -> PathBuf {
        let path = self.path().to_path_buf();
        std::mem::forget(self);
        path
    }
}

impl Drop for OwnedDir {
    fn drop(&mut self) {
        if let Self::Adopted(path) = self {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

enum OwnedFile {
    Temp(NamedTempFile),
    Adopted(PathBuf),
}

impl OwnedFile {
    fn path(&self) -> &Path {
        match self {
            Self::Temp(file) => file.path(),
            Self::Adopted(path) => path.as_path(),
        }
    }

    fn reopen(&self) -> std::io::Result<File> {
        match self {
            Self::Temp(file) => file.reopen(),
            Self::Adopted(path) => File::open(path),
        }
    }

    fn forget(self) -> PathBuf {
        let path = self.path().to_path_buf();
        std::mem::forget(self);
        path
    }
}

impl Drop for OwnedFile {
    fn drop(&mut self) {
        if let Self::Adopted(path) = self {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct AssetFiles {
    dir: OwnedDir,
    versions: Vec<(String, String)>,
}

pub fn set_access_log(config: &mut Value, path: &Path) {
    if let Some(log) = config.get_mut("log").and_then(Value::as_object_mut) {
        log.insert("access".into(), json!(path.to_string_lossy()));
    } else {
        config["log"] = json!({"loglevel":"warning","access":path.to_string_lossy()});
    }
}

fn config_has_access_log(config: &Value) -> bool {
    config
        .get("log")
        .and_then(|log| log.get("access"))
        .and_then(Value::as_str)
        .is_some_and(|path| !path.is_empty() && path != "none")
}

pub struct ConfigFile {
    file: OwnedFile,
    assets: Option<Arc<AssetFiles>>,
    non_rule_digest: Option<[u8; 32]>,
    has_access_log: bool,
}

impl RuntimeConfig {
    pub fn write(
        &self,
        root: &Path,
        geo: &GeoCache,
        previous: Option<&ConfigFile>,
    ) -> Result<ConfigFile> {
        let versions = geo.runtime_versions(&self.names)?;
        let assets = if versions.is_empty() {
            None
        } else if let Some(previous) = previous
            .and_then(|file| file.assets.as_ref())
            .filter(|assets| assets.versions == versions)
        {
            Some(previous.clone())
        } else {
            let dir = Builder::new().prefix("xray-geo-").tempdir_in(root)?;
            geo.stage_runtime(&dir.path().join("assets"), &self.names)?;
            Some(Arc::new(AssetFiles {
                dir: OwnedDir::Temp(dir),
                versions,
            }))
        };
        Ok(ConfigFile {
            file: OwnedFile::Temp(write_private(&self.json, root)?),
            assets,
            non_rule_digest: non_rule_digest(&self.json)?,
            has_access_log: config_has_access_log(&self.json),
        })
    }
}

fn non_rule_digest(config: &Value) -> Result<Option<[u8; 32]>> {
    let Some(root) = config.as_object() else {
        return Ok(None);
    };
    let Some(routing) = root.get("routing").and_then(Value::as_object) else {
        return Ok(None);
    };
    let other: BTreeMap<_, _> = root.iter().filter(|(key, _)| *key != "routing").collect();
    let router: BTreeMap<_, _> = routing.iter().filter(|(key, _)| *key != "rules").collect();
    let mut hash = Sha256::new();
    serde_json::to_writer(&mut hash, &(other, router))?;
    Ok(Some(hash.finalize().into()))
}

impl ConfigFile {
    pub fn adopt(
        config_path: PathBuf,
        assets_dir: Option<(PathBuf, Vec<(String, String)>)>,
    ) -> Result<Self> {
        let file = File::open(&config_path)?;
        let json: Value = serde_json::from_reader(std::io::BufReader::new(file))?;
        let non_rule_digest = non_rule_digest(&json)?;
        let has_access_log = config_has_access_log(&json);
        let assets = assets_dir.map(|(dir, versions)| {
            Arc::new(AssetFiles {
                dir: OwnedDir::Adopted(dir),
                versions,
            })
        });
        Ok(Self {
            file: OwnedFile::Adopted(config_path),
            assets,
            non_rule_digest,
            has_access_log,
        })
    }

    pub fn has_access_log(&self) -> bool {
        self.has_access_log
    }

    pub fn assets_handoff(&self) -> Option<(PathBuf, Vec<(String, String)>)> {
        self.assets
            .as_ref()
            .map(|assets| (assets.dir.path().to_path_buf(), assets.versions.clone()))
    }

    pub fn path(&self) -> &Path {
        self.file.path()
    }

    fn set_environment(&self, command: &mut Command) {
        command.env("TZ", "UTC");
        if let Some(assets) = &self.assets {
            command.env("XRAY_LOCATION_ASSET", assets.dir.path().join("assets"));
        }
    }

    pub fn fingerprint(&self) -> Result<[u8; 32]> {
        let mut hash = Sha256::new();
        std::io::copy(&mut self.file.reopen()?, &mut hash)?;
        if let Some(assets) = &self.assets {
            serde_json::to_writer(&mut hash, &assets.versions)?;
        }
        Ok(hash.finalize().into())
    }

    fn changes_only_rules(&self, next: &Self) -> bool {
        self.non_rule_digest.is_some() && self.non_rule_digest == next.non_rule_digest
    }
}

pub fn private_config(value: &Value) -> Result<ConfigFile> {
    Ok(ConfigFile {
        file: OwnedFile::Temp(write_private(value, &std::env::temp_dir())?),
        assets: None,
        non_rule_digest: None,
        has_access_log: config_has_access_log(value),
    })
}

fn write_private(value: &Value, root: &Path) -> Result<NamedTempFile> {
    let mut file = Builder::new()
        .prefix("xray-config-")
        .suffix(".json")
        .tempfile_in(root)?;
    {
        let mut writer = BufWriter::new(file.as_file_mut());
        serde_json::to_writer(&mut writer, value)?;
        writer.write_all(b"\n")?;
        writer.flush()?;
    }
    Ok(file)
}

pub fn private_copy(previous: &ConfigFile) -> Result<ConfigFile> {
    let parent = previous
        .path()
        .parent()
        .context("не найден каталог рабочего конфига")?;
    let mut file = Builder::new()
        .prefix("xray-config-")
        .suffix(".json")
        .tempfile_in(parent)?;
    std::io::copy(&mut previous.file.reopen()?, file.as_file_mut())?;
    Ok(ConfigFile {
        file: OwnedFile::Temp(file),
        assets: previous.assets.clone(),
        non_rule_digest: previous.non_rule_digest,
        has_access_log: previous.has_access_log,
    })
}

pub async fn version(path: &Path) -> String {
    let output = time::timeout(
        Duration::from_secs(6),
        Command::new(path)
            .kill_on_drop(true)
            .arg("version")
            .output(),
    )
    .await;
    output
        .ok()
        .and_then(Result::ok)
        .filter(|result| result.status.success())
        .and_then(|result| {
            String::from_utf8_lossy(&result.stdout)
                .split_whitespace()
                .nth(1)
                .map(str::to_owned)
        })
        .unwrap_or_default()
}

pub async fn check(path: &Path, config: &ConfigFile) -> Result<()> {
    let mut command = Command::new(path);
    command
        .kill_on_drop(true)
        .args(["run", "-test", "-c"])
        .arg(config.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    config.set_environment(&mut command);
    let result = time::timeout(Duration::from_secs(10), command.status()).await??;
    ensure!(
        result.success(),
        "Xray отклонил конфиг ({}). Для диагностики сохраните private JSON командой compile",
        result
    );
    Ok(())
}

enum EngineProcess {
    Child(Child),
    Adopted { pid: u32, exited: bool },
}

pub struct EngineHandoff {
    pub pid: Option<u32>,
    pub config_path: PathBuf,
    pub assets: Option<(PathBuf, Vec<(String, String)>)>,
    pub routing_api_dir: Option<PathBuf>,
}

pub struct Engine {
    process: EngineProcess,
    config: ConfigFile,
    routing_api: Option<OwnedDir>,
}

// These builds use atomic rule replacement and can bind RoutingService on a
// private Unix socket. Older builds retain the existing restart path.
pub fn supports_hot_routing(version: &str) -> bool {
    crate::core_store::version_parts(version).is_some_and(|parts| parts >= [26, 10, 29])
}

const ROUTING_SOCKET: &str = "s";

pub enum RulesReload {
    Applied,
    MessageTooLarge,
}

impl Engine {
    pub async fn start(
        path: PathBuf,
        config: ConfigFile,
        socks: std::net::SocketAddr,
        version: &str,
    ) -> Result<Self> {
        if std::net::TcpListener::bind(socks).is_err() {
            bail!("SOCKS-порт занят: {socks}");
        }
        let mut command = Command::new(path);
        command
            .kill_on_drop(true)
            .args(["run", "-c"])
            .arg(config.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let api = if supports_hot_routing(version) {
            let parent = config.path().parent().context("нет каталога Xray")?;
            let dir = Builder::new()
                .prefix("api-")
                .permissions(Permissions::from_mode(0o700))
                .tempdir_in(parent)?;
            let socket = dir.path().join(ROUTING_SOCKET);
            if socket.is_absolute() && socket.as_os_str().as_encoded_bytes().len() < 104 {
                let extra = write_private(
                    &json!({"api":{"tag":"@rh/routing-api","listen":socket,"services":["RoutingService"]}}),
                    dir.path(),
                )?;
                command.arg("-c").arg(extra.path());
                Some((dir, extra))
            } else {
                None
            }
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        {
            let parent = std::process::id() as libc::pid_t;
            // SAFETY: the closure uses only async-signal-safe Linux syscalls after fork.
            unsafe {
                command.pre_exec(move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::getppid() != parent {
                        return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                    }
                    Ok(())
                });
            }
        }
        config.set_environment(&mut command);
        let mut child = command.spawn()?;
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait()? {
                bail!("ядро Xray завершилось при запуске: {status}");
            }
            let ready = time::timeout(Duration::from_millis(200), async {
                let mut socket = TcpStream::connect(socks).await?;
                socket.write_all(&[5, 1, 0]).await?;
                let mut reply = [0u8; 2];
                socket.read_exact(&mut reply).await?;
                Ok::<bool, std::io::Error>(reply == [5, 0])
            })
            .await;
            if matches!(ready, Ok(Ok(true)))
                && api
                    .as_ref()
                    .is_none_or(|(dir, _)| dir.path().join(ROUTING_SOCKET).exists())
            {
                let routing_api = api.map(|(dir, _config)| OwnedDir::Temp(dir));
                return Ok(Self {
                    process: EngineProcess::Child(child),
                    config,
                    routing_api,
                });
            }
            time::sleep(Duration::from_millis(60)).await;
        }
        bail!("ядро Xray не открыло SOCKS-порт");
    }

    pub fn config_file(&self) -> &ConfigFile {
        &self.config
    }

    pub fn can_reload_rules(&self, next: &ConfigFile) -> bool {
        self.routing_api.is_some() && self.config.changes_only_rules(next)
    }

    pub async fn reload_rules(&self, path: &Path, config: &ConfigFile) -> Result<RulesReload> {
        let api = self
            .routing_api
            .as_ref()
            .context("API маршрутизации Xray недоступен")?;
        let mut command = Command::new(path);
        command
            .kill_on_drop(true)
            .args(["api", "adrules", "-s"])
            .arg(format!(
                "unix://{}",
                api.path().join(ROUTING_SOCKET).display()
            ))
            .args(["-t", "8"])
            .arg(config.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        config.set_environment(&mut command);
        let output = time::timeout(Duration::from_secs(10), command.output()).await??;
        if output.status.success() {
            return Ok(RulesReload::Applied);
        }
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        if diagnostic.starts_with(
            "failed to perform AddRule: rpc error: code = ResourceExhausted desc = grpc:",
        ) && (diagnostic.contains("received message larger than max")
            || diagnostic.contains("trying to send message larger than max"))
        {
            return Ok(RulesReload::MessageTooLarge);
        }
        bail!("Xray не подтвердил замену правил ({})", output.status)
    }

    pub fn adopt(pid: u32, config: ConfigFile, routing_api_dir: Option<PathBuf>) -> Self {
        Self {
            process: EngineProcess::Adopted { pid, exited: false },
            config,
            routing_api: routing_api_dir.map(OwnedDir::Adopted),
        }
    }

    pub fn into_handoff(mut self) -> EngineHandoff {
        let pid = self.pid();
        let assets = self.config.assets_handoff();
        std::mem::forget(self.config.assets.take());
        let config_path = self.config.file.forget();
        let routing_api_dir = self.routing_api.take().map(OwnedDir::forget);
        std::mem::forget(self.process);
        EngineHandoff {
            pid,
            config_path,
            assets,
            routing_api_dir,
        }
    }

    pub fn remember_config(&mut self, config: ConfigFile) {
        self.config = config;
    }

    pub fn pid(&self) -> Option<u32> {
        match &self.process {
            EngineProcess::Child(child) => child.id(),
            EngineProcess::Adopted { pid, exited } => (!*exited).then_some(*pid),
        }
    }

    pub async fn wait(&mut self) -> Result<std::process::ExitStatus> {
        match &mut self.process {
            EngineProcess::Child(child) => Ok(child.wait().await?),
            EngineProcess::Adopted { pid, exited } => {
                ensure!(!*exited, "ядро Xray уже завершилось");
                let mut sigchld =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child())?;
                loop {
                    let mut status: libc::c_int = 0;
                    // SAFETY: pid is our adopted direct child process.
                    let res =
                        unsafe { libc::waitpid(*pid as libc::pid_t, &mut status, libc::WNOHANG) };
                    if res == *pid as libc::pid_t {
                        *exited = true;
                        use std::os::unix::process::ExitStatusExt;
                        return Ok(std::process::ExitStatus::from_raw(status));
                    }
                    if res < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        *exited = true;
                        return Err(err.into());
                    }
                    tokio::select! {
                        _ = sigchld.recv() => {},
                        _ = time::sleep(Duration::from_millis(250)) => {},
                    }
                }
            }
        }
    }

    pub async fn stop(self) -> Result<()> {
        self.stop_for_restart().await.map(|_| ())
    }

    pub async fn stop_for_restart(mut self) -> Result<ConfigFile> {
        match &mut self.process {
            EngineProcess::Child(child) => {
                if child.try_wait()?.is_none() {
                    if let Some(pid) = child.id() {
                        // SAFETY: pid is the live direct child owned by this Engine.
                        unsafe { libc::kill(pid as i32, libc::SIGTERM) };
                    }
                    if time::timeout(Duration::from_secs(1), child.wait())
                        .await
                        .is_err()
                    {
                        child.kill().await?;
                    }
                }
            }
            EngineProcess::Adopted { pid, exited } => {
                if !*exited {
                    stop_adopted_child(*pid).await;
                    *exited = true;
                }
            }
        }
        Ok(self.config)
    }
}

pub async fn stop_adopted_child(pid: u32) {
    let mut status: libc::c_int = 0;
    // SAFETY: pid is our adopted direct child process.
    let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    if waited == 0 {
        // SAFETY: pid is our live child.
        unsafe { libc::kill(pid as i32, libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let res = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
            if res != 0 {
                break;
            }
            if Instant::now() >= deadline {
                unsafe { libc::kill(pid as i32, libc::SIGKILL) };
                unsafe { libc::waitpid(pid as i32, &mut status, 0) };
                break;
            }
            time::sleep(Duration::from_millis(25)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_only_rules_allows_geo_asset_version_change_when_non_rule_digest_matches() {
        let dir = tempfile::tempdir().unwrap();
        let cfg1 = json!({
            "inbounds": [{"tag": "local-socks", "port": 18388}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"domainStrategy": "AsIs", "rules": [{"type": "field", "ip": ["ext:rkn.dat:RU"], "outboundTag": "direct"}]}
        });
        let cfg2 = json!({
            "inbounds": [{"tag": "local-socks", "port": 18388}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"domainStrategy": "AsIs", "rules": [{"type": "field", "ip": ["ext:rkn.dat:RU"], "outboundTag": "direct"}]}
        });
        let cfg3 = json!({
            "inbounds": [{"tag": "local-socks", "port": 18389}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"domainStrategy": "AsIs", "rules": [{"type": "field", "ip": ["ext:rkn.dat:RU"], "outboundTag": "direct"}]}
        });
        let d1 = Builder::new()
            .prefix("xray-geo-")
            .tempdir_in(dir.path())
            .unwrap();
        let d2 = Builder::new()
            .prefix("xray-geo-")
            .tempdir_in(dir.path())
            .unwrap();
        let f1 = ConfigFile {
            file: OwnedFile::Temp(write_private(&cfg1, dir.path()).unwrap()),
            assets: Some(Arc::new(AssetFiles {
                dir: OwnedDir::Temp(d1),
                versions: vec![("rkn".into(), "aaa".into())],
            })),
            non_rule_digest: non_rule_digest(&cfg1).unwrap(),
            has_access_log: false,
        };
        let f2 = ConfigFile {
            file: OwnedFile::Temp(write_private(&cfg2, dir.path()).unwrap()),
            assets: Some(Arc::new(AssetFiles {
                dir: OwnedDir::Temp(d2),
                versions: vec![("rkn".into(), "bbb".into())],
            })),
            non_rule_digest: non_rule_digest(&cfg2).unwrap(),
            has_access_log: false,
        };
        let f3 = ConfigFile {
            file: OwnedFile::Temp(write_private(&cfg3, dir.path()).unwrap()),
            assets: None,
            non_rule_digest: non_rule_digest(&cfg3).unwrap(),
            has_access_log: false,
        };
        assert!(f1.changes_only_rules(&f2));
        assert_ne!(f1.fingerprint().unwrap(), f2.fingerprint().unwrap());
        assert!(!f1.changes_only_rules(&f3));
    }

    #[test]
    fn exit_group_switch_preserves_non_rule_digest_and_allows_hot_reload() {
        use crate::exit_groups::ExitGroup;
        use crate::runtime::Selected;
        use crate::vpn_health::Health;

        let dir = tempfile::tempdir().unwrap();
        let mut plan = Plan {
            default_target: "grp-main".into(),
            profiles: vec![
                Profile {
                    id: "awg-main".into(),
                    protocol: "amneziawg".into(),
                    interface: "nwg2".into(),
                    ..Default::default()
                },
                Profile {
                    id: "vless-bkp".into(),
                    protocol: "vless".into(),
                    outbound: Some(json!({
                        "protocol": "vless",
                        "settings": {"vnext": [{"address": "203.0.113.10", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}]}]}
                    })),
                    ..Default::default()
                },
            ],
            exit_groups: vec![ExitGroup {
                id: "grp-main".into(),
                member_ids: vec!["awg-main".into(), "vless-bkp".into()],
                ..Default::default()
            }],
            ..Plan::default()
        };
        let geo = GeoCache::default();
        plan.normalize(&geo).unwrap();

        let selected = Selected {
            vpn: true,
            profile: "grp-main".into(),
            ..Default::default()
        };
        let health = Health::from_adopted(19876, "u".into(), "p".into()).unwrap();

        let active_a = HashMap::from([("grp-main".into(), "awg-main".into())]);
        let prepared_a = selected.apply_with_groups(plan.clone(), &active_a);
        let policy_a = prepared_a.policy(false, None, &geo).unwrap();
        let mut rt_a =
            compile_runtime(&prepared_a, false, &policy_a, &HashMap::new(), &geo).unwrap();
        health.append_config(&mut rt_a.json, &prepared_a).unwrap();
        // Critic B1 check: awgNative freedom outbound MUST set domainStrategy: UseIPv4
        let awg_out = rt_a.json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "awg-main")
            .unwrap();
        assert_eq!(awg_out["settings"]["domainStrategy"], "UseIPv4");
        let file_a = rt_a.write(dir.path(), &geo, None).unwrap();

        let active_b = HashMap::from([("grp-main".into(), "vless-bkp".into())]);
        let prepared_b = selected.apply_with_groups(plan, &active_b);
        let policy_b = prepared_b.policy(false, None, &geo).unwrap();
        let mut rt_b =
            compile_runtime(&prepared_b, false, &policy_b, &HashMap::new(), &geo).unwrap();
        health.append_config(&mut rt_b.json, &prepared_b).unwrap();
        let file_b = rt_b.write(dir.path(), &geo, Some(&file_a)).unwrap();

        // Simulate Engine with active routing API socket dir
        let api_dir = tempfile::tempdir_in(dir.path()).unwrap();
        let engine = Engine::adopt(999999, file_a, Some(api_dir.path().to_path_buf()));
        assert!(
            engine.can_reload_rules(&file_b),
            "ExitGroup active member switch MUST satisfy can_reload_rules() == true"
        );
        // Prevent Adopted drop from trying to delete api_dir before tempdir cleans up
        let _ = engine.into_handoff();
    }

    #[test]
    fn multi_segment_emits_per_segment_dokodemo_door_strictly_bound_to_router_ip() {
        use crate::config::{ExtraLanSegment, Transparent};

        let mut plan = Plan {
            panel_host: "192.168.1.1".into(),
            panel_network: "192.168.1.0/24".into(),
            transparent: Some(Transparent {
                interface: "br0".into(),
                source: "192.168.1.0/24".into(),
                port: 18954,
                mode: "redirect-tcp".into(),
            }),
            extra_segments: vec![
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
            ],
            ..Plan::default()
        };
        let geo = GeoCache::default();
        plan.normalize(&geo).unwrap();
        let policy = plan.policy(true, None, &geo).unwrap();
        let cfg = compile(&plan, true, &policy, &HashMap::new()).unwrap();
        let inbounds = cfg["inbounds"].as_array().unwrap();

        let br0 = inbounds
            .iter()
            .find(|i| i["tag"] == "lan-transparent")
            .unwrap();
        assert_eq!(br0["listen"], "192.168.1.1");

        let br2 = inbounds
            .iter()
            .find(|i| i["tag"] == "lan-transparent-br2")
            .unwrap();
        assert_eq!(br2["listen"], "192.168.2.1");
        assert_eq!(br2["port"], 18954);
        assert_eq!(br2["protocol"], "dokodemo-door");

        // Disabled br3 must NOT emit an inbound, and NO inbound may bind 0.0.0.0.
        assert!(!inbounds.iter().any(|i| i["tag"] == "lan-transparent-br3"));
        assert!(!inbounds.iter().any(|i| i["listen"] == "0.0.0.0"));

        // Hybrid TPROXY mode emits TCP REDIRECT inbounds on panel_host + enabled extra segments
        // AND a dedicated UDP TPROXY inbound on 127.0.0.1, all referenced in device-scoped routing rules.
        plan.transparent.as_mut().unwrap().mode = "tproxy".into();
        plan.devices.push(routehub_policy::Device {
            mac: "aa:bb:cc:dd:ee:ff".into(),
            label: "Laptop".into(),
            addresses: vec!["192.168.1.42".into()],
            mode: "override".into(),
            default_target: "direct".into(),
            ..Default::default()
        });
        plan.normalize(&geo).unwrap();
        let tproxy_policy = plan.policy(true, None, &geo).unwrap();
        let tproxy_cfg = compile(&plan, true, &tproxy_policy, &HashMap::new()).unwrap();
        let tproxy_inbounds = tproxy_cfg["inbounds"].as_array().unwrap();
        let tp_br0 = tproxy_inbounds
            .iter()
            .find(|i| i["tag"] == "lan-transparent")
            .unwrap();
        assert_eq!(tp_br0["listen"], "192.168.1.1");
        assert_eq!(tp_br0["settings"]["network"], "tcp");
        assert_eq!(tp_br0["streamSettings"]["sockopt"]["tproxy"], "redirect");

        let tp_br2 = tproxy_inbounds
            .iter()
            .find(|i| i["tag"] == "lan-transparent-br2")
            .unwrap();
        assert_eq!(tp_br2["listen"], "192.168.2.1");
        assert_eq!(tp_br2["settings"]["network"], "tcp");
        assert_eq!(tp_br2["streamSettings"]["sockopt"]["tproxy"], "redirect");

        let tp_udp = tproxy_inbounds
            .iter()
            .find(|i| i["tag"] == "lan-transparent-udp")
            .unwrap();
        assert_eq!(tp_udp["listen"], "127.0.0.1");
        assert_eq!(tp_udp["port"], 18954);
        assert_eq!(tp_udp["settings"]["network"], "udp");
        assert_eq!(tp_udp["streamSettings"]["sockopt"]["tproxy"], "tproxy");

        assert!(
            !tproxy_inbounds
                .iter()
                .any(|i| i["tag"] == "lan-transparent-br3")
        );
        assert!(!tproxy_inbounds.iter().any(|i| i["listen"] == "0.0.0.0"));

        // Verify all 3 Hybrid TPROXY inbound tags are attached to LAN routing rules.
        let tproxy_rules = tproxy_cfg["routing"]["rules"].as_array().unwrap();
        assert!(
            tproxy_rules.iter().any(|r| {
                r.get("inboundTag")
                    .and_then(Value::as_array)
                    .is_some_and(|tags| {
                        tags.contains(&json!("lan-transparent"))
                            && tags.contains(&json!("lan-transparent-br2"))
                            && tags.contains(&json!("lan-transparent-udp"))
                    })
            }),
            "Hybrid TPROXY routing rules must include lan-transparent, lan-transparent-br2, and lan-transparent-udp"
        );
    }

    #[test]
    fn access_log_flag_detected_on_adopt_and_paused_profile_maps_to_block() {
        use crate::runtime::Selected;
        use routehub_policy::Rule;

        let dir = tempfile::tempdir().unwrap();
        let mut plan = Plan {
            default_target: "direct".into(),
            profiles: vec![Profile {
                id: "vpn-1".into(),
                protocol: "vless".into(),
                uri: "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443".into(),
                disabled: true,
                ..Default::default()
            }],
            rules: vec![Rule {
                name: "Blocked via paused".into(),
                domain: "example.com".into(),
                target: "vpn-1".into(),
                ..Default::default()
            }],
            ..Plan::default()
        };
        let geo = GeoCache::default();
        plan.normalize(&geo).unwrap();
        let selected = Selected {
            vpn: true,
            profile: "vpn-1".into(),
            ..Default::default()
        };
        let applied = selected.apply_with_groups(plan, &HashMap::new());
        assert_eq!(applied.rules[0].target, "@block");
        assert!(applied.health_target.is_empty());

        let policy = applied.policy(false, None, &geo).unwrap();
        let mut rt = compile_runtime(&applied, false, &policy, &HashMap::new(), &geo).unwrap();
        let without_log = rt.write(dir.path(), &geo, None).unwrap();
        assert!(!without_log.has_access_log());

        set_access_log(&mut rt.json, &dir.path().join("xray-access.log"));
        let with_log = rt.write(dir.path(), &geo, None).unwrap();
        assert!(with_log.has_access_log());
    }

    #[test]
    fn tproxy_merges_0x53000_mark_without_clobbering_sockopt_and_skips_zapret_block_loopback_socks()
    {
        use crate::config::{Transparent, ZapretServices};

        let mut plan = Plan {
            panel_host: "192.168.1.1".into(),
            panel_network: "192.168.1.0/24".into(),
            zapret: true,
            zapret_services: Some(ZapretServices {
                youtube: true,
                discord: false,
            }),
            transparent: Some(Transparent {
                interface: "br0".into(),
                source: "192.168.1.0/24".into(),
                port: 18954,
                mode: "tproxy".into(),
            }),
            default_target: "vless-1".into(),
            profiles: vec![
                Profile {
                    id: "vless-1".into(),
                    protocol: "vless".into(),
                    outbound: Some(json!({
                        "protocol": "vless",
                        "settings": {"vnext": [{"address": "203.0.113.10", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}]}]},
                        "streamSettings": {
                            "network": "tcp",
                            "security": "reality",
                            "sockopt": {"tcpFastOpen": true}
                        }
                    })),
                    ..Default::default()
                },
                Profile {
                    id: "awg-iface".into(),
                    protocol: "amneziawg".into(),
                    interface: "nwg2".into(),
                    ..Default::default()
                },
                Profile {
                    id: "awg-managed".into(),
                    protocol: "amneziawg".into(),
                    awg_config: format!(
                        "[Interface]\nPrivateKey={}\nAddress=10.8.0.2/32\n[Peer]\nPublicKey={}\nEndpoint=203.0.113.11:51820\nAllowedIPs=0.0.0.0/0\n",
                        base64::Engine::encode(
                            &base64::engine::general_purpose::STANDARD,
                            [1u8; 32]
                        ),
                        base64::Engine::encode(
                            &base64::engine::general_purpose::STANDARD,
                            [2u8; 32]
                        ),
                    ),
                    awg_version: "2.0".into(),
                    ..Default::default()
                },
            ],
            rules: vec![
                routehub_policy::Rule {
                    name: "AWG iface".into(),
                    domain: "iface.example".into(),
                    target: "awg-iface".into(),
                    ..Default::default()
                },
                routehub_policy::Rule {
                    name: "AWG managed".into(),
                    domain: "managed.example".into(),
                    target: "awg-managed".into(),
                    ..Default::default()
                },
            ],
            ..Plan::default()
        };
        let geo = GeoCache::default();
        plan.normalize(&geo).unwrap();
        let managed = HashMap::from([("awg-managed".to_owned(), 19123u16)]);
        let policy = plan.policy(true, None, &geo).unwrap();
        let cfg = compile(&plan, true, &policy, &managed).unwrap();
        let outbounds = cfg["outbounds"].as_array().unwrap();

        let find = |tag: &str| outbounds.iter().find(|o| o["tag"] == tag).unwrap();
        assert_eq!(find("direct")["streamSettings"]["sockopt"]["mark"], 0x53000);
        assert_eq!(find("zapret")["streamSettings"]["sockopt"]["mark"], 0x51000);
        assert!(find("@block").get("streamSettings").is_none());
        assert!(find("awg-managed").get("streamSettings").is_none());

        // Existing sockopt fields MUST NOT be clobbered!
        let vless = find("vless-1");
        assert_eq!(vless["streamSettings"]["security"], "reality");
        assert_eq!(vless["streamSettings"]["sockopt"]["tcpFastOpen"], true);
        assert_eq!(vless["streamSettings"]["sockopt"]["mark"], 0x53000);

        let awg = find("awg-iface");
        assert_eq!(awg["streamSettings"]["sockopt"]["interface"], "nwg2");
        assert_eq!(awg["streamSettings"]["sockopt"]["mark"], 0x53000);

        // redirect-tcp MUST NOT inject 0x53000
        plan.transparent.as_mut().unwrap().mode = "redirect-tcp".into();
        let policy_rd = plan.policy(true, None, &geo).unwrap();
        let cfg_rd = compile(&plan, true, &policy_rd, &managed).unwrap();
        let direct_rd = cfg_rd["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "direct")
            .unwrap();
        assert!(direct_rd.get("streamSettings").is_none());
    }

    #[test]
    fn discord_voice_udp_rule_ordering_cidr_scoping_and_split_brain_prevention() {
        use crate::config::{ExtraLanSegment, Transparent, ZapretServices};
        use routehub_policy::NamedSet;

        let make_plan = |mode: &str, discord_zapret: bool, discord_vpn_rules: bool| {
            let mut named_sets = Vec::new();
            let mut rules = vec![routehub_policy::Rule {
                name: "User rule".into(),
                domain: "custom.example".into(),
                target: "vpn-1".into(),
                ..Default::default()
            }];
            if discord_vpn_rules {
                named_sets.push(NamedSet {
                    id: "vpn-discord-media-ip".into(),
                    name: "Discord voice IPs".into(),
                    kind: "cidrs".into(),
                    entries: vec![
                        "104.29.128.0/19".into(), // duplicate of built-in -> must deduplicate
                        "198.51.100.0/24".into(), // extra user voice CIDR -> must be merged
                    ],
                });
                rules.push(routehub_policy::Rule {
                    name: "Discord · VPN".into(),
                    domain: "discord.com".into(),
                    target: "vpn-1".into(),
                    ..Default::default()
                });
                rules.push(routehub_policy::Rule {
                    name: "Discord · голосовые IP".into(),
                    named_set: "vpn-discord-media-ip".into(),
                    target: "vpn-1".into(),
                    ..Default::default()
                });
            }
            let mut plan = Plan {
                panel_host: "192.168.1.1".into(),
                panel_network: "192.168.1.0/24".into(),
                zapret: discord_zapret,
                zapret_services: Some(ZapretServices {
                    youtube: false,
                    discord: discord_zapret,
                }),
                transparent: Some(Transparent {
                    interface: "br0".into(),
                    source: "192.168.1.0/24".into(),
                    port: 18954,
                    mode: mode.into(),
                }),
                extra_segments: vec![ExtraLanSegment {
                    iface: "br2".into(),
                    cidr: "192.168.2.0/24".into(),
                    router_ip: "192.168.2.1".into(),
                    enabled: true,
                }],
                default_target: "vpn-1".into(),
                profiles: vec![Profile {
                    id: "vpn-1".into(),
                    protocol: "vless".into(),
                    uri: "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443".into(),
                    ..Default::default()
                }],
                rules,
                named_sets,
                ..Plan::default()
            };
            let geo = GeoCache::default();
            plan.normalize(&geo).unwrap();
            let policy = plan.policy(true, None, &geo).unwrap();
            compile(&plan, true, &policy, &HashMap::new()).unwrap()
        };

        // Verify explicit Xray UDP/TCP timeout policy and narrow UDP sniffing.
        let cfg = make_plan("tproxy", true, true);
        assert_eq!(cfg["policy"]["levels"]["0"]["handshake"], 10);
        assert_eq!(cfg["policy"]["levels"]["0"]["connIdle"], 600);
        assert_eq!(cfg["policy"]["levels"]["0"]["uplinkOnly"], 2);
        assert_eq!(cfg["policy"]["levels"]["0"]["downlinkOnly"], 5);
        let udp_inbound = cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == "lan-transparent-udp")
            .unwrap();
        assert_eq!(udp_inbound["sniffing"]["destOverride"], json!(["quic"]));

        // 1. Zapret Discord ON + user has Discord · VPN + Discord · голосовые IP:
        //    BOTH discord.com:443 AND 104.29.153.154:19312 UDP MUST match zapret BEFORE vpn-1!
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let voice_pos = rules
            .iter()
            .position(|r| {
                r["network"] == "udp"
                    && r["port"] == "19294-19344,50000-65535"
                    && r["outboundTag"] == "zapret"
                    && r["inboundTag"] == json!(["lan-transparent-udp"])
            })
            .expect(
                "CIDR-scoped discord voice UDP rule must be emitted even with Discord VPN rules",
            );
        let voice_ips = rules[voice_pos]["ip"].as_array().unwrap();
        assert_eq!(
            voice_ips,
            &vec![
                json!("66.22.192.0/18"),
                json!("104.29.128.0/19"),
                json!("162.159.128.0/17"),
                json!("138.128.136.0/21"),
                json!("198.51.100.0/24"),
            ],
            "voice rule must include built-in Discord CIDRs + deduplicated vpn-discord-media-ip CIDRs"
        );
        // 104.29.153.154 is covered by 104.29.128.0/19, while Google Meet (e.g. 142.250.82.127:19302) is NOT!
        let voice_nets: Vec<ipnet::Ipv4Net> = voice_ips
            .iter()
            .map(|v| v.as_str().unwrap().parse().unwrap())
            .collect();
        assert!(
            voice_nets
                .iter()
                .any(|n| n.contains(&"104.29.153.154".parse::<std::net::Ipv4Addr>().unwrap()))
        );
        assert!(
            !voice_nets
                .iter()
                .any(|n| n.contains(&"142.250.82.127".parse::<std::net::Ipv4Addr>().unwrap()))
        );

        let zapret_discord_domain_pos = rules
            .iter()
            .position(|r| {
                r["outboundTag"] == "zapret"
                    && r.get("domain")
                        .and_then(Value::as_array)
                        .is_some_and(|d| d.contains(&json!("domain:discord.com")))
            })
            .expect("Zapret Discord domain rule must be emitted");
        let vpn_discord_domain_pos = rules
            .iter()
            .position(|r| {
                r["outboundTag"] == "vpn-1"
                    && r.get("domain")
                        .and_then(Value::as_array)
                        .is_some_and(|d| d.contains(&json!("domain:discord.com")))
            })
            .expect("user Discord VPN domain rule present");
        let vpn_discord_ip_pos = rules
            .iter()
            .position(|r| {
                r["outboundTag"] == "vpn-1"
                    && r.get("ip")
                        .and_then(Value::as_array)
                        .is_some_and(|ips| ips.contains(&json!("104.29.128.0/19")))
            })
            .expect("user Discord VPN IP rule present");
        assert!(
            voice_pos < vpn_discord_ip_pos,
            "Zapret voice UDP rule MUST precede user Discord VPN IP rule"
        );
        assert!(
            zapret_discord_domain_pos < vpn_discord_domain_pos,
            "Zapret Discord domain rule MUST precede user Discord VPN domain rule"
        );
        assert_eq!(
            voice_pos + 1,
            zapret_discord_domain_pos,
            "voice rule sits right alongside Zapret Discord domain rules"
        );

        // 2. redirect-tcp -> NOT emitted
        let cfg_rd = make_plan("redirect-tcp", true, false);
        assert!(
            !cfg_rd["routing"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["port"] == "19294-19344,50000-65535")
        );

        // 3. Zapret Discord OFF -> neither Zapret domain nor Zapret voice UDP rule emitted;
        //    both discord.com and 104.29.128.0/19 route to vpn-1!
        let cfg_off = make_plan("tproxy", false, true);
        let rules_off = cfg_off["routing"]["rules"].as_array().unwrap();
        assert!(!rules_off.iter().any(|r| r["outboundTag"] == "zapret"));
        assert!(rules_off.iter().any(|r| {
            r["outboundTag"] == "vpn-1"
                && r.get("domain")
                    .and_then(Value::as_array)
                    .is_some_and(|d| d.contains(&json!("domain:discord.com")))
        }));
        assert!(rules_off.iter().any(|r| {
            r["outboundTag"] == "vpn-1"
                && r.get("ip")
                    .and_then(Value::as_array)
                    .is_some_and(|ips| ips.contains(&json!("104.29.128.0/19")))
        }));
    }
}
