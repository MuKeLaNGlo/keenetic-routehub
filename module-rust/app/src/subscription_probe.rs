use std::{
    borrow::Cow,
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener},
    path::Path,
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use routehub_subscriptions::{
    PROFILE_PROBE_URL, Profile, XrayProfileGroup, is_public_ipv4, lookup_public_ipv4,
    pin_profile_uri, pin_subscription_hysteria_node, pin_subscription_vless_node,
    pin_trojan_outbound, probe_active_socks_https, probe_socks_https, validate_xray_profile_group,
};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    process::{Child, Command},
    time::{sleep, timeout},
};

use crate::{
    config::{Plan, interface_name},
    xray,
};

const UNAVAILABLE: &str = "Не удалось запустить отдельную проверку туннеля.";
const TUNNEL_UNAVAILABLE: &str = "Туннель профиля недоступен для проверки.";
const CONTROL_FAILURE: &str = "Контрольный HTTPS-запрос через этот профиль не получил ответа.";
const CONTROL_UNVERIFIED: &str =
    "Контрольный HTTPS-запрос через профиль получил неожиданный ответ.";
const CONTROL_VERIFIED: &str = "Контрольный HTTPS-запрос прошёл через выбранный туннель.";
const PUBLIC_ONLY: &str = "Проверка принимает только публичный IPv4.";
const GROUP_DNS_TIMEOUT: &str = "Таймаут резолвера роутера при подготовке группы.";
const PROFILE_DNS_TIMEOUT: &str = "Таймаут DNS-резолвера роутера при подготовке профиля.";
const DNS_NO_IPV4: &str = "Резолвер роутера не вернул IPv4.";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProbeResult {
    profile: String,
    status: &'static str,
    message: Cow<'static, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latency_ms: Option<u128>,
    #[serde(skip_serializing_if = "Option::is_none")]
    alive_members: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    total_members: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    selected_member: Option<String>,
}

impl ProbeResult {
    fn unavailable(profile: String, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            profile,
            status: "unavailable",
            message: message.into(),
            latency_ms: None,
            alive_members: None,
            total_members: None,
            selected_member: None,
        }
    }

    fn unavailable_group(
        profile: String,
        message: impl Into<Cow<'static, str>>,
        total_members: usize,
    ) -> Self {
        Self {
            profile,
            status: "unavailable",
            message: message.into(),
            latency_ms: None,
            alive_members: Some(0),
            total_members: Some(total_members),
            selected_member: None,
        }
    }

    fn from_https(profile: String, result: Option<(u16, u128)>) -> Self {
        let (status, message, latency_ms) = match result {
            Some((204, elapsed)) => ("verified", CONTROL_VERIFIED, Some(elapsed)),
            Some((_, _)) => ("unverified", CONTROL_UNVERIFIED, None),
            None => ("failed", CONTROL_FAILURE, None),
        };
        Self {
            profile,
            status,
            message: Cow::Borrowed(message),
            latency_ms,
            alive_members: None,
            total_members: None,
            selected_member: None,
        }
    }
}

pub(crate) async fn run_managed_awg(id: String, port: Option<u16>) -> ProbeResult {
    let Some(port) = port.filter(|port| *port != 0) else {
        return ProbeResult::unavailable(id, TUNNEL_UNAVAILABLE);
    };
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    ProbeResult::from_https(id, probe_active_socks_https(address, false).await)
}

pub(crate) async fn run(path: &Path, profile: Profile) -> ProbeResult {
    let id = profile.id.clone();
    let total_members = profile.xray_group.as_ref().map(|group| group.members.len());
    let budget = if total_members.is_some() {
        Duration::from_secs(18)
    } else {
        Duration::from_secs(15)
    };
    timeout(budget, run_bounded(path, profile))
        .await
        .unwrap_or_else(|_| match total_members {
            Some(total) => ProbeResult::unavailable_group(id, UNAVAILABLE, total),
            None => ProbeResult::unavailable(id, UNAVAILABLE),
        })
}

async fn run_bounded(path: &Path, profile: Profile) -> ProbeResult {
    if profile.xray_group.is_some() {
        return run_group_probe(path, profile).await;
    }
    let id = profile.id.clone();
    let pinned = match timeout(Duration::from_secs(3), compile_pinned(profile)).await {
        Ok(Ok(config)) => config,
        Ok(Err(message)) => return ProbeResult::unavailable(id, message),
        Err(_) => return ProbeResult::unavailable(id, PROFILE_DNS_TIMEOUT),
    };
    let result = start(path, pinned, false).await;
    let Ok(result) = result else {
        return ProbeResult::unavailable(id, UNAVAILABLE);
    };
    ProbeResult::from_https(id, result)
}

async fn run_group_probe(path: &Path, mut profile: Profile) -> ProbeResult {
    let id = profile.id.clone();
    let Some(mut group) = profile.xray_group.take() else {
        return ProbeResult::unavailable(id, UNAVAILABLE);
    };
    let total_members = group.members.len();
    match timeout(Duration::from_secs(6), pin_group(&mut group)).await {
        Ok(Ok(_)) => {}
        Ok(Err(message)) => return ProbeResult::unavailable_group(id, message, total_members),
        Err(_) => return ProbeResult::unavailable_group(id, GROUP_DNS_TIMEOUT, total_members),
    }
    let Ok((listener, address, username, password)) = reserve_probe_socket() else {
        return ProbeResult::unavailable_group(id, UNAVAILABLE, total_members);
    };
    let config = build_group_probe_config(&group, &username, &password, address.port());
    let Ok(mut engine) =
        launch_probe_engine(path, listener, address, username, password, &config).await
    else {
        return ProbeResult::unavailable_group(id, UNAVAILABLE, total_members);
    };
    let mut tasks = tokio::task::JoinSet::new();
    for idx in 0..group.members.len() {
        let addr = engine.address;
        let member_user = format!("{}-m{idx}", engine.username);
        let pass = engine.password.clone();
        tasks.spawn(async move {
            (
                idx,
                probe_socks_https(addr, &member_user, &pass, false).await,
            )
        });
    }
    let mut results = vec![None; group.members.len()];
    while let Some(joined) = tasks.join_next().await {
        if let Ok((idx, outcome)) = joined {
            results[idx] = outcome;
        }
    }
    let _ = engine.child.kill().await;
    summarize_group_probe(id, &group, total_members, &results)
}

fn build_group_probe_config(
    group: &XrayProfileGroup,
    username: &str,
    password: &str,
    listen_port: u16,
) -> Value {
    let mut outbounds = vec![json!({"tag": "@block", "protocol": "blackhole"})];
    let mut accounts = vec![json!({"user": username, "pass": password})];
    let mut rules = Vec::with_capacity(group.members.len() + 2);
    rules.push(json!({
        "type": "field",
        "inboundTag": ["routehub-probe"],
        "user": [username],
        "outboundTag": "@block",
    }));
    for (idx, member) in group.members.iter().enumerate() {
        let member_tag = format!("@rh/member/{idx}");
        let member_user = format!("{username}-m{idx}");
        let mut outbound = member.outbound.clone();
        outbound["tag"] = json!(member_tag);
        outbounds.push(outbound);
        accounts.push(json!({"user": member_user, "pass": password}));
        rules.push(json!({
            "type": "field",
            "inboundTag": ["routehub-probe"],
            "user": [member_user],
            "outboundTag": member_tag,
        }));
    }
    rules.push(json!({
        "type": "field",
        "inboundTag": ["routehub-probe"],
        "outboundTag": "@block",
    }));
    json!({
        "log": {"loglevel": "error"},
        "inbounds": [{
            "tag": "routehub-probe",
            "listen": Ipv4Addr::LOCALHOST.to_string(),
            "port": listen_port,
            "protocol": "socks",
            "settings": {"auth": "password", "accounts": accounts},
        }],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": rules,
        },
    })
}

fn summarize_group_probe(
    id: String,
    group: &XrayProfileGroup,
    total_members: usize,
    results: &[Option<(u16, u128)>],
) -> ProbeResult {
    let mut alive_members = 0usize;
    let mut unexpected = false;
    let mut best_selectable: Option<(usize, u128)> = None;
    let mut best_any: Option<(usize, u128)> = None;

    for (idx, outcome) in results.iter().enumerate() {
        match outcome {
            Some((204, elapsed)) => {
                alive_members += 1;
                if best_any.is_none_or(|(_, best)| *elapsed < best) {
                    best_any = Some((idx, *elapsed));
                }
                if !group.members[idx].fallback_only
                    && best_selectable.is_none_or(|(_, best)| *elapsed < best)
                {
                    best_selectable = Some((idx, *elapsed));
                }
            }
            Some(_) => unexpected = true,
            None => {}
        }
    }

    let best = best_selectable.or(best_any);
    if alive_members == 0 {
        let (status, message) = if unexpected {
            ("unverified", Cow::Borrowed(CONTROL_UNVERIFIED))
        } else {
            (
                "failed",
                Cow::Owned(format!(
                    "Доступно 0 из {total_members} узлов: контрольный HTTPS-запрос не получил ответа."
                )),
            )
        };
        return ProbeResult {
            profile: id,
            status,
            message,
            latency_ms: None,
            alive_members: Some(0),
            total_members: Some(total_members),
            selected_member: None,
        };
    }

    let (best_idx, best_latency) = best.expect("alive_members > 0 guarantees a best member");
    let selected_member = group.members[best_idx]
        .label
        .clone()
        .or_else(|| member_fallback_label(&group.members[best_idx].outbound));
    if alive_members >= total_members {
        return ProbeResult {
            profile: id,
            status: "verified",
            message: Cow::Borrowed(CONTROL_VERIFIED),
            latency_ms: Some(best_latency),
            alive_members: Some(alive_members),
            total_members: Some(total_members),
            selected_member,
        };
    }

    let message = match &selected_member {
        Some(name) => Cow::Owned(format!(
            "Доступно {alive_members} из {total_members} узлов · {name}"
        )),
        None => Cow::Owned(format!("Доступно {alive_members} из {total_members} узлов")),
    };
    ProbeResult {
        profile: id,
        status: "degraded",
        message,
        latency_ms: Some(best_latency),
        alive_members: Some(alive_members),
        total_members: Some(total_members),
        selected_member,
    }
}

fn member_fallback_label(outbound: &Value) -> Option<String> {
    let settings = outbound.get("settings")?;
    let endpoint_obj = ["vnext", "servers"]
        .iter()
        .find_map(|key| settings.get(*key).and_then(|v| v.get(0)))
        .unwrap_or(settings);
    let address = endpoint_obj
        .get("address")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    let port = endpoint_obj
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p > 0);
    let secret_id = endpoint_obj
        .get("users")
        .and_then(|u| u.get(0))
        .and_then(|u| u.get("id"))
        .or_else(|| endpoint_obj.get("id"))
        .or_else(|| endpoint_obj.get("password"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    let sni = outbound
        .get("streamSettings")
        .and_then(|stream| {
            stream
                .get("tlsSettings")
                .or_else(|| stream.get("realitySettings"))
        })
        .and_then(|tls| tls.get("serverName"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or_default();
    let host = if !sni.is_empty() && address.parse::<IpAddr>().is_ok() {
        sni
    } else if !address.is_empty() {
        address
    } else {
        sni
    };
    if host.is_empty() {
        return None;
    }
    let candidate = match port {
        Some(port) if host.contains(':') && !host.starts_with('[') => format!("[{host}]:{port}"),
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    if candidate.chars().count() > 100
        || candidate.chars().any(char::is_control)
        || candidate.contains("://")
        || (!secret_id.is_empty() && candidate.contains(secret_id))
    {
        return None;
    }
    Some(candidate)
}

async fn resolve_public_ipv4(host: String) -> Result<Ipv4Addr, &'static str> {
    lookup_public_ipv4(&host)
        .await
        .map_err(|_| DNS_NO_IPV4)?
        .first()
        .copied()
        .ok_or("Публичный IPv4 среди DNS-ответов отсутствует.")
}

#[cfg(test)]
async fn public_address(endpoint: &str) -> Result<Ipv4Addr, &'static str> {
    public_address_with(endpoint, resolve_public_ipv4).await
}

async fn public_address_with<F, Fut>(endpoint: &str, resolve: F) -> Result<Ipv4Addr, &'static str>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<Ipv4Addr, &'static str>>,
{
    let (host, port) = endpoint.rsplit_once(':').ok_or(PUBLIC_ONLY)?;
    port.parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or(PUBLIC_ONLY)?;
    let literal = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(address) = literal.parse::<IpAddr>() {
        let ipv4 = match address {
            IpAddr::V4(ipv4) => Some(ipv4),
            IpAddr::V6(ipv6) => ipv6.to_ipv4_mapped(),
        };
        return ipv4.filter(|ip| is_public_ipv4(*ip)).ok_or(PUBLIC_ONLY);
    }
    if host.is_empty() || host.contains(':') {
        return Err(PUBLIC_ONLY);
    }
    resolve(host.to_owned()).await
}

async fn compile_pinned(profile: Profile) -> Result<Value, &'static str> {
    compile_pinned_with(profile, resolve_public_ipv4).await
}

async fn compile_pinned_with<F, Fut>(
    mut profile: Profile,
    resolve: F,
) -> Result<Value, &'static str>
where
    F: Fn(String) -> Fut + Send + Sync + Clone + 'static,
    Fut: std::future::Future<Output = Result<Ipv4Addr, &'static str>> + Send,
{
    if let Some(group) = &mut profile.xray_group {
        pin_group_with(group, resolve).await?;
        if group.members.len() == 1 {
            let tag = format!("@rh/member/{}/0/", profile.id);
            let mut outbound = group.members[0].outbound.clone();
            outbound["tag"] = json!(tag);
            return Ok(json!({
                "outbounds": [
                    {"tag": "@block", "protocol": "blackhole"},
                    outbound,
                ],
                "routing": {
                    "domainStrategy": "AsIs",
                    "rules": [{
                        "type": "field",
                        "inboundTag": ["routehub-probe"],
                        "outboundTag": tag,
                    }],
                },
            }));
        }
        let (members, balancer, selectors) =
            xray::group_outbound(&profile.id, group).map_err(|_| UNAVAILABLE)?;
        let mut outbounds = vec![json!({"tag":"@block","protocol":"blackhole"})];
        outbounds.extend(members);
        return Ok(json!({
            "outbounds": outbounds,
            "routing": {
                "domainStrategy": "AsIs",
                "rules": [{
                    "type": "field", "inboundTag": ["routehub-probe"], "balancerTag": balancer["tag"],
                }],
                "balancers": [balancer],
            },
            "burstObservatory": {
                "subjectSelector": selectors,
                "pingConfig": {"destination":PROFILE_PROBE_URL,"interval":"45s","sampling":2,"timeout":"4s","httpMethod":"HEAD"},
            },
        }));
    }
    if profile.protocol == "amneziawg"
        && profile.awg_config.is_empty()
        && interface_name(&profile.interface)
    {
        return Ok(json!({"outbounds":[{
            "tag":profile.id,"protocol":"freedom","settings":{"domainStrategy":"UseIPv4"},
            "streamSettings":{"sockopt":{"interface":profile.interface}},
        }]}));
    }
    Ok(json!({"outbounds":[pin_with(&profile, resolve).await?]}))
}

async fn pin_group(group: &mut XrayProfileGroup) -> Result<(usize, usize), &'static str> {
    pin_group_with(group, resolve_public_ipv4).await
}

async fn pin_group_with<F, Fut>(
    group: &mut XrayProfileGroup,
    resolve: F,
) -> Result<(usize, usize), &'static str>
where
    F: Fn(String) -> Fut + Send + Sync + Clone + 'static,
    Fut: std::future::Future<Output = Result<Ipv4Addr, &'static str>> + Send,
{
    validate_xray_profile_group(group).map_err(|_| UNAVAILABLE)?;
    let total_count = group.members.len();
    let mut tasks = tokio::task::JoinSet::new();
    for (index, member) in group.members.iter().enumerate() {
        let member_profile = Profile {
            protocol: "vless".into(),
            outbound: Some(member.outbound.clone()),
            ..Default::default()
        };
        let resolve = resolve.clone();
        tasks.spawn(async move {
            let outcome =
                match timeout(Duration::from_secs(4), pin_with(&member_profile, resolve)).await {
                    Ok(res) => res,
                    Err(_) => Err(GROUP_DNS_TIMEOUT),
                };
            (index, outcome)
        });
    }
    let mut outcomes: Vec<Option<Result<Value, &'static str>>> = vec![None; total_count];
    while let Some(result) = tasks.join_next().await {
        let (index, outcome) = result.map_err(|_| UNAVAILABLE)?;
        outcomes[index] = Some(outcome);
    }
    let mut new_index_of = vec![None; total_count];
    let mut surviving = Vec::with_capacity(total_count);
    let mut had_timeout = false;
    let mut had_dns_error = false;
    let mut first_error = None;
    for (old_idx, member) in group.members.iter().enumerate() {
        match outcomes[old_idx].take().unwrap_or(Err(UNAVAILABLE)) {
            Ok(outbound) => {
                new_index_of[old_idx] = Some(surviving.len());
                let mut cloned = member.clone();
                cloned.outbound = outbound;
                surviving.push(cloned);
            }
            Err(err) => {
                if err == GROUP_DNS_TIMEOUT {
                    had_timeout = true;
                } else if err == DNS_NO_IPV4
                    || err == "Публичный IPv4 среди DNS-ответов отсутствует."
                {
                    had_dns_error = true;
                }
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }
    }
    if !surviving.iter().any(|member| !member.fallback_only) {
        return Err(if had_timeout && !had_dns_error {
            GROUP_DNS_TIMEOUT
        } else if had_dns_error {
            DNS_NO_IPV4
        } else {
            first_error.unwrap_or(DNS_NO_IPV4)
        });
    }
    group.fallback = group
        .fallback
        .and_then(|old_idx| new_index_of.get(old_idx).copied().flatten());
    if let Some(settings) = &mut group.settings {
        settings.costs.retain_mut(|cost| {
            if let Some(new_idx) = new_index_of.get(cost.member).copied().flatten() {
                cost.member = new_idx;
                true
            } else {
                false
            }
        });
        let selectable = surviving.iter().filter(|m| !m.fallback_only).count() as i32;
        if settings.expected > selectable {
            settings.expected = selectable;
        }
    }
    group.members = surviving;
    Ok((group.members.len(), total_count))
}

/// Pin subscription-managed protocols with auxiliary transport settings
/// before starting Xray. The original subscription remains intact on disk.
pub(crate) async fn pin_catalog_profiles(plan: &mut Plan) -> Result<()> {
    let required: HashSet<&str> = std::iter::once(plan.default_target.as_str())
        .chain(
            plan.rules
                .iter()
                .filter(|r| !r.disabled)
                .map(|r| r.target.as_str()),
        )
        .chain(plan.devices.iter().flat_map(|device| {
            std::iter::once(device.default_target.as_str()).chain(
                device
                    .rules
                    .iter()
                    .filter(|r| !r.disabled)
                    .map(|r| r.target.as_str()),
            )
        }))
        .chain(Some(plan.health_target.as_str()))
        .collect();
    let standby_members: HashSet<&str> = plan
        .exit_groups
        .iter()
        .flat_map(|g| g.member_ids.iter().map(String::as_str))
        .filter(|id| !required.contains(id))
        .collect();
    timeout(Duration::from_secs(7), async {
        for profile in &mut plan.profiles {
            let is_required = required.contains(profile.id.as_str());
            let is_standby = standby_members.contains(profile.id.as_str());
            if profile.catalog_profile && !is_required && !is_standby {
                continue;
            }
            if profile.xray_group.is_some() {
                let result = {
                    let group = profile.xray_group.as_mut().expect("checked");
                    pin_group(group).await
                };
                match result {
                    Ok(_) => {
                        if profile
                            .xray_group
                            .as_ref()
                            .is_some_and(|group| group.members.len() == 1)
                        {
                            let mut group = profile.xray_group.take().expect("checked");
                            profile.outbound = Some(group.members.remove(0).outbound);
                        }
                    }
                    Err(_) if is_standby && !is_required => {
                        // Critic H1: Standby pinning is best-effort; never fail whole apply
                        // because one standby exit group member is currently unreachable.
                        continue;
                    }
                    Err(detail) => {
                        anyhow::bail!("профиль {:?}: {detail}", profile.id);
                    }
                }
            } else if profile.catalog_profile && profile.protocol == "hysteria2" {
                match pin(profile).await {
                    Ok(outbound) => profile.outbound = Some(outbound),
                    Err(_) if is_standby && !is_required => continue,
                    Err(detail) => anyhow::bail!("профиль {:?}: {detail}", profile.id),
                }
            }
        }
        Ok(())
    })
    .await
    .context("не удалось подтвердить публичные IPv4 активных профилей")?
}

async fn pin(profile: &Profile) -> Result<Value, &'static str> {
    pin_with(profile, resolve_public_ipv4).await
}

async fn pin_with<F, Fut>(profile: &Profile, resolve: F) -> Result<Value, &'static str>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<Ipv4Addr, &'static str>>,
{
    let address = public_address_with(&profile.endpoint(), resolve).await?;
    if !profile.uri.is_empty() {
        return pin_profile_uri(profile, address).map_err(|_| UNAVAILABLE);
    }
    if profile.protocol == "trojan" {
        return pin_trojan_outbound(profile, address).map_err(|_| UNAVAILABLE);
    }
    let pinned = match profile.protocol.as_str() {
        "vless" => pin_subscription_vless_node(profile, address),
        "hysteria2" => pin_subscription_hysteria_node(profile, address),
        _ => return Err(UNAVAILABLE),
    };
    pinned
        .ok()
        .and_then(|profile| profile.outbound)
        .ok_or(UNAVAILABLE)
}

struct ProbeEngine {
    address: SocketAddrV4,
    username: String,
    password: String,
    child: Child,
}

async fn start(path: &Path, config: Value, group: bool) -> Result<Option<(u16, u128)>> {
    let mut engine = start_engine(path, config).await?;
    let result = probe_socks_https(engine.address, &engine.username, &engine.password, group).await;
    let _ = engine.child.kill().await;
    Ok(result)
}

pub(crate) async fn connect_route(
    path: &Path,
    profile: Profile,
    destination: SocketAddrV4,
) -> Result<(TcpStream, Child)> {
    anyhow::ensure!(
        is_public_ipv4(*destination.ip()) && matches!(destination.port(), 80 | 443),
        "проверка принимает только публичный IPv4 и порт 80 или 443"
    );
    let is_group = profile.xray_group.is_some();
    let resolve_timeout = if is_group {
        Duration::from_secs(6)
    } else {
        Duration::from_secs(3)
    };
    timeout(Duration::from_secs(15), async {
        let config = timeout(resolve_timeout, compile_pinned(profile))
            .await
            .map_err(|_| {
                anyhow::anyhow!(if is_group {
                    GROUP_DNS_TIMEOUT
                } else {
                    PROFILE_DNS_TIMEOUT
                })
            })?
            .map_err(anyhow::Error::msg)?;
        let engine = start_engine(path, config).await?;
        let mut socket = TcpStream::connect(engine.address).await?;
        anyhow::ensure!(
            authenticate_stream(&mut socket, &engine.username, &engine.password).await?,
            "не удалось авторизоваться в SOCKS ядра"
        );
        let mut request = [5, 1, 0, 1, 0, 0, 0, 0, 0, 0];
        request[4..8].copy_from_slice(&destination.ip().octets());
        request[8..].copy_from_slice(&destination.port().to_be_bytes());
        socket.write_all(&request).await?;
        let mut reply = [0u8; 4];
        socket.read_exact(&mut reply).await?;
        anyhow::ensure!(
            reply[..3] == [5, 0, 0],
            "SOCKS не подключился к адресу проверки"
        );
        let addr_length = match reply[3] {
            1 => 4,
            3 => usize::from(socket.read_u8().await?),
            4 => 16,
            _ => anyhow::bail!("некорректный адрес в ответе SOCKS"),
        };
        let mut address_port = [0u8; 257];
        socket
            .read_exact(&mut address_port[..addr_length + 2])
            .await?;
        Ok((socket, engine.child))
    })
    .await
    .context("превышено время ожидания VPN")?
}

fn reserve_probe_socket() -> Result<(TcpListener, SocketAddrV4, String, String)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let SocketAddr::V4(address) = listener.local_addr()? else {
        anyhow::bail!("SOCKS-проверке нужен loopback IPv4");
    };
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).map_err(|_| anyhow::anyhow!("нет случайного ключа проверки"))?;
    let username = hex::encode(&nonce[..8]);
    let password = hex::encode(&nonce[8..]);
    Ok((listener, address, username, password))
}

async fn start_engine(path: &Path, mut config: Value) -> Result<ProbeEngine> {
    let (listener, address, username, password) = reserve_probe_socket()?;
    config["log"] = json!({"loglevel":"error"});
    config["inbounds"] = json!([{
        "tag":"routehub-probe", "listen":Ipv4Addr::LOCALHOST.to_string(), "port":address.port(),
        "protocol":"socks", "settings":{"auth":"password","accounts":[{"user":username,"pass":password}]},
    }]);
    launch_probe_engine(path, listener, address, username, password, &config).await
}

async fn launch_probe_engine(
    path: &Path,
    listener: TcpListener,
    address: SocketAddrV4,
    username: String,
    password: String,
    config: &Value,
) -> Result<ProbeEngine> {
    let private = xray::private_config(config)?;
    xray::check(path, &private).await?;
    drop(listener);
    let mut child = Command::new(path)
        .kill_on_drop(true)
        .args(["run", "-c"])
        .arg(private.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    wait_for_socks(address, &username, &password, &mut child).await?;
    drop(private);
    Ok(ProbeEngine {
        address,
        username,
        password,
        child,
    })
}

async fn wait_for_socks(
    address: SocketAddrV4,
    username: &str,
    password: &str,
    child: &mut Child,
) -> Result<()> {
    let until = Instant::now() + Duration::from_secs(6);
    while Instant::now() < until {
        anyhow::ensure!(
            child.try_wait()?.is_none(),
            "ядро проверки профиля завершилось"
        );
        if matches!(
            timeout(
                Duration::from_millis(200),
                authenticate_socks(address, username, password)
            )
            .await,
            Ok(Ok(true))
        ) {
            return Ok(());
        }
        sleep(Duration::from_millis(60)).await;
    }
    anyhow::bail!("ядро проверки не открыло изолированный SOCKS")
}

async fn authenticate_socks(address: SocketAddrV4, username: &str, password: &str) -> Result<bool> {
    let mut socket = TcpStream::connect(address).await?;
    authenticate_stream(&mut socket, username, password).await
}

async fn authenticate_stream(
    socket: &mut TcpStream,
    username: &str,
    password: &str,
) -> Result<bool> {
    socket.write_all(&[5, 1, 2]).await?;
    let mut reply = [0u8; 2];
    socket.read_exact(&mut reply).await?;
    if reply != [5, 2] {
        return Ok(false);
    }
    let lengths = (u8::try_from(username.len())?, u8::try_from(password.len())?);
    let mut request = Vec::with_capacity(3 + username.len() + password.len());
    request.extend_from_slice(&[1, lengths.0]);
    request.extend_from_slice(username.as_bytes());
    request.push(lengths.1);
    request.extend_from_slice(password.as_bytes());
    socket.write_all(&request).await?;
    socket
        .read_exact(&mut reply)
        .await
        .context("проверка авторизации SOCKS")?;
    Ok(reply == [1, 0])
}

#[cfg(test)]
mod tests {
    use super::*;
    use routehub_subscriptions::{XrayGroupMember, XrayProfileGroup};

    #[tokio::test]
    async fn grouped_probe_keeps_fail_closed_balancer_and_no_other_egress() {
        let member = |address| XrayGroupMember {
            protocol: "vless".into(),
            outbound: json!({
                "protocol":"vless", "settings":{"address":address,"port":443,"id":"test"},
                "streamSettings":{"security":"tls","network":"ws","wsSettings":{"path":"/"}},
            }),
            ..Default::default()
        };
        let profile = Profile {
            id: "test".into(),
            protocol: "vless".into(),
            xray_group: Some(XrayProfileGroup {
                strategy: "leastPing".into(),
                members: vec![member("1.1.1.1"), member("8.8.8.8")],
                ..Default::default()
            }),
            ..Default::default()
        };
        let config = compile_pinned(profile).await.unwrap();
        assert_eq!(config["outbounds"].as_array().unwrap().len(), 3);
        assert_eq!(config["outbounds"][0]["protocol"], "blackhole");
        assert_eq!(
            config["outbounds"][1]["streamSettings"]["tlsSettings"]["serverName"],
            "1.1.1.1"
        );
        assert_eq!(config["routing"]["balancers"][0]["fallbackTag"], "@block");
        assert_eq!(
            config["routing"]["rules"][0]["inboundTag"][0],
            "routehub-probe"
        );
        assert_eq!(
            config["burstObservatory"]["pingConfig"]["destination"],
            PROFILE_PROBE_URL
        );
    }

    #[tokio::test]
    async fn probe_rejects_local_egress_without_resolving() {
        for endpoint in [
            "127.0.0.1:443",
            "10.0.0.2:443",
            "[::1]:443",
            "192.168.1.1:443",
        ] {
            assert_eq!(public_address(endpoint).await, Err(PUBLIC_ONLY));
        }
    }

    #[tokio::test]
    async fn readiness_rejects_a_different_socks_process() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let SocketAddr::V4(address) = listener.local_addr().unwrap() else {
            panic!("IPv4 listener")
        };
        let server = async {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            client.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 2]);
            client.write_all(&[5, 0]).await.unwrap();
        };
        let (ready, ()) = tokio::join!(authenticate_socks(address, "test", "token"), server);
        assert!(!ready.unwrap());
    }

    #[tokio::test]
    async fn managed_awg_requires_a_prepared_local_socks_port() {
        let result = run_managed_awg("managed".into(), None).await;
        assert_eq!(result.profile, "managed");
        assert_eq!(result.status, "unavailable");
        assert_eq!(result.message, TUNNEL_UNAVAILABLE);
        assert_eq!(result.latency_ms, None);
    }

    #[tokio::test]
    async fn managed_awg_control_request_uses_the_local_proxy_and_reports_failure() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = async {
            let (mut client, _) = listener.accept().await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), 5);
            let count = client.read_u8().await.unwrap() as usize;
            let mut methods = vec![0; count];
            client.read_exact(&mut methods).await.unwrap();
            assert!(methods.contains(&0));
            client.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 4];
            client.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [5, 1, 0, 3]);
            let length = client.read_u8().await.unwrap() as usize;
            let mut host = vec![0; length];
            client.read_exact(&mut host).await.unwrap();
            assert_eq!(host, b"www.gstatic.com");
            assert_eq!(client.read_u16().await.unwrap(), 443);
            client
                .write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        };
        let (result, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(run_managed_awg("managed".into(), Some(port)), server)
        })
        .await
        .unwrap();
        assert_eq!(result.status, "failed");
        assert_eq!(result.latency_ms, None);
    }

    #[tokio::test]
    async fn external_awg_probe_binds_the_existing_interface() {
        let profile = Profile {
            id: "external".into(),
            protocol: "amneziawg".into(),
            interface: "Wireguard0".into(),
            ..Default::default()
        };
        let config = compile_pinned(profile).await.unwrap();
        assert_eq!(
            config["outbounds"][0]["streamSettings"]["sockopt"]["interface"],
            "Wireguard0"
        );
        assert_eq!(config["outbounds"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn pin_group_survives_partial_dns_failure_and_remaps_indices() {
        let member = |address: &str, label: &str, fallback_only: bool| XrayGroupMember {
            protocol: "vless".into(),
            label: Some(label.into()),
            outbound: json!({
                "protocol": "vless",
                "settings": {"address": address, "port": 443, "id": "test"},
                "streamSettings": {"security": "tls", "network": "ws", "wsSettings": {"path": "/"}},
            }),
            fallback_only,
        };
        let mut group = XrayProfileGroup {
            strategy: "leastLoad".into(),
            members: vec![
                member("dead-local.example.net", "dead-local", false),
                member("1.1.1.1", "alive-1", false),
                member("8.8.8.8", "alive-fb", true),
            ],
            fallback: Some(2),
            settings: Some(routehub_subscriptions::XrayGroupStrategySettings {
                expected: 2,
                costs: vec![
                    routehub_subscriptions::XrayGroupCost {
                        member: 0,
                        value: 1.0,
                    },
                    routehub_subscriptions::XrayGroupCost {
                        member: 1,
                        value: 2.0,
                    },
                    routehub_subscriptions::XrayGroupCost {
                        member: 2,
                        value: 3.0,
                    },
                ],
                ..Default::default()
            }),
        };
        let (resolved, total) = pin_group_with(&mut group, |host| async move {
            assert_eq!(host, "dead-local.example.net");
            Err(DNS_NO_IPV4)
        })
        .await
        .unwrap();
        assert_eq!((resolved, total), (2, 3));
        assert_eq!(group.members[0].label.as_deref(), Some("alive-1"));
        assert_eq!(group.members[1].label.as_deref(), Some("alive-fb"));
        assert_eq!(group.fallback, Some(1));
        let settings = group.settings.as_ref().unwrap();
        assert_eq!(settings.expected, 1);
        assert_eq!(settings.costs.len(), 2);
        assert_eq!(settings.costs[0].member, 0);
        assert_eq!(settings.costs[1].member, 1);
    }

    #[tokio::test]
    async fn compile_pinned_supports_single_surviving_group_member_and_rejects_zero() {
        let member = |address: &str, label: &str| XrayGroupMember {
            protocol: "vless".into(),
            label: Some(label.into()),
            outbound: json!({
                "protocol": "vless",
                "settings": {"address": address, "port": 443, "id": "test"},
                "streamSettings": {"security": "tls", "network": "ws", "wsSettings": {"path": "/"}},
            }),
            ..Default::default()
        };
        let one_alive = Profile {
            id: "auto-1".into(),
            protocol: "vless".into(),
            xray_group: Some(XrayProfileGroup {
                strategy: "leastPing".into(),
                members: vec![member("bad.example.net", "bad"), member("1.1.1.1", "good")],
                ..Default::default()
            }),
            ..Default::default()
        };
        let config = compile_pinned_with(one_alive, |_host| async move { Err(DNS_NO_IPV4) })
            .await
            .unwrap();
        assert_eq!(config["outbounds"].as_array().unwrap().len(), 2);
        assert_eq!(config["outbounds"][0]["protocol"], "blackhole");
        assert_eq!(
            config["routing"]["rules"][0]["outboundTag"],
            "@rh/member/auto-1/0/"
        );

        let zero_alive = Profile {
            id: "auto-0".into(),
            protocol: "vless".into(),
            xray_group: Some(XrayProfileGroup {
                strategy: "leastPing".into(),
                members: vec![
                    member("bad-1.example.net", "bad-1"),
                    member("bad-2.example.net", "bad-2"),
                ],
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            compile_pinned_with(zero_alive, |_host| async move { Err(DNS_NO_IPV4) }).await,
            Err(DNS_NO_IPV4)
        );
    }

    #[test]
    fn summarize_group_probe_reports_verified_degraded_and_failed_states() {
        let member = |label: &str| XrayGroupMember {
            protocol: "vless".into(),
            label: Some(label.into()),
            outbound: json!({"protocol": "vless"}),
            ..Default::default()
        };
        let group = XrayProfileGroup {
            strategy: "leastPing".into(),
            members: vec![member("FI-1"), member("FI-2")],
            ..Default::default()
        };

        let verified =
            summarize_group_probe("g1".into(), &group, 2, &[Some((204, 95)), Some((204, 42))]);
        assert_eq!(verified.status, "verified");
        assert_eq!(verified.latency_ms, Some(42));
        assert_eq!(verified.alive_members, Some(2));
        assert_eq!(verified.total_members, Some(2));
        assert_eq!(verified.selected_member.as_deref(), Some("FI-2"));

        let degraded = summarize_group_probe("g1".into(), &group, 3, &[Some((204, 88)), None]);
        assert_eq!(degraded.status, "degraded");
        assert_eq!(degraded.latency_ms, Some(88));
        assert_eq!(degraded.alive_members, Some(1));
        assert_eq!(degraded.total_members, Some(3));
        assert_eq!(degraded.selected_member.as_deref(), Some("FI-1"));
        assert!(degraded.message.contains("Доступно 1 из 3 узлов"));
        assert!(degraded.message.contains("FI-1"));

        let failed = summarize_group_probe("g1".into(), &group, 2, &[None, None]);
        assert_eq!(failed.status, "failed");
        assert_eq!(failed.latency_ms, None);
        assert_eq!(failed.alive_members, Some(0));
        assert_eq!(failed.total_members, Some(2));
        assert_eq!(failed.selected_member, None);

        let cfg = build_group_probe_config(&group, "u1", "p1", 1080);
        assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 3);
        assert_eq!(
            cfg["inbounds"][0]["settings"]["accounts"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        assert_eq!(cfg["routing"]["rules"][1]["user"][0], "u1-m0");
        assert_eq!(cfg["routing"]["rules"][1]["outboundTag"], "@rh/member/0");
    }

    #[tokio::test]
    async fn pin_group_leaves_members_intact_on_total_dns_failure() {
        let member = |address: &str, label: &str, fallback_only: bool| XrayGroupMember {
            protocol: "vless".into(),
            label: Some(label.into()),
            outbound: json!({
                "protocol": "vless",
                "settings": {"address": address, "port": 443, "id": "test"},
                "streamSettings": {"security": "tls", "network": "ws", "wsSettings": {"path": "/"}},
            }),
            fallback_only,
        };
        let original_members = vec![
            member("one.example.net", "node-1", false),
            member("two.example.net", "node-2", false),
            member("fb.example.net", "node-fb", true),
        ];
        let mut group = XrayProfileGroup {
            strategy: "leastLoad".into(),
            members: original_members.clone(),
            fallback: Some(2),
            settings: Some(routehub_subscriptions::XrayGroupStrategySettings {
                expected: 2,
                costs: vec![
                    routehub_subscriptions::XrayGroupCost {
                        member: 0,
                        value: 1.0,
                    },
                    routehub_subscriptions::XrayGroupCost {
                        member: 1,
                        value: 2.0,
                    },
                ],
                ..Default::default()
            }),
        };
        let err = pin_group_with(&mut group, |_host| async move { Err(DNS_NO_IPV4) })
            .await
            .unwrap_err();
        assert_eq!(err, DNS_NO_IPV4);
        assert!(group.members == original_members);
        assert_eq!(group.fallback, Some(2));
        assert_eq!(group.settings.as_ref().unwrap().costs.len(), 2);
    }

    #[test]
    fn summarize_group_probe_derives_sanitized_fallback_label_when_label_missing() {
        let group = XrayProfileGroup {
            strategy: "leastPing".into(),
            members: vec![
                XrayGroupMember {
                    protocol: "vless".into(),
                    label: None,
                    outbound: json!({
                        "protocol": "vless",
                        "settings": {
                            "vnext": [{
                                "address": "198.51.100.10",
                                "port": 443,
                                "users": [{"id": "a3333333-b333-4333-8333-a33333333333"}]
                            }]
                        },
                        "streamSettings": {
                            "security": "tls",
                            "tlsSettings": {"serverName": "fi1.example.net"}
                        }
                    }),
                    fallback_only: false,
                },
                XrayGroupMember {
                    protocol: "vless".into(),
                    label: None,
                    outbound: json!({
                        "protocol": "vless",
                        "settings": {
                            "vnext": [{
                                "address": "198.51.100.11",
                                "port": 8443,
                                "users": [{"id": "secret-uuid"}]
                            }]
                        },
                        "streamSettings": {
                            "security": "tls",
                            "tlsSettings": {"serverName": "leak-secret-uuid.example.net"}
                        }
                    }),
                    fallback_only: false,
                },
            ],
            ..Default::default()
        };

        let res = summarize_group_probe("g1".into(), &group, 2, &[Some((204, 42)), None]);
        assert_eq!(res.status, "degraded");
        assert_eq!(res.selected_member.as_deref(), Some("fi1.example.net:443"));
        assert!(res.message.contains("fi1.example.net:443"));

        let leaked = summarize_group_probe("g1".into(), &group, 2, &[None, Some((204, 30))]);
        assert_eq!(leaked.selected_member, None);
    }
}
