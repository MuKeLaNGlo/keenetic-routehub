use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, ensure};
use chrono::Utc;
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::{
            A, AAAA, HTTPS, SVCB,
            opt::EdnsCode,
            svcb::{SvcParamKey, SvcParamValue},
        },
    },
};
use ipnet::IpNet;
use routehub_policy::{Destination as PolicyDestination, Plan as PolicyPlan};
use serde::Serialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, crypto::ring, pki_types::ServerName, version},
};

use super::settings::{
    BOOTSTRAP_HOSTS, Blocklist, Ipv6GuardMode, RewriteMatch, Settings, bootstrap_ip_for_host,
    canonical_name, parse_direct_upstream,
};
use crate::vpn_health::SocksFallback;

#[derive(Clone)]
pub struct LivePolicy {
    pub policy_gen: u64,
    pub policy: Arc<PolicyPlan>,
}

const WIRE_LIMIT: usize = u16::MAX as usize;
const CACHE_LIMIT: usize = 1024;
const CACHE_BYTES: usize = 512 << 10;
const REVERSE_IP_CACHE_LIMIT: usize = 1024;
const REVERSE_IP_CACHE_TTL: Duration = Duration::from_secs(600);
const IPV4_VPN_CACHE_LIMIT: usize = 1024;
const IPV4_VPN_CACHE_MAX_TTL: Duration = Duration::from_secs(300);
const IPV4_VPN_NODATA_TTL: Duration = Duration::from_secs(60);
const IPV4_VPN_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const DOH_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(20);
const QUERY_LOG_LIMIT: usize = 600;
const BLOCKED_COUNTS_LIMIT: usize = 2000;
const TOP_BLOCKED_LIMIT: usize = 20;
const DNS_MEDIA_TYPE: &str = "application/dns-message";
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);
const HEALTH_FAILURE_THRESHOLD: u32 = 2;
const HEALTH_COOLDOWN: Duration = Duration::from_secs(30);
const SAMPLE_AD_DOMAINS: [&str; 6] = [
    "doubleclick.net",
    "ad.doubleclick.net",
    "ads.google.com",
    "pagead2.googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
];

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DnsLogEntry {
    pub id: u64,
    pub at: String,
    pub client: String,
    pub domain: String,
    pub qtype: String,
    pub outcome: &'static str,
    pub latency_ms: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule_name: Option<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TopBlockedEntry {
    pub domain: String,
    pub count: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsLogSnapshot {
    pub entries: Vec<DnsLogEntry>,
    pub total_queries: u64,
    pub total_blocked: u64,
    pub top_blocked: Vec<TopBlockedEntry>,
}

pub struct DnsQueryLog {
    next_id: u64,
    entries: VecDeque<DnsLogEntry>,
    total_queries: u64,
    total_blocked: u64,
    blocked_counts: HashMap<String, u64>,
}

impl Default for DnsQueryLog {
    fn default() -> Self {
        Self {
            next_id: 1,
            entries: VecDeque::with_capacity(QUERY_LOG_LIMIT),
            total_queries: 0,
            total_blocked: 0,
            blocked_counts: HashMap::new(),
        }
    }
}

impl DnsQueryLog {
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        client: String,
        domain: String,
        qtype: String,
        outcome: &'static str,
        latency_ms: u32,
        upstream: Option<String>,
        answer: Option<String>,
    ) {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.total_queries = self.total_queries.saturating_add(1);
        if outcome == "blocked" {
            self.total_blocked = self.total_blocked.saturating_add(1);
            if !domain.is_empty() {
                if let Some(count) = self.blocked_counts.get_mut(&domain) {
                    *count = count.saturating_add(1);
                } else if self.blocked_counts.len() < BLOCKED_COUNTS_LIMIT {
                    self.blocked_counts.insert(domain.clone(), 1);
                }
            }
        }
        if self.entries.len() == QUERY_LOG_LIMIT {
            self.entries.pop_front();
        }
        self.entries.push_back(DnsLogEntry {
            id,
            at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            client,
            domain,
            qtype,
            outcome,
            latency_ms,
            upstream,
            answer,
            device_id: None,
            device_name: None,
            route_action: None,
            matched_rule_name: None,
        });
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.total_queries = 0;
        self.total_blocked = 0;
        self.blocked_counts.clear();
    }

    pub fn snapshot(
        &self,
        only_blocked: bool,
        q: Option<&str>,
        client: Option<&str>,
        limit: usize,
    ) -> DnsLogSnapshot {
        let limit = limit.clamp(1, 500);
        let q_lower = q
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_ascii_lowercase);
        let client_filter = client.map(str::trim).filter(|value| !value.is_empty());

        let entries = self
            .entries
            .iter()
            .rev()
            .filter(|entry| !only_blocked || entry.outcome == "blocked")
            .filter(|entry| client_filter.is_none_or(|c| entry.client.eq_ignore_ascii_case(c)))
            .filter(|entry| {
                q_lower.as_deref().is_none_or(|needle| {
                    entry.domain.contains(needle)
                        || entry.client.to_ascii_lowercase().contains(needle)
                        || entry
                            .answer
                            .as_deref()
                            .is_some_and(|ans| ans.to_ascii_lowercase().contains(needle))
                })
            })
            .take(limit)
            .cloned()
            .collect();

        let mut top: Vec<TopBlockedEntry> = self
            .blocked_counts
            .iter()
            .map(|(domain, &count)| TopBlockedEntry {
                domain: domain.clone(),
                count,
            })
            .collect();
        top.sort_unstable_by(|a, b| b.count.cmp(&a.count).then_with(|| a.domain.cmp(&b.domain)));
        top.truncate(TOP_BLOCKED_LIMIT);

        DnsLogSnapshot {
            entries,
            total_queries: self.total_queries,
            total_blocked: self.total_blocked,
            top_blocked: top,
        }
    }
}

struct CompiledRewrite {
    domain: String,
    match_mode: RewriteMatch,
    ip: IpAddr,
    ip_str: String,
}

fn first_answer_ip(message: &Message) -> Option<String> {
    for record in &message.answers {
        match &record.data {
            RData::A(addr) => return Some(addr.0.to_string()),
            RData::AAAA(addr) => return Some(addr.0.to_string()),
            _ => {}
        }
    }
    for record in &message.answers {
        if let RData::CNAME(cname) = &record.data {
            return Some(canonical_name(&cname.0.to_ascii()));
        }
    }
    None
}

fn build_nodata_reply(request: &Message, question: &Query) -> Message {
    let mut reply = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    reply.metadata.recursion_desired = request.metadata.recursion_desired;
    reply.metadata.recursion_available = true;
    reply.metadata.response_code = ResponseCode::NoError;
    reply.queries.push(question.clone());
    reply
}

fn is_rrsig_covering(record: &Record, covered_types: &[RecordType]) -> bool {
    if record.record_type() != RecordType::RRSIG {
        return false;
    }
    match &record.data {
        RData::Unknown { rdata, .. } => {
            let bytes = &rdata.anything;
            if bytes.len() < 2 {
                return true;
            }
            let covered = RecordType::from(u16::from_be_bytes([bytes[0], bytes[1]]));
            covered_types.contains(&covered)
        }
        _ => true,
    }
}

fn strip_svcb_ipv6_hint(svcb: &SVCB) -> Option<SVCB> {
    let has_v6 = svcb.svc_params.iter().any(|(key, val)| {
        *key == SvcParamKey::Ipv6Hint || matches!(val, SvcParamValue::Ipv6Hint(_))
    });
    if !has_v6 {
        return None;
    }
    let filtered = svcb
        .svc_params
        .iter()
        .filter(|(key, val)| {
            *key != SvcParamKey::Ipv6Hint && !matches!(val, SvcParamValue::Ipv6Hint(_))
        })
        .cloned()
        .collect();
    Some(SVCB::new(
        svcb.svc_priority,
        svcb.target_name.clone(),
        filtered,
    ))
}

/// Strip `SvcParamValue::Ipv6Hint` from `HTTPS` (Type 65) records and remove
/// `AAAA` glue in `additionals`. Whenever any record is modified, drop matching
/// `RRSIG` records and clear the `AD` flag so DNSSEC validators never `SERVFAIL`.
pub(super) fn strip_https_ipv6_hints(reply: &mut Message) -> bool {
    let mut stripped_https = false;
    let mut stripped_aaaa = false;

    for record in reply.answers.iter_mut().chain(reply.additionals.iter_mut()) {
        match &record.data {
            RData::HTTPS(https) => {
                if let Some(updated) = strip_svcb_ipv6_hint(&https.0) {
                    record.data = RData::HTTPS(HTTPS(updated));
                    stripped_https = true;
                }
            }
            RData::SVCB(svcb) => {
                if let Some(updated) = strip_svcb_ipv6_hint(svcb) {
                    record.data = RData::SVCB(updated);
                    stripped_https = true;
                }
            }
            _ => {}
        }
    }

    let before_add = reply.additionals.len();
    reply
        .additionals
        .retain(|record| !matches!(record.data, RData::AAAA(_)));
    if reply.additionals.len() != before_add {
        stripped_aaaa = true;
    }

    if stripped_https || stripped_aaaa {
        let mut drop_types = Vec::new();
        if stripped_https {
            drop_types.push(RecordType::HTTPS);
            drop_types.push(RecordType::SVCB);
        }
        if stripped_aaaa {
            drop_types.push(RecordType::AAAA);
        }
        reply
            .answers
            .retain(|record| !is_rrsig_covering(record, &drop_types));
        reply
            .authorities
            .retain(|record| !is_rrsig_covering(record, &drop_types));
        reply
            .additionals
            .retain(|record| !is_rrsig_covering(record, &drop_types));
        reply.metadata.authentic_data = false;
        return true;
    }
    false
}

fn build_rewrite_reply(request: &Message, question: &Query, ip: IpAddr) -> Message {
    let mut reply = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    reply.metadata.authoritative = true;
    reply.metadata.recursion_desired = request.metadata.recursion_desired;
    reply.metadata.recursion_available = true;
    reply.metadata.response_code = ResponseCode::NoError;
    reply.queries.push(question.clone());
    match (question.query_type(), ip) {
        (RecordType::A, IpAddr::V4(v4)) => {
            reply.answers.push(Record::from_rdata(
                question.name().clone(),
                60,
                RData::A(A(v4)),
            ));
        }
        (RecordType::AAAA, IpAddr::V6(v6)) => {
            reply.answers.push(Record::from_rdata(
                question.name().clone(),
                60,
                RData::AAAA(AAAA(v6)),
            ));
        }
        _ => {}
    }
    reply
}

type VpnHttpCacheKey = (SocketAddrV4, String, String);

enum DohAttemptError {
    Retryable(reqwest::Error),
    Fatal(anyhow::Error),
}

fn is_retryable_doh_error(err: &reqwest::Error) -> bool {
    !err.is_timeout() && !err.is_connect() && (err.is_request() || err.is_body())
}

fn build_doh_client(proxy: Option<reqwest::Proxy>, pooled: bool) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .min_tls_version(reqwest::tls::Version::TLS_1_2);
    builder = match proxy {
        Some(proxy) => builder.proxy(proxy),
        None => builder.no_proxy(),
    };
    builder = if pooled {
        builder
            .pool_idle_timeout(DOH_POOL_IDLE_TIMEOUT)
            .pool_max_idle_per_host(2)
    } else {
        builder.pool_max_idle_per_host(0)
    };
    for (host, octets) in BOOTSTRAP_HOSTS {
        builder = builder.resolve(
            host,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), 443),
        );
    }
    Ok(builder.build()?)
}

pub(super) struct Exchange {
    pub http: reqwest::Client,
    http_fresh: reqwest::Client,
    tls: TlsConnector,
    vpn_http: Mutex<Option<(VpnHttpCacheKey, reqwest::Client, reqwest::Client)>>,
    last_fallback_warn: Mutex<Option<Instant>>,
}

pub(super) fn parse_plain_target(endpoint: &str) -> Result<SocketAddr> {
    endpoint
        .parse::<SocketAddr>()
        .or_else(|_| endpoint.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
        .map_err(Into::into)
}

fn parse_dot_target(endpoint: &str) -> Result<(String, u16)> {
    if let Ok(addr) = endpoint.parse::<SocketAddr>() {
        return Ok((addr.ip().to_string(), addr.port()));
    }
    let bare = endpoint
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(endpoint);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok((ip.to_string(), 853));
    }
    let (host, port) = endpoint.rsplit_once(':').unwrap_or((endpoint, "853"));
    Ok((host.to_owned(), port.parse::<u16>()?))
}

async fn socks5_connect(
    socks: &SocksFallback,
    target_ip: IpAddr,
    target_port: u16,
) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(socks.address).await?;
    let user = socks.user.as_bytes();
    let pass = socks.password.as_bytes();
    ensure!(
        !user.is_empty() && user.len() <= 255 && !pass.is_empty() && pass.len() <= 255,
        "некорректные учётные данные SOCKS5"
    );
    // Greeting: SOCKS5, 1 method, username/password (0x02)
    stream.write_all(&[0x05, 0x01, 0x02]).await?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    ensure!(
        greeting == [0x05, 0x02],
        "SOCKS5-прокси отклонил метод аутентификации"
    );
    // RFC 1929 username/password subnegotiation
    let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
    auth.push(0x01);
    auth.push(user.len() as u8);
    auth.extend_from_slice(user);
    auth.push(pass.len() as u8);
    auth.extend_from_slice(pass);
    stream.write_all(&auth).await?;
    let mut auth_reply = [0u8; 2];
    stream.read_exact(&mut auth_reply).await?;
    ensure!(
        auth_reply == [0x01, 0x00],
        "SOCKS5-прокси отклонил учётные данные"
    );
    // SOCKS5 CONNECT to literal IPv4/IPv6 (never invokes system DNS)
    let mut req = Vec::with_capacity(22);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target_ip.to_canonical() {
        IpAddr::V4(ip) => {
            req.push(0x01);
            req.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            req.push(0x04);
            req.extend_from_slice(&ip.octets());
        }
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await?;
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    ensure!(
        header[0] == 0x05 && header[1] == 0x00,
        "SOCKS5 CONNECT отклонён (код {})",
        header[1]
    );
    match header[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let len = stream.read_u8().await? as usize;
            let mut skip = vec![0u8; len + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        _ => return Err(anyhow!("некорректный ответ SOCKS5")),
    }
    Ok(stream)
}

impl Exchange {
    pub fn new() -> Result<Self> {
        let http = build_doh_client(None, true)?;
        let http_fresh = build_doh_client(None, false)?;
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_protocol_versions(&[&version::TLS13, &version::TLS12])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            http,
            http_fresh,
            tls: TlsConnector::from(Arc::new(tls)),
            vpn_http: Mutex::new(None),
            last_fallback_warn: Mutex::new(None),
        })
    }

    fn vpn_http_clients(
        &self,
        socks: &SocksFallback,
    ) -> Result<(reqwest::Client, reqwest::Client)> {
        let key = (socks.address, socks.user.clone(), socks.password.clone());
        let mut guard = self
            .vpn_http
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((cached_key, pooled, fresh)) = guard.as_ref()
            && *cached_key == key
        {
            return Ok((pooled.clone(), fresh.clone()));
        }
        let proxy_url = socks.proxy_url()?;
        let pooled = build_doh_client(Some(reqwest::Proxy::all(proxy_url.clone())?), true)?;
        let fresh = build_doh_client(Some(reqwest::Proxy::all(proxy_url)?), false)?;
        *guard = Some((key, pooled.clone(), fresh.clone()));
        Ok((pooled, fresh))
    }

    async fn send_doh_once(
        client: &reqwest::Client,
        endpoint: &str,
        wire: &[u8],
    ) -> std::result::Result<Message, DohAttemptError> {
        let mut response = client
            .post(endpoint)
            .header(reqwest::header::ACCEPT, DNS_MEDIA_TYPE)
            .header(reqwest::header::CONTENT_TYPE, DNS_MEDIA_TYPE)
            .body(wire.to_vec())
            .send()
            .await
            .map_err(|err| {
                if is_retryable_doh_error(&err) {
                    DohAttemptError::Retryable(err)
                } else {
                    DohAttemptError::Fatal(err.into())
                }
            })?;
        let content = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case(DNS_MEDIA_TYPE));
        if response.status() != reqwest::StatusCode::OK || !content {
            return Err(DohAttemptError::Fatal(anyhow!(
                "сервер DoH не вернул DNS-сообщение"
            )));
        }
        if !response
            .content_length()
            .is_none_or(|size| size <= WIRE_LIMIT as u64)
        {
            return Err(DohAttemptError::Fatal(anyhow!(
                "некорректный размер сообщения DoH"
            )));
        }
        let mut reply_wire = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|err| {
            if is_retryable_doh_error(&err) {
                DohAttemptError::Retryable(err)
            } else {
                DohAttemptError::Fatal(err.into())
            }
        })? {
            if chunk.len() > WIRE_LIMIT - reply_wire.len() {
                return Err(DohAttemptError::Fatal(anyhow!(
                    "некорректный размер сообщения DoH"
                )));
            }
            reply_wire.extend_from_slice(&chunk);
        }
        Message::from_vec(&reply_wire).map_err(|err| DohAttemptError::Fatal(err.into()))
    }

    async fn send_doh(
        &self,
        pooled: &reqwest::Client,
        fresh: &reqwest::Client,
        endpoint: &str,
        wire: Vec<u8>,
    ) -> Result<Message> {
        match Self::send_doh_once(pooled, endpoint, &wire).await {
            Ok(message) => Ok(message),
            Err(DohAttemptError::Fatal(err)) => Err(err),
            Err(DohAttemptError::Retryable(_)) => {
                // Retry once on a non-pooled client so a closed/stale keep-alive
                // socket never causes spurious failures or upstream cooldowns.
                match Self::send_doh_once(fresh, endpoint, &wire).await {
                    Ok(message) => Ok(message),
                    Err(DohAttemptError::Retryable(err)) => Err(err.into()),
                    Err(DohAttemptError::Fatal(err)) => Err(err),
                }
            }
        }
    }

    pub async fn send_via_vpn(
        &self,
        protocol: &str,
        endpoint: &str,
        question: &Message,
        socks: &SocksFallback,
    ) -> Result<Message> {
        let id = if protocol == "doh" { 0 } else { random_id()? };
        let mut out = question.clone();
        out.metadata.id = id;
        let wire = out.to_vec()?;
        let reply = match protocol {
            "plain" => {
                let target = parse_plain_target(endpoint)?;
                let mut stream = socks5_connect(socks, target.ip(), target.port()).await?;
                stream_exchange(&mut stream, &wire).await?
            }
            "dot" => {
                let (host, port) = parse_dot_target(endpoint)?;
                let target_ip = host
                    .parse::<IpAddr>()
                    .ok()
                    .or_else(|| bootstrap_ip_for_host(&host))
                    .ok_or_else(|| {
                        anyhow!("для DoT через VPN требуется IP или известный bootstrap IP")
                    })?;
                let connection = socks5_connect(socks, target_ip, port).await?;
                let mut secured = self
                    .tls
                    .connect(ServerName::try_from(host)?, connection)
                    .await?;
                stream_exchange(&mut secured, &wire).await?
            }
            "doh" => {
                let (pooled, fresh) = self.vpn_http_clients(socks)?;
                self.send_doh(&pooled, &fresh, endpoint, wire).await?
            }
            _ => return Err(anyhow!("неизвестный протокол DNS")),
        };
        checked(question, reply, id, false)
    }

    pub async fn send_with_policy(
        &self,
        settings: &Settings,
        endpoint: &str,
        question: &Message,
        socks: Option<&SocksFallback>,
        fallback_counter: Option<&AtomicU64>,
    ) -> Result<Message> {
        if !settings.via_vpn {
            return self.send(&settings.protocol, endpoint, question).await;
        }
        let vpn_err = match socks {
            Some(socks) => match self
                .send_via_vpn(&settings.protocol, endpoint, question, socks)
                .await
            {
                Ok(answer) => return Ok(answer),
                Err(err) => err,
            },
            None => anyhow!("VPN-канал недоступен для DNS"),
        };
        if settings.fallback_direct {
            if let Some(counter) = fallback_counter {
                counter.fetch_add(1, Ordering::Relaxed);
            }
            let should_log = {
                let mut last = self
                    .last_fallback_warn
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let now = Instant::now();
                if last.is_none_or(|prev| {
                    now.saturating_duration_since(prev) >= Duration::from_secs(60)
                }) {
                    *last = Some(now);
                    true
                } else {
                    false
                }
            };
            if should_log {
                eprintln!(
                    "DNS via VPN failed ({vpn_err}); falling back to direct upstream {endpoint}"
                );
            }
            return self.send(&settings.protocol, endpoint, question).await;
        }
        Err(vpn_err)
    }

    pub async fn send(
        &self,
        protocol: &str,
        endpoint: &str,
        question: &Message,
    ) -> Result<Message> {
        if protocol == "plain" {
            return plain(parse_plain_target(endpoint)?, question).await;
        }
        let id = if protocol == "doh" { 0 } else { random_id()? };
        let mut out = question.clone();
        out.metadata.id = id;
        let wire = out.to_vec()?;
        let reply = match protocol {
            "dot" => {
                let (host, port) = parse_dot_target(endpoint)?;
                let connection = if let Some(ip) = bootstrap_ip_for_host(&host) {
                    TcpStream::connect((ip, port)).await?
                } else {
                    TcpStream::connect((host.as_str(), port)).await?
                };
                let mut secured = self
                    .tls
                    .connect(ServerName::try_from(host)?, connection)
                    .await?;
                stream_exchange(&mut secured, &wire).await?
            }
            "doh" => {
                self.send_doh(&self.http, &self.http_fresh, endpoint, wire)
                    .await?
            }
            _ => return Err(anyhow!("неизвестный протокол DNS")),
        };
        checked(question, reply, id, false)
    }
}

fn random_id() -> Result<u16> {
    let mut bytes = [0; 2];
    getrandom::fill(&mut bytes).map_err(anyhow::Error::msg)?;
    Ok(u16::from_ne_bytes(bytes))
}

pub(super) async fn plain(endpoint: SocketAddr, question: &Message) -> Result<Message> {
    let bind = if endpoint.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(endpoint).await?;
    let id = random_id()?;
    let mut out = question.clone();
    out.metadata.id = id;
    let wire = out.to_vec()?;
    socket.send(&wire).await?;
    // Reuse a bounded buffer. TC is evaluated only for a match to this transaction.
    let mut packet = [0u8; 4096];
    let size = socket.recv(&mut packet).await?;
    let reply = checked(question, Message::from_vec(&packet[..size])?, id, true)?;
    if !reply.metadata.truncation {
        return Ok(reply);
    }
    let mut connection = TcpStream::connect(endpoint).await?;
    checked(
        question,
        stream_exchange(&mut connection, &wire).await?,
        id,
        false,
    )
}

async fn stream_exchange(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    wire: &[u8],
) -> Result<Message> {
    write_frame(stream, wire).await?;
    let response = read_frame(stream).await?;
    Ok(Message::from_vec(&response)?)
}

pub async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let length = stream.read_u16().await?;
    ensure!(length >= 12, "некорректный размер сообщения DNS");
    let mut buffer = vec![0; usize::from(length)];
    stream.read_exact(&mut buffer).await?;
    Ok(buffer)
}

pub async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), wire: &[u8]) -> Result<()> {
    stream.write_u16(wire.len().try_into()?).await?;
    stream.write_all(wire).await?;
    Ok(())
}

fn checked(
    request: &Message,
    mut reply: Message,
    id: u16,
    allow_truncated: bool,
) -> Result<Message> {
    ensure!(
        reply.metadata.message_type == MessageType::Response
            && reply.metadata.id == id
            && reply.metadata.op_code == request.metadata.op_code
            && (!reply.metadata.truncation || allow_truncated)
            && reply.signature.is_none()
            && matches!((&request.queries[..], &reply.queries[..]), ([question], [answer])
                if question.name() == answer.name() && question.query_type() == answer.query_type()
                    && question.query_class() == answer.query_class()),
        "DNS-сервер вернул ответ на другой запрос"
    );
    reply.metadata.id = request.metadata.id;
    Ok(reply)
}

pub fn error_reply(request: &Message, code: ResponseCode) -> Message {
    let mut result = Message::error_msg(request.metadata.id, request.metadata.op_code, code);
    result.metadata.recursion_desired = request.metadata.recursion_desired;
    result.metadata.checking_disabled = request.metadata.checking_disabled;
    result
        .queries
        .extend(request.queries.iter().take(1).cloned());
    result
}

pub fn test_query() -> Result<Message> {
    let mut query = Message::new(random_id()?, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.queries.push(Query::query(
        Name::from_ascii("example.org.")?,
        RecordType::A,
    ));
    Ok(query)
}

pub fn has_answer(message: &Message) -> bool {
    message.metadata.response_code == ResponseCode::NoError && !message.answers.is_empty()
}

fn suffix_match(name: &str, mut contains: impl FnMut(&str) -> bool) -> bool {
    let mut candidate = name;
    while !candidate.is_empty() {
        if contains(candidate) {
            return true;
        }
        let Some((_, suffix)) = candidate.split_once('.') else {
            break;
        };
        candidate = suffix;
    }
    false
}

fn native_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    if !name.contains('.') {
        return psl::suffix(name.as_bytes())
            .is_none_or(|suffix| suffix.typ() != Some(psl::Type::Icann));
    }
    if suffix_match(name, |suffix| {
        matches!(suffix, "home.arpa" | "lan" | "local" | "localdomain")
    }) {
        return true;
    }
    static PRIVATE: OnceLock<[IpNet; 8]> = OnceLock::new();
    let networks = PRIVATE.get_or_init(|| {
        [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "127.0.0.0/8",
            "fc00::/7",
            "fe80::/10",
            "::1/128",
        ]
        .map(|raw| raw.parse().expect("built-in local DNS networks"))
    });
    reverse_prefix(name).is_some_and(|prefix| {
        networks.iter().any(|network| {
            prefix.prefix_len() >= network.prefix_len() && network.contains(&prefix.addr())
        })
    })
}

fn reverse_prefix(name: &str) -> Option<IpNet> {
    if let Some(labels) = name.strip_suffix(".in-addr.arpa") {
        let mut bytes = [0u8; 4];
        let mut count = 0;
        for label in labels.rsplit('.') {
            let byte = label.parse::<u8>().ok()?;
            if label.starts_with('+') || (label.starts_with('0') && label.len() > 1) {
                return None;
            }
            *bytes.get_mut(count)? = byte;
            count += 1;
        }
        return IpNet::new(IpAddr::V4(bytes.into()), (count * 8) as u8).ok();
    }
    let labels = name.strip_suffix(".ip6.arpa")?;
    let mut bytes = [0u8; 16];
    let mut count = 0;
    for label in labels.rsplit('.') {
        if label.len() != 1 {
            return None;
        }
        let value = u8::from_str_radix(label, 16).ok()?;
        *bytes.get_mut(count / 2)? |= value << (4 * (1 - count % 2));
        count += 1;
    }
    IpNet::new(IpAddr::V6(bytes.into()), (count * 4) as u8).ok()
}

#[derive(PartialEq, Eq, Hash)]
struct CacheKey {
    name: String,
    kind: RecordType,
    dnssec: bool,
    checking: bool,
    direct_split: bool,
}

struct Entry {
    wire: Vec<u8>,
    stored: Instant,
    ttl: u32,
}

#[derive(Default)]
struct Cache {
    entries: HashMap<CacheKey, Entry>,
    bytes: usize,
}

impl Cache {
    fn get(&mut self, key: &CacheKey, request: &Message, now: Instant) -> Option<Message> {
        let entry = self.entries.get(key)?;
        let age = now.saturating_duration_since(entry.stored).as_secs();
        if age >= u64::from(entry.ttl) {
            if let Some(entry) = self.entries.remove(key) {
                self.bytes -= entry.wire.len();
            }
            return None;
        }
        let mut result = Message::from_vec(&entry.wire).ok()?;
        result.metadata.id = request.metadata.id;
        result.queries.clone_from(&request.queries);
        if request.edns.is_none() {
            result.edns = None;
        } else if let Some(edns) = &mut result.edns {
            edns.options_mut().as_mut().clear();
        }
        for record in result
            .answers
            .iter_mut()
            .chain(&mut result.authorities)
            .chain(&mut result.additionals)
        {
            record.ttl = record.ttl.saturating_sub(age as u32);
        }
        Some(result)
    }

    fn insert(&mut self, key: CacheKey, message: &Message, now: Instant) {
        if !has_answer(message) {
            return;
        }
        let ttl = message
            .answers
            .iter()
            .chain(&message.authorities)
            .chain(&message.additionals)
            .map(|record| record.ttl)
            .min()
            .unwrap_or_default()
            .min(3600);
        let Ok(wire) = message.to_vec() else { return };
        if ttl == 0 || wire.len() > CACHE_BYTES {
            return;
        }
        while self.entries.len() >= CACHE_LIMIT || self.bytes + wire.len() > CACHE_BYTES {
            let Some(eviction) = self.entries.keys().next() else {
                break;
            };
            let eviction = CacheKey {
                name: eviction.name.clone(),
                kind: eviction.kind,
                dnssec: eviction.dnssec,
                checking: eviction.checking,
                direct_split: eviction.direct_split,
            };
            if let Some(removed) = self.entries.remove(&eviction) {
                self.bytes -= removed.wire.len();
            }
        }
        self.bytes += wire.len();
        if let Some(removed) = self.entries.insert(
            key,
            Entry {
                wire,
                stored: now,
                ttl,
            },
        ) {
            self.bytes -= removed.wire.len();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveUpstream {
    None,
    Primary,
    Fallback,
}

impl ActiveUpstream {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Primary => "primary",
            Self::Fallback => "fallback",
        }
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamStatus {
    pub ok: bool,
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub consecutive_failures: u32,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ResolverStatus {
    pub active: &'static str,
    pub primary_ok: bool,
    pub secondary_ok: bool,
    pub primary_status: UpstreamStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secondary_status: Option<UpstreamStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct_status: Option<UpstreamStatus>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct EndpointHealth {
    consecutive_failures: u32,
    cooldown_until: Option<Instant>,
    last_ok: Option<bool>,
    last_latency_ms: Option<u64>,
    last_error: Option<String>,
}

impl EndpointHealth {
    fn in_cooldown(&self, now: Instant) -> bool {
        self.cooldown_until.is_some_and(|until| now < until)
    }

    pub(super) fn record_success(&mut self, latency_ms: u64) {
        self.consecutive_failures = 0;
        self.cooldown_until = None;
        self.last_ok = Some(true);
        self.last_latency_ms = Some(latency_ms);
        self.last_error = None;
    }

    pub(super) fn record_failure(&mut self, now: Instant, error: String) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.last_ok = Some(false);
        self.last_latency_ms = None;
        self.last_error = Some(error);
        if self.consecutive_failures >= HEALTH_FAILURE_THRESHOLD {
            self.cooldown_until = Some(now + HEALTH_COOLDOWN);
        }
    }

    fn snapshot(&self, now: Instant) -> UpstreamStatus {
        let in_cooldown = self.in_cooldown(now);
        let state = if in_cooldown {
            "cooldown"
        } else {
            match self.last_ok {
                Some(true) => "ok",
                Some(false) => "failed",
                None => "unknown",
            }
        };
        UpstreamStatus {
            ok: self.last_ok == Some(true) && !in_cooldown,
            state,
            latency_ms: self.last_latency_ms,
            error: self.last_error.clone(),
            consecutive_failures: self.consecutive_failures,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct HealthTracker {
    pub active: ActiveUpstream,
    pub primary: EndpointHealth,
    pub secondary: EndpointHealth,
    pub direct: EndpointHealth,
}

impl Default for HealthTracker {
    fn default() -> Self {
        Self {
            active: ActiveUpstream::None,
            primary: EndpointHealth::default(),
            secondary: EndpointHealth::default(),
            direct: EndpointHealth::default(),
        }
    }
}

impl HealthTracker {
    pub fn any_ok(&self) -> bool {
        self.active != ActiveUpstream::None
    }
}

async fn probe_single_upstream(
    exchange: &Exchange,
    settings: &Settings,
    endpoint: &str,
    question: &Message,
    socks: Option<&SocksFallback>,
) -> Result<u64, String> {
    let started = Instant::now();
    match timeout(
        Duration::from_secs(3),
        exchange.send_with_policy(settings, endpoint, question, socks, None),
    )
    .await
    {
        Ok(Ok(message)) if has_answer(&message) => Ok(started.elapsed().as_millis() as u64),
        Ok(Ok(message)) => Err(format!("ответ {:?}", message.metadata.response_code)),
        Ok(Err(err)) => Err(err.to_string()),
        Err(_) => Err("таймаут 3 с".into()),
    }
}

async fn probe_direct_upstream(
    exchange: &Exchange,
    protocol: &str,
    endpoint: &str,
    question: &Message,
) -> Result<u64, String> {
    let started = Instant::now();
    match timeout(
        Duration::from_secs(3),
        exchange.send(protocol, endpoint, question),
    )
    .await
    {
        Ok(Ok(message)) if has_answer(&message) => Ok(started.elapsed().as_millis() as u64),
        Ok(Ok(message)) => Err(format!("ответ {:?}", message.metadata.response_code)),
        Ok(Err(err)) => Err(err.to_string()),
        Err(_) => Err("таймаут 3 с".into()),
    }
}

pub(super) async fn probe_upstream_health(
    exchange: &Exchange,
    settings: &Settings,
    socks: Option<&SocksFallback>,
) -> HealthTracker {
    let mut tracker = HealthTracker::default();
    let Ok(question) = test_query() else {
        return tracker;
    };
    let now = Instant::now();
    match probe_single_upstream(exchange, settings, &settings.primary, &question, socks).await {
        Ok(ms) => {
            tracker.primary.record_success(ms);
            tracker.active = ActiveUpstream::Primary;
        }
        Err(err) => {
            tracker.primary.record_failure(now, err);
            if !settings.secondary.is_empty() {
                match probe_single_upstream(
                    exchange,
                    settings,
                    &settings.secondary,
                    &question,
                    socks,
                )
                .await
                {
                    Ok(ms) => {
                        tracker.secondary.record_success(ms);
                        tracker.active = ActiveUpstream::Fallback;
                    }
                    Err(err) => {
                        tracker.secondary.record_failure(now, err);
                        tracker.active = ActiveUpstream::None;
                    }
                }
            } else {
                tracker.active = ActiveUpstream::None;
            }
        }
    }
    if !settings.direct_upstream.is_empty() {
        let (direct_proto, direct_ep) = parse_direct_upstream(&settings.direct_upstream);
        match probe_direct_upstream(exchange, direct_proto, direct_ep, &question).await {
            Ok(ms) => tracker.direct.record_success(ms),
            Err(err) => tracker.direct.record_failure(Instant::now(), err),
        }
    }
    tracker
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_unique_local()
                && !v6.is_unicast_link_local()
                && !v6.is_multicast()
        }
    }
}

#[derive(Clone, Debug)]
struct ReverseIpEntry {
    domain: String,
    ambiguous: bool,
    updated_at: Instant,
}

#[derive(Default)]
pub struct ReverseIpCache {
    entries: HashMap<(Option<IpAddr>, IpAddr), ReverseIpEntry>,
}

impl ReverseIpCache {
    fn upsert(&mut self, key: (Option<IpAddr>, IpAddr), domain: &str, now: Instant) {
        if let Some(existing) = self.entries.get_mut(&key) {
            if now.saturating_duration_since(existing.updated_at) < REVERSE_IP_CACHE_TTL {
                if existing.domain != domain {
                    existing.domain = domain.to_owned();
                    existing.ambiguous = true;
                }
                existing.updated_at = now;
            } else {
                existing.domain = domain.to_owned();
                existing.ambiguous = false;
                existing.updated_at = now;
            }
            return;
        }
        if self.entries.len() >= REVERSE_IP_CACHE_LIMIT {
            self.entries
                .retain(|_, v| now.saturating_duration_since(v.updated_at) < REVERSE_IP_CACHE_TTL);
            if self.entries.len() >= REVERSE_IP_CACHE_LIMIT
                && let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.updated_at)
                    .map(|(k, _)| *k)
            {
                self.entries.remove(&oldest_key);
            }
        }
        self.entries.insert(
            key,
            ReverseIpEntry {
                domain: domain.to_owned(),
                ambiguous: false,
                updated_at: now,
            },
        );
    }

    pub fn record_at(&mut self, client: Option<IpAddr>, ip: IpAddr, domain: &str, now: Instant) {
        let ip = ip.to_canonical();
        if domain.is_empty() || !is_public_ip(ip) {
            return;
        }
        let client = client.map(|ip| ip.to_canonical());
        self.upsert((client, ip), domain, now);
        if client.is_some() {
            self.upsert((None, ip), domain, now);
        }
    }

    pub fn lookup_at(
        &mut self,
        client: Option<IpAddr>,
        ip: IpAddr,
        now: Instant,
    ) -> Option<(String, bool)> {
        let key = (client.map(|ip| ip.to_canonical()), ip.to_canonical());
        if let Some(entry) = self.entries.get(&key) {
            if now.saturating_duration_since(entry.updated_at) < REVERSE_IP_CACHE_TTL {
                return Some((entry.domain.clone(), entry.ambiguous));
            }
            self.entries.remove(&key);
        }
        None
    }

    pub fn lookup(&mut self, client: Option<IpAddr>, ip: IpAddr) -> Option<(String, bool)> {
        self.lookup_at(client, ip, Instant::now())
    }
}

fn is_vpn_target(target: &str) -> bool {
    !matches!(target, "direct" | "zapret" | "@block" | "")
}

fn client_ipv4_bucket(client: Option<IpAddr>) -> Option<Ipv4Addr> {
    match client.map(|ip| ip.to_canonical()) {
        Some(IpAddr::V4(v4)) => Some(v4),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug)]
struct Ipv4VpnEntry {
    routes_to_vpn: bool,
    expires_at: Instant,
}

#[derive(Default)]
struct Ipv4VpnCache {
    policy_gen: u64,
    entries: HashMap<(String, Option<Ipv4Addr>), Ipv4VpnEntry>,
}

impl Ipv4VpnCache {
    fn sync_policy_gen(&mut self, policy_gen: u64) {
        if self.policy_gen != policy_gen {
            self.entries.clear();
            self.policy_gen = policy_gen;
        }
    }

    fn get(
        &mut self,
        policy_gen: u64,
        name: &str,
        client: Option<Ipv4Addr>,
        now: Instant,
    ) -> Option<bool> {
        self.sync_policy_gen(policy_gen);
        let key = (name.to_owned(), client);
        if let Some(entry) = self.entries.get(&key) {
            if now < entry.expires_at {
                return Some(entry.routes_to_vpn);
            }
            self.entries.remove(&key);
        }
        None
    }

    fn remove(&mut self, policy_gen: u64, name: &str, client: Option<Ipv4Addr>) {
        self.sync_policy_gen(policy_gen);
        self.entries.remove(&(name.to_owned(), client));
    }

    fn insert(
        &mut self,
        policy_gen: u64,
        name: &str,
        client: Option<Ipv4Addr>,
        routes_to_vpn: bool,
        ttl: Duration,
        now: Instant,
    ) {
        self.sync_policy_gen(policy_gen);
        if ttl.is_zero() {
            return;
        }
        let expires_at = now + ttl.min(IPV4_VPN_CACHE_MAX_TTL);
        let key = (name.to_owned(), client);
        if !self.entries.contains_key(&key) && self.entries.len() >= IPV4_VPN_CACHE_LIMIT {
            self.entries.retain(|_, v| now < v.expires_at);
            if self.entries.len() >= IPV4_VPN_CACHE_LIMIT
                && let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest_key);
            }
        }
        self.entries.insert(
            key,
            Ipv4VpnEntry {
                routes_to_vpn,
                expires_at,
            },
        );
    }
}

pub struct Resolver {
    pub settings: Settings,
    pub blocklist: Arc<Blocklist>,
    pub native: Option<SocketAddr>,
    rewrites: Vec<CompiledRewrite>,
    cache: Mutex<Cache>,
    ipv4_vpn_cache: Mutex<Ipv4VpnCache>,
    health: Mutex<HealthTracker>,
    query_log: Arc<Mutex<DnsQueryLog>>,
    live_policy: Arc<RwLock<Option<LivePolicy>>>,
    reverse_ip_cache: Arc<Mutex<ReverseIpCache>>,
}

impl Resolver {
    pub fn new(
        settings: Settings,
        blocklist: Arc<Blocklist>,
        native: Option<SocketAddr>,
        query_log: Arc<Mutex<DnsQueryLog>>,
        live_policy: Arc<RwLock<Option<LivePolicy>>>,
        reverse_ip_cache: Arc<Mutex<ReverseIpCache>>,
    ) -> Self {
        let rewrites = settings
            .rewrites
            .iter()
            .filter_map(|entry| {
                let ip = entry.ip.parse::<IpAddr>().ok()?.to_canonical();
                Some(CompiledRewrite {
                    domain: canonical_name(&entry.domain),
                    match_mode: entry.match_mode,
                    ip,
                    ip_str: ip.to_string(),
                })
            })
            .collect();
        Self {
            settings,
            blocklist,
            native,
            rewrites,
            cache: Mutex::new(Cache::default()),
            ipv4_vpn_cache: Mutex::new(Ipv4VpnCache::default()),
            health: Mutex::new(HealthTracker::default()),
            query_log,
            live_policy,
            reverse_ip_cache,
        }
    }

    fn record_reverse_ips(&self, client: Option<IpAddr>, domain: &str, message: &Message) {
        if domain.is_empty() || message.answers.is_empty() {
            return;
        }
        let mut ips = Vec::new();
        for record in &message.answers {
            match &record.data {
                RData::A(addr) => ips.push(IpAddr::V4(addr.0)),
                RData::AAAA(addr) => ips.push(IpAddr::V6(addr.0)),
                _ => {}
            }
        }
        if ips.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut guard = self
            .reverse_ip_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for ip in ips {
            guard.record_at(client, ip, domain, now);
        }
    }

    fn should_use_direct_upstream(&self, name: &str, client: Option<IpAddr>) -> bool {
        if self.settings.direct_upstream.is_empty() || native_name(name) {
            return false;
        }
        let guard = self
            .live_policy
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(live) = guard.as_ref() else {
            return false;
        };
        let client_ip = match client.map(|ip| ip.to_canonical()) {
            Some(IpAddr::V4(v4)) => v4.to_string(),
            _ => String::new(),
        };
        let destination = PolicyDestination {
            host: name.to_owned(),
            network: "tcp".into(),
            port: 443,
            client_ip,
            ..Default::default()
        };
        live.policy
            .evaluate(&destination)
            .is_ok_and(|decision| decision.target == "direct")
    }

    fn should_suppress_ipv6(&self, name: &str, client: Option<IpAddr>) -> bool {
        if self.settings.ipv6_guard.is_off() || native_name(name) {
            return false;
        }
        match self.settings.ipv6_guard {
            Ipv6GuardMode::Off => false,
            Ipv6GuardMode::AllExternal => true,
            Ipv6GuardMode::VpnOnly => {
                let guard = self
                    .live_policy
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(live) = guard.as_ref() else {
                    return false;
                };
                let client_ip = client_ipv4_bucket(client)
                    .map(|v4| v4.to_string())
                    .unwrap_or_default();
                let destination = PolicyDestination {
                    host: name.to_owned(),
                    network: "tcp".into(),
                    port: 443,
                    client_ip,
                    ..Default::default()
                };
                live.policy
                    .evaluate(&destination)
                    .is_ok_and(|decision| is_vpn_target(&decision.target))
            }
        }
    }

    fn evaluate_ip_routes_to_vpn(
        policy: &PolicyPlan,
        name: Option<&str>,
        ip: IpAddr,
        client: Option<IpAddr>,
    ) -> bool {
        let ip_str = ip.to_canonical().to_string();
        let client_ip = client_ipv4_bucket(client)
            .map(|v4| v4.to_string())
            .unwrap_or_default();
        if let Some(host) = name
            && !host.is_empty()
        {
            let destination = PolicyDestination {
                host: host.to_owned(),
                target_ip: ip_str.clone(),
                network: "tcp".into(),
                port: 443,
                client_ip: client_ip.clone(),
                ..Default::default()
            };
            if let Ok(decision) = policy.evaluate(&destination) {
                return is_vpn_target(&decision.target);
            }
        }
        let destination = PolicyDestination {
            host: ip_str,
            network: "tcp".into(),
            port: 443,
            client_ip,
            ..Default::default()
        };
        policy
            .evaluate(&destination)
            .is_ok_and(|decision| is_vpn_target(&decision.target))
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn ip_routes_to_vpn(&self, ip: IpAddr, client: Option<IpAddr>) -> bool {
        let guard = self
            .live_policy
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(live) = guard.as_ref() else {
            return false;
        };
        Self::evaluate_ip_routes_to_vpn(&live.policy, None, ip, client)
    }

    fn live_policy_snapshot(&self) -> Option<LivePolicy> {
        self.live_policy
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn record_ipv4_vpn_verdict(
        &self,
        name: &str,
        client: Option<IpAddr>,
        message: &Message,
    ) -> bool {
        if self.settings.ipv6_guard != Ipv6GuardMode::VpnOnly || native_name(name) {
            return false;
        }
        if message.metadata.response_code != ResponseCode::NoError {
            return false;
        }
        let Some(live) = self.live_policy_snapshot() else {
            return false;
        };
        let mut min_ttl: Option<u32> = None;
        let mut any_a = false;
        let mut routes_to_vpn = false;
        for record in &message.answers {
            if let RData::A(addr) = &record.data {
                any_a = true;
                min_ttl = Some(min_ttl.map_or(record.ttl, |cur| cur.min(record.ttl)));
                if !routes_to_vpn
                    && Self::evaluate_ip_routes_to_vpn(
                        &live.policy,
                        Some(name),
                        IpAddr::V4(addr.0),
                        client,
                    )
                {
                    routes_to_vpn = true;
                }
            }
        }
        let ttl = if any_a {
            let secs = min_ttl.unwrap_or(0);
            if secs == 0 {
                self.ipv4_vpn_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(live.policy_gen, name, client_ipv4_bucket(client));
                return routes_to_vpn;
            }
            Duration::from_secs(u64::from(secs)).min(IPV4_VPN_CACHE_MAX_TTL)
        } else {
            IPV4_VPN_NODATA_TTL
        };
        self.ipv4_vpn_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                live.policy_gen,
                name,
                client_ipv4_bucket(client),
                routes_to_vpn,
                ttl,
                Instant::now(),
            );
        routes_to_vpn
    }

    async fn resolve_internal_a_for_ipv6_guard(
        &self,
        exchange: &Exchange,
        question_name: &Name,
        name: &str,
        client: Option<IpAddr>,
        socks: Option<&SocksFallback>,
        fallback_counter: Option<&AtomicU64>,
    ) -> Option<Message> {
        let mut probe_req = Message::new(0, MessageType::Query, OpCode::Query);
        probe_req.metadata.recursion_desired = true;
        probe_req
            .queries
            .push(Query::query(question_name.clone(), RecordType::A));

        let direct_split = self.should_use_direct_upstream(name, client);
        let now = Instant::now();
        let make_key = |split: bool| CacheKey {
            name: name.to_owned(),
            kind: RecordType::A,
            dnssec: false,
            checking: false,
            direct_split: split,
        };

        if self.settings.cache {
            let mut cache = self.cache.lock().expect("DNS cache");
            if let Some(hit) = cache.get(&make_key(direct_split), &probe_req, now) {
                return Some(hit);
            }
        }

        let probe_future = async {
            if direct_split {
                let direct_in_cooldown = self
                    .health
                    .lock()
                    .expect("DNS health")
                    .direct
                    .in_cooldown(now);
                if !direct_in_cooldown {
                    let (direct_proto, direct_ep) =
                        parse_direct_upstream(&self.settings.direct_upstream);
                    let direct_started = Instant::now();
                    match exchange.send(direct_proto, direct_ep, &probe_req).await {
                        Ok(answer)
                            if !matches!(
                                answer.metadata.response_code,
                                ResponseCode::ServFail | ResponseCode::Refused
                            ) =>
                        {
                            let latency = direct_started.elapsed().as_millis() as u64;
                            self.health
                                .lock()
                                .expect("DNS health")
                                .direct
                                .record_success(latency);
                            let cname_blocked = !self.excluded(name)
                                && answer.answers.iter().any(|record| {
                                    matches!(
                                        &record.data,
                                        RData::CNAME(cname)
                                            if self.blocked(&canonical_name(&cname.0.to_ascii()))
                                    )
                                });
                            if !cname_blocked {
                                if self.settings.cache {
                                    self.cache.lock().expect("DNS cache").insert(
                                        make_key(true),
                                        &answer,
                                        Instant::now(),
                                    );
                                }
                                self.record_reverse_ips(client, name, &answer);
                                return Some(answer);
                            }
                            return None;
                        }
                        Ok(answer) => {
                            let err = format!("ответ {:?}", answer.metadata.response_code);
                            self.health
                                .lock()
                                .expect("DNS health")
                                .direct
                                .record_failure(Instant::now(), err);
                        }
                        Err(err) => {
                            self.health
                                .lock()
                                .expect("DNS health")
                                .direct
                                .record_failure(Instant::now(), err.to_string());
                        }
                    }
                }
            }

            let has_secondary = !self.settings.secondary.is_empty();
            let skip_primary = {
                let health = self.health.lock().expect("DNS health");
                has_secondary
                    && health.primary.in_cooldown(now)
                    && !health.secondary.in_cooldown(now)
            };
            let candidates: [(bool, &str); 2] = [
                (true, &self.settings.primary),
                (false, &self.settings.secondary),
            ];
            for (is_primary, endpoint) in candidates {
                if endpoint.is_empty() || (is_primary && skip_primary) {
                    continue;
                }
                let upstream_started = Instant::now();
                match exchange
                    .send_with_policy(
                        &self.settings,
                        endpoint,
                        &probe_req,
                        socks,
                        fallback_counter,
                    )
                    .await
                {
                    Ok(answer)
                        if !matches!(
                            answer.metadata.response_code,
                            ResponseCode::ServFail | ResponseCode::Refused
                        ) =>
                    {
                        let latency = upstream_started.elapsed().as_millis() as u64;
                        let mut health = self.health.lock().expect("DNS health");
                        if is_primary {
                            health.primary.record_success(latency);
                            health.active = ActiveUpstream::Primary;
                        } else {
                            health.secondary.record_success(latency);
                            health.active = ActiveUpstream::Fallback;
                        }
                        drop(health);
                        let cname_blocked = !self.excluded(name)
                            && answer.answers.iter().any(|record| {
                                matches!(
                                    &record.data,
                                    RData::CNAME(cname)
                                        if self.blocked(&canonical_name(&cname.0.to_ascii()))
                                )
                            });
                        if !cname_blocked {
                            if self.settings.cache && !direct_split {
                                self.cache.lock().expect("DNS cache").insert(
                                    make_key(false),
                                    &answer,
                                    Instant::now(),
                                );
                            }
                            self.record_reverse_ips(client, name, &answer);
                            return Some(answer);
                        }
                        return None;
                    }
                    Ok(answer) => {
                        let failure_now = Instant::now();
                        let err = format!("ответ {:?}", answer.metadata.response_code);
                        let mut health = self.health.lock().expect("DNS health");
                        if is_primary {
                            health.primary.record_failure(failure_now, err);
                        } else {
                            health.secondary.record_failure(failure_now, err);
                        }
                    }
                    Err(err) => {
                        let failure_now = Instant::now();
                        let mut health = self.health.lock().expect("DNS health");
                        if is_primary {
                            health.primary.record_failure(failure_now, err.to_string());
                        } else {
                            health
                                .secondary
                                .record_failure(failure_now, err.to_string());
                        }
                    }
                }
            }
            None
        };

        timeout(IPV4_VPN_PROBE_TIMEOUT, probe_future)
            .await
            .ok()
            .flatten()
    }

    async fn should_suppress_ipv6_by_cidr(
        &self,
        exchange: &Exchange,
        question: &Query,
        name: &str,
        client: Option<IpAddr>,
        socks: Option<&SocksFallback>,
        fallback_counter: Option<&AtomicU64>,
    ) -> bool {
        if self.settings.ipv6_guard != Ipv6GuardMode::VpnOnly || native_name(name) {
            return false;
        }
        let Some(live) = self.live_policy_snapshot() else {
            return false;
        };
        let bucket = client_ipv4_bucket(client);
        let now = Instant::now();
        if let Some(verdict) = self
            .ipv4_vpn_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(live.policy_gen, name, bucket, now)
        {
            return verdict;
        }
        let allow_network_probe = question.query_type() == RecordType::AAAA;
        if !allow_network_probe {
            if self.settings.cache {
                let mut probe_req = Message::new(0, MessageType::Query, OpCode::Query);
                probe_req.metadata.recursion_desired = true;
                probe_req
                    .queries
                    .push(Query::query(question.name().clone(), RecordType::A));
                let direct_split = self.should_use_direct_upstream(name, client);
                let cached = {
                    let mut cache = self.cache.lock().expect("DNS cache");
                    cache.get(
                        &CacheKey {
                            name: name.to_owned(),
                            kind: RecordType::A,
                            dnssec: false,
                            checking: false,
                            direct_split,
                        },
                        &probe_req,
                        now,
                    )
                };
                if let Some(a_msg) = cached {
                    return self.record_ipv4_vpn_verdict(name, client, &a_msg);
                }
            }
            return false;
        }
        let Some(a_msg) = self
            .resolve_internal_a_for_ipv6_guard(
                exchange,
                question.name(),
                name,
                client,
                socks,
                fallback_counter,
            )
            .await
        else {
            return false;
        };
        self.record_ipv4_vpn_verdict(name, client, &a_msg)
    }

    fn maybe_strip_https_ipv6_hints(
        &self,
        name: &str,
        client: Option<IpAddr>,
        suppress_v6: bool,
        reply: &mut Message,
    ) {
        if suppress_v6 {
            strip_https_ipv6_hints(reply);
            return;
        }
        if self.settings.ipv6_guard != Ipv6GuardMode::VpnOnly || native_name(name) {
            return;
        }
        let Some(live) = self.live_policy_snapshot() else {
            return;
        };
        let ipv4_hint_routes_to_vpn =
            reply
                .answers
                .iter()
                .chain(reply.additionals.iter())
                .any(|record| {
                    let params = match &record.data {
                        RData::HTTPS(https) => Some(&https.0.svc_params),
                        RData::SVCB(svcb) => Some(&svcb.svc_params),
                        _ => None,
                    };
                    params.is_some_and(|svc_params| {
                        svc_params.iter().any(|(_, val)| {
                            if let SvcParamValue::Ipv4Hint(hint) = val {
                                hint.0.iter().any(|a| {
                                    Self::evaluate_ip_routes_to_vpn(
                                        &live.policy,
                                        Some(name),
                                        IpAddr::V4(a.0),
                                        client,
                                    )
                                })
                            } else {
                                false
                            }
                        })
                    })
                });
        if ipv4_hint_routes_to_vpn {
            strip_https_ipv6_hints(reply);
        }
    }

    fn match_rewrite(&self, name: &str) -> Option<&CompiledRewrite> {
        if let Some(exact) = self
            .rewrites
            .iter()
            .find(|entry| entry.match_mode == RewriteMatch::Exact && entry.domain == name)
        {
            return Some(exact);
        }
        self.rewrites
            .iter()
            .filter(|entry| {
                entry.match_mode == RewriteMatch::Suffix
                    && (name == entry.domain
                        || (name.len() > entry.domain.len()
                            && name.ends_with(&entry.domain)
                            && name.as_bytes()[name.len() - entry.domain.len() - 1] == b'.'))
            })
            .max_by_key(|entry| entry.domain.len())
    }

    #[allow(clippy::too_many_arguments)]
    fn log_query(
        &self,
        client: Option<IpAddr>,
        domain: &str,
        qtype: &str,
        outcome: &'static str,
        started: Instant,
        upstream: Option<String>,
        answer: Option<String>,
    ) {
        let latency_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
        let client_str = client.map(|ip| ip.to_string()).unwrap_or_default();
        self.query_log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(
                client_str,
                domain.to_owned(),
                qtype.to_owned(),
                outcome,
                latency_ms,
                upstream,
                answer,
            );
    }

    pub(super) fn record_external_error(
        &self,
        request: &Message,
        client: Option<IpAddr>,
        started: Instant,
    ) {
        if let [question] = &request.queries[..] {
            let name = canonical_name(&question.name().to_ascii());
            let qtype = question.query_type().to_string();
            self.log_query(client, &name, &qtype, "error", started, None, None);
        }
    }

    pub(super) fn seed_health(&self, tracker: HealthTracker) {
        *self.health.lock().expect("DNS health") = tracker;
    }

    pub(super) fn copy_health_from(&self, other: &Resolver) {
        let snapshot = other.health.lock().expect("DNS health").clone();
        *self.health.lock().expect("DNS health") = snapshot;
    }

    pub fn status(&self) -> ResolverStatus {
        let now = Instant::now();
        let health = self.health.lock().expect("DNS health");
        let primary_status = health.primary.snapshot(now);
        let secondary_status =
            (!self.settings.secondary.is_empty()).then(|| health.secondary.snapshot(now));
        let direct_status =
            (!self.settings.direct_upstream.is_empty()).then(|| health.direct.snapshot(now));
        ResolverStatus {
            active: health.active.as_str(),
            primary_ok: primary_status.ok,
            secondary_ok: secondary_status.as_ref().is_some_and(|s| s.ok),
            primary_status,
            secondary_status,
            direct_status,
        }
    }

    fn excluded(&self, name: &str) -> bool {
        suffix_match(name, |suffix| {
            self.settings.exceptions.iter().any(|entry| entry == suffix)
        })
    }

    pub fn custom_blocked(&self, name: &str) -> bool {
        !self.settings.blocked_domains.is_empty()
            && !self.excluded(name)
            && suffix_match(name, |suffix| {
                self.settings
                    .blocked_domains
                    .iter()
                    .any(|entry| entry == suffix)
            })
    }

    pub fn blocked(&self, name: &str) -> bool {
        self.custom_blocked(name)
            || (self.settings.adblock
                && !self.excluded(name)
                && suffix_match(name, |suffix| self.blocklist.contains(suffix)))
    }

    pub fn sample_blocked(&self) -> bool {
        if !self.settings.adblock || self.blocklist.is_empty() {
            return false;
        }
        SAMPLE_AD_DOMAINS.iter().any(|domain| self.blocked(domain))
            || self.blocklist.iter().any(|domain| self.blocked(domain))
    }

    #[cfg(test)]
    pub async fn resolve(&self, exchange: &Exchange, request: &Message) -> Message {
        self.resolve_for_with_vpn(exchange, request, None, None, None)
            .await
    }

    #[cfg(test)]
    pub async fn resolve_for(
        &self,
        exchange: &Exchange,
        request: &Message,
        client: Option<IpAddr>,
    ) -> Message {
        self.resolve_for_with_vpn(exchange, request, client, None, None)
            .await
    }

    pub async fn resolve_for_with_vpn(
        &self,
        exchange: &Exchange,
        request: &Message,
        client: Option<IpAddr>,
        socks: Option<&SocksFallback>,
        fallback_counter: Option<&AtomicU64>,
    ) -> Message {
        let started = Instant::now();
        let [question] = &request.queries[..] else {
            return error_reply(request, ResponseCode::Refused);
        };
        let name = canonical_name(&question.name().to_ascii());
        let qtype = question.query_type().to_string();
        if request.metadata.message_type != MessageType::Query
            || request.metadata.op_code != OpCode::Query
            || question.query_class() != DNSClass::IN
            || request.signature.is_some()
        {
            self.log_query(client, &name, &qtype, "error", started, None, None);
            return error_reply(request, ResponseCode::Refused);
        }
        if let Some(rewrite) = self.match_rewrite(&name) {
            let reply = build_rewrite_reply(request, question, rewrite.ip);
            self.record_reverse_ips(client, &name, &reply);
            self.log_query(
                client,
                &name,
                &qtype,
                "rewrite",
                started,
                None,
                Some(rewrite.ip_str.clone()),
            );
            return reply;
        }
        if let Some(native) = self.native.filter(|_| native_name(&name)) {
            // Do not expose DHCP hostnames or reverse records to public resolvers.
            let upstream = Some(native.to_string());
            return match timeout(Duration::from_secs(2), plain(native, request)).await {
                Ok(Ok(reply)) => {
                    let answer = first_answer_ip(&reply);
                    self.log_query(client, &name, &qtype, "native", started, upstream, answer);
                    reply
                }
                _ => {
                    self.log_query(client, &name, &qtype, "error", started, upstream, None);
                    error_reply(request, ResponseCode::ServFail)
                }
            };
        }
        if self.blocked(&name) {
            self.log_query(client, &name, &qtype, "blocked", started, None, None);
            return error_reply(request, ResponseCode::NXDomain);
        }
        // Critic B2 & H2: Evaluate IPv6 guard strictly AFTER match_rewrite, native_name,
        // and blocked, and BEFORE cache lookup for AAAA so per-client policy in vpn-only
        // mode never poisons cache between devices.
        let mut suppress_v6 = matches!(question.query_type(), RecordType::AAAA | RecordType::HTTPS)
            && self.should_suppress_ipv6(&name, client);
        if !suppress_v6
            && matches!(question.query_type(), RecordType::AAAA | RecordType::HTTPS)
            && self.settings.ipv6_guard == Ipv6GuardMode::VpnOnly
            && !native_name(&name)
        {
            suppress_v6 = self
                .should_suppress_ipv6_by_cidr(
                    exchange,
                    question,
                    &name,
                    client,
                    socks,
                    fallback_counter,
                )
                .await;
        }
        if question.query_type() == RecordType::AAAA && suppress_v6 {
            let reply = build_nodata_reply(request, question);
            self.log_query(
                client,
                &name,
                &qtype,
                "aaaa-suppressed",
                started,
                None,
                None,
            );
            return reply;
        }
        let has_ecs = request.edns.as_ref().is_some_and(|edns| {
            edns.options()
                .as_ref()
                .iter()
                .any(|(code, _)| *code == EdnsCode::Subnet)
        });
        let direct_split = self.should_use_direct_upstream(&name, client);
        let use_cache = self.settings.cache && request.metadata.recursion_desired && !has_ecs;
        let key = CacheKey {
            name: name.clone(),
            kind: question.query_type(),
            dnssec: request
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok),
            checking: request.metadata.checking_disabled,
            direct_split,
        };
        if use_cache
            && let Some(mut answer) =
                self.cache
                    .lock()
                    .expect("DNS cache")
                    .get(&key, request, Instant::now())
        {
            if question.query_type() == RecordType::A {
                self.record_ipv4_vpn_verdict(&name, client, &answer);
            }
            if question.query_type() == RecordType::HTTPS {
                self.maybe_strip_https_ipv6_hints(&name, client, suppress_v6, &mut answer);
            }
            self.record_reverse_ips(client, &name, &answer);
            let first_ip = first_answer_ip(&answer);
            self.log_query(client, &name, &qtype, "cached", started, None, first_ip);
            return answer;
        }

        let now = Instant::now();
        if direct_split {
            let direct_in_cooldown = self
                .health
                .lock()
                .expect("DNS health")
                .direct
                .in_cooldown(now);
            if !direct_in_cooldown {
                let (direct_proto, direct_ep) =
                    parse_direct_upstream(&self.settings.direct_upstream);
                let direct_started = Instant::now();
                let direct_result = timeout(
                    UPSTREAM_TIMEOUT,
                    exchange.send(direct_proto, direct_ep, request),
                )
                .await;
                let direct_answer = match direct_result {
                    Ok(Ok(answer))
                        if !matches!(
                            answer.metadata.response_code,
                            ResponseCode::ServFail | ResponseCode::Refused
                        ) =>
                    {
                        let latency = direct_started.elapsed().as_millis() as u64;
                        self.health
                            .lock()
                            .expect("DNS health")
                            .direct
                            .record_success(latency);
                        Some(answer)
                    }
                    Ok(Ok(answer)) => {
                        let err = format!("ответ {:?}", answer.metadata.response_code);
                        self.health
                            .lock()
                            .expect("DNS health")
                            .direct
                            .record_failure(Instant::now(), err);
                        None
                    }
                    Ok(Err(err)) => {
                        self.health
                            .lock()
                            .expect("DNS health")
                            .direct
                            .record_failure(Instant::now(), err.to_string());
                        None
                    }
                    Err(_) => {
                        self.health
                            .lock()
                            .expect("DNS health")
                            .direct
                            .record_failure(Instant::now(), "таймаут".into());
                        None
                    }
                };
                if let Some(answer) = direct_answer {
                    let direct_label = self.settings.direct_upstream.clone();
                    if !self.excluded(&key.name) && answer.answers.iter().any(|record| {
                        matches!(&record.data, RData::CNAME(cname) if self.blocked(&canonical_name(&cname.0.to_ascii())))
                    }) {
                        self.log_query(
                            client,
                            &name,
                            &qtype,
                            "blocked",
                            started,
                            Some(direct_label),
                            None,
                        );
                        return error_reply(request, ResponseCode::NXDomain);
                    }
                    if use_cache {
                        self.cache
                            .lock()
                            .expect("DNS cache")
                            .insert(key, &answer, Instant::now());
                    }
                    let mut reply = answer;
                    if question.query_type() == RecordType::A {
                        self.record_ipv4_vpn_verdict(&name, client, &reply);
                    }
                    if question.query_type() == RecordType::HTTPS {
                        self.maybe_strip_https_ipv6_hints(&name, client, suppress_v6, &mut reply);
                    }
                    self.record_reverse_ips(client, &name, &reply);
                    let first_ip = first_answer_ip(&reply);
                    self.log_query(
                        client,
                        &name,
                        &qtype,
                        "allowed",
                        started,
                        Some(direct_label),
                        first_ip,
                    );
                    return reply;
                }
            }
        }

        let has_secondary = !self.settings.secondary.is_empty();
        let skip_primary = {
            let health = self.health.lock().expect("DNS health");
            has_secondary && health.primary.in_cooldown(now) && !health.secondary.in_cooldown(now)
        };
        let candidates: [(bool, &str); 2] = [
            (true, &self.settings.primary),
            (false, &self.settings.secondary),
        ];

        for (is_primary, endpoint) in candidates {
            if endpoint.is_empty() || (is_primary && skip_primary) {
                continue;
            }
            let upstream_started = Instant::now();
            let result = timeout(
                UPSTREAM_TIMEOUT,
                exchange.send_with_policy(
                    &self.settings,
                    endpoint,
                    request,
                    socks,
                    fallback_counter,
                ),
            )
            .await;
            let answer = match result {
                Ok(Ok(answer))
                    if !matches!(
                        answer.metadata.response_code,
                        ResponseCode::ServFail | ResponseCode::Refused
                    ) =>
                {
                    let latency = upstream_started.elapsed().as_millis() as u64;
                    let mut health = self.health.lock().expect("DNS health");
                    if is_primary {
                        health.primary.record_success(latency);
                        health.active = ActiveUpstream::Primary;
                    } else {
                        health.secondary.record_success(latency);
                        health.active = ActiveUpstream::Fallback;
                    }
                    answer
                }
                Ok(Ok(answer)) => {
                    let failure_now = Instant::now();
                    let err = format!("ответ {:?}", answer.metadata.response_code);
                    let mut health = self.health.lock().expect("DNS health");
                    if is_primary {
                        health.primary.record_failure(failure_now, err);
                    } else {
                        health.secondary.record_failure(failure_now, err);
                    }
                    continue;
                }
                Ok(Err(err)) => {
                    let failure_now = Instant::now();
                    let mut health = self.health.lock().expect("DNS health");
                    if is_primary {
                        health.primary.record_failure(failure_now, err.to_string());
                    } else {
                        health
                            .secondary
                            .record_failure(failure_now, err.to_string());
                    }
                    continue;
                }
                Err(_) => {
                    let failure_now = Instant::now();
                    let mut health = self.health.lock().expect("DNS health");
                    if is_primary {
                        health.primary.record_failure(failure_now, "таймаут".into());
                    } else {
                        health
                            .secondary
                            .record_failure(failure_now, "таймаут".into());
                    }
                    continue;
                }
            };
            if !self.excluded(&key.name) && answer.answers.iter().any(|record| {
                matches!(&record.data, RData::CNAME(cname) if self.blocked(&canonical_name(&cname.0.to_ascii())))
            }) {
                self.log_query(
                    client,
                    &name,
                    &qtype,
                    "blocked",
                    started,
                    Some(endpoint.to_owned()),
                    None,
                );
                return error_reply(request, ResponseCode::NXDomain);
            }
            if use_cache && !direct_split {
                self.cache
                    .lock()
                    .expect("DNS cache")
                    .insert(key, &answer, Instant::now());
            }
            let mut reply = answer;
            if question.query_type() == RecordType::A {
                self.record_ipv4_vpn_verdict(&name, client, &reply);
            }
            if question.query_type() == RecordType::HTTPS {
                self.maybe_strip_https_ipv6_hints(&name, client, suppress_v6, &mut reply);
            }
            self.record_reverse_ips(client, &name, &reply);
            let first_ip = first_answer_ip(&reply);
            self.log_query(
                client,
                &name,
                &qtype,
                "allowed",
                started,
                Some(endpoint.to_owned()),
                first_ip,
            );
            return reply;
        }
        self.health.lock().expect("DNS health").active = ActiveUpstream::None;
        self.log_query(client, &name, &qtype, "error", started, None, None);
        error_reply(request, ResponseCode::ServFail)
    }
}

pub fn udp_wire(answer: &Message, request: &Message) -> Result<Vec<u8>> {
    let limit = request
        .edns
        .as_ref()
        .map_or(512, |edns| edns.max_payload().clamp(512, 1232));
    if let Ok(wire) = answer.to_vec()
        && wire.len() <= usize::from(limit)
    {
        return Ok(wire);
    }
    let mut truncated = answer.truncate();
    let wire = truncated
        .to_vec()
        .context("не удалось собрать усечённый ответ DNS")?;
    if wire.len() <= usize::from(limit) {
        return Ok(wire);
    }
    truncated.edns = None;
    Ok(truncated.to_vec()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{Record, rdata::A};
    use tokio::net::TcpListener;

    fn answer_for(request: &Message, ttl: u32) -> Message {
        let mut result = error_reply(request, ResponseCode::NoError);
        result.answers.push(Record::from_rdata(
            request.queries[0].name().clone(),
            ttl,
            RData::A(A(Ipv4Addr::new(203, 0, 113, 7))),
        ));
        result
    }

    #[test]
    fn check_rejects_wrong_transaction_or_question() {
        let request = test_query().unwrap();
        let answer = answer_for(&request, 200);
        assert!(
            checked(
                &request,
                answer.clone(),
                request.metadata.id.wrapping_add(1),
                false
            )
            .is_err()
        );
        let mut wrong = answer.clone();
        wrong.queries[0] = Query::query(Name::from_ascii("other.example.").unwrap(), RecordType::A);
        assert!(checked(&request, wrong, request.metadata.id, false).is_err());
        assert!(checked(&request, answer, request.metadata.id, false).is_ok());
    }

    #[test]
    fn cache_rewrites_client_id_and_expires_by_smallest_ttl() {
        let mut request = test_query().unwrap();
        let answer = answer_for(&request, 5);
        let now = Instant::now();
        let mut cache = Cache::default();
        let new_key = || CacheKey {
            name: "example.org".into(),
            kind: RecordType::A,
            dnssec: false,
            checking: false,
            direct_split: false,
        };
        cache.insert(new_key(), &answer, now);
        request.metadata.id = request.metadata.id.wrapping_add(1);
        let cached = cache
            .get(&new_key(), &request, now + Duration::from_secs(3))
            .unwrap();
        assert_eq!(cached.metadata.id, request.metadata.id);
        assert_eq!(cached.answers[0].ttl, 2);
        assert!(
            cache
                .get(&new_key(), &request, now + Duration::from_secs(5))
                .is_none()
        );
        assert_eq!(cache.bytes, 0);
    }

    #[test]
    fn local_dns_keeps_private_reverse_and_not_public_tld() {
        for name in [
            "nas",
            "box.home.arpa",
            "box.lan",
            "168.192.in-addr.arpa",
            "a.f.ip6.arpa",
            "d.f.ip6.arpa",
        ] {
            assert_eq!(native_name(name), name != "a.f.ip6.arpa", "{name}");
        }
        for name in [
            "com",
            "example.org",
            "8.8.8.8.in-addr.arpa",
            "001.10.in-addr.arpa",
        ] {
            assert!(!native_name(name), "{name}");
        }
    }

    #[tokio::test]
    async fn plain_dns_falls_back_to_tcp_after_matching_truncation() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(address).await.unwrap();
        let server = tokio::spawn(async move {
            let mut buf = [0; 512];
            let (length, source) = udp.recv_from(&mut buf).await.unwrap();
            let query = Message::from_vec(&buf[..length]).unwrap();
            udp.send_to(&answer_for(&query, 20).truncate().to_vec().unwrap(), source)
                .await
                .unwrap();
            let (mut stream, _) = tcp.accept().await.unwrap();
            let query = Message::from_vec(&read_frame(&mut stream).await.unwrap()).unwrap();
            write_frame(&mut stream, &answer_for(&query, 45).to_vec().unwrap())
                .await
                .unwrap();
        });
        let request = test_query().unwrap();
        let result = timeout(Duration::from_secs(5), plain(address, &request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.metadata.id, request.metadata.id);
        assert_eq!(result.answers[0].ttl, 45);
        server.await.unwrap();
    }

    #[test]
    fn parse_plain_and_dot_targets_handle_ports_and_bracketed_ipv6() {
        assert_eq!(
            parse_plain_target("1.1.1.1:5353").unwrap(),
            "1.1.1.1:5353".parse().unwrap()
        );
        assert_eq!(
            parse_plain_target("1.1.1.1").unwrap(),
            "1.1.1.1:53".parse().unwrap()
        );
        assert_eq!(
            parse_dot_target("[2606:4700:4700::1111]").unwrap(),
            ("2606:4700:4700::1111".into(), 853)
        );
        assert_eq!(
            parse_dot_target("[2606:4700:4700::1111]:8853").unwrap(),
            ("2606:4700:4700::1111".into(), 8853)
        );
        assert_eq!(
            parse_dot_target("dns.example:853").unwrap(),
            ("dns.example".into(), 853)
        );
    }

    #[tokio::test]
    async fn edns0_cookies_and_padding_hit_cache_while_ecs_bypasses() {
        use hickory_proto::op::Edns;
        use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let server_hits = Arc::clone(&hits);
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (len, src) = udp.recv_from(&mut buf).await.unwrap();
                server_hits.fetch_add(1, Ordering::SeqCst);
                let req = Message::from_vec(&buf[..len]).unwrap();
                let ans = answer_for(&req, 60);
                udp.send_to(&ans.to_vec().unwrap(), src).await.unwrap();
            }
        });

        let settings = Settings {
            protocol: "plain".into(),
            primary: addr.to_string(),
            secondary: String::new(),
            cache: true,
            adblock: false,
            ..Settings::fallback()
        };
        let resolver = Resolver::new(
            settings,
            Arc::default(),
            None,
            Arc::new(Mutex::new(DnsQueryLog::default())),
            Arc::default(),
            Arc::default(),
        );
        let exchange = Exchange::new().unwrap();

        let mut cookie_req = test_query().unwrap();
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Unknown(10, vec![1, 2, 3, 4, 5, 6, 7, 8]));
        edns.options_mut()
            .insert(EdnsOption::Unknown(12, vec![0; 16]));
        cookie_req.edns = Some(edns);

        let r1 = resolver.resolve(&exchange, &cookie_req).await;
        assert!(has_answer(&r1));
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Second query with EDNS0 Cookie/Padding must hit cache.
        cookie_req.metadata.id = cookie_req.metadata.id.wrapping_add(1);
        let r2 = resolver.resolve(&exchange, &cookie_req).await;
        assert!(has_answer(&r2));
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Query with EDNS0 Client Subnet (ECS) must bypass cache.
        let mut ecs_req = test_query().unwrap();
        let mut ecs_edns = Edns::new();
        ecs_edns
            .options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
                24,
                0,
            )));
        ecs_req.edns = Some(ecs_edns);
        let r3 = resolver.resolve(&exchange, &ecs_req).await;
        assert!(has_answer(&r3));
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn primary_failure_cooldown_fails_over_immediately_and_reports_active() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let primary_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let primary_addr = primary_sock.local_addr().unwrap();
        let secondary_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let secondary_addr = secondary_sock.local_addr().unwrap();

        let primary_hits = Arc::new(AtomicUsize::new(0));
        let secondary_hits = Arc::new(AtomicUsize::new(0));
        let p_hits = Arc::clone(&primary_hits);
        let s_hits = Arc::clone(&secondary_hits);

        let p_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, src)) = primary_sock.recv_from(&mut buf).await {
                p_hits.fetch_add(1, Ordering::SeqCst);
                let req = Message::from_vec(&buf[..len]).unwrap();
                let fail = error_reply(&req, ResponseCode::ServFail);
                primary_sock
                    .send_to(&fail.to_vec().unwrap(), src)
                    .await
                    .unwrap();
            }
        });
        let s_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, src)) = secondary_sock.recv_from(&mut buf).await {
                s_hits.fetch_add(1, Ordering::SeqCst);
                let req = Message::from_vec(&buf[..len]).unwrap();
                let ans = answer_for(&req, 30);
                secondary_sock
                    .send_to(&ans.to_vec().unwrap(), src)
                    .await
                    .unwrap();
            }
        });

        let settings = Settings {
            protocol: "plain".into(),
            primary: primary_addr.to_string(),
            secondary: secondary_addr.to_string(),
            cache: false,
            adblock: false,
            ..Settings::fallback()
        };
        let resolver = Resolver::new(
            settings,
            Arc::default(),
            None,
            Arc::new(Mutex::new(DnsQueryLog::default())),
            Arc::default(),
            Arc::default(),
        );
        let exchange = Exchange::new().unwrap();

        assert_eq!(resolver.status().active, "none");

        // Two consecutive primary failures enter 30s cooldown.
        for _ in 0..2 {
            let ans = resolver.resolve(&exchange, &test_query().unwrap()).await;
            assert!(has_answer(&ans));
        }
        assert_eq!(primary_hits.load(Ordering::SeqCst), 2);
        assert_eq!(secondary_hits.load(Ordering::SeqCst), 2);

        let status = resolver.status();
        assert_eq!(status.active, "fallback");
        assert!(!status.primary_ok);
        assert!(status.secondary_ok);
        assert_eq!(status.primary_status.state, "cooldown");
        assert_eq!(status.primary_status.consecutive_failures, 2);

        // Third query must skip primary immediately during cooldown.
        let ans = resolver.resolve(&exchange, &test_query().unwrap()).await;
        assert!(has_answer(&ans));
        assert_eq!(primary_hits.load(Ordering::SeqCst), 2);
        assert_eq!(secondary_hits.load(Ordering::SeqCst), 3);

        p_task.abort();
        s_task.abort();
    }

    #[test]
    fn dns_query_log_ring_buffer_and_top_blocked() {
        let mut log = DnsQueryLog::default();
        // Push > 600 entries to exercise ring buffer eviction and counters.
        for i in 0..650_u64 {
            let blocked = i % 3 == 0;
            let domain = if blocked {
                format!("ad{}.example", i % 25)
            } else {
                format!("ok{i}.example")
            };
            log.record(
                if i % 2 == 0 {
                    "192.168.1.10".into()
                } else {
                    "192.168.1.20".into()
                },
                domain,
                "A".into(),
                if blocked { "blocked" } else { "allowed" },
                (i % 40) as u32,
                (!blocked).then(|| "1.1.1.1".into()),
                (!blocked).then(|| "93.184.216.34".into()),
            );
        }

        let snap = log.snapshot(false, None, None, 9999);
        assert_eq!(snap.total_queries, 650);
        assert_eq!(snap.total_blocked, 217);
        // Limit clamped to 500, ring buffer itself holds 600 newest (ids 51..=650).
        assert_eq!(snap.entries.len(), 500);
        assert_eq!(snap.entries[0].id, 650);
        assert_eq!(snap.entries.last().unwrap().id, 151);
        // Top blocked capped at 20 and sorted descending.
        assert_eq!(snap.top_blocked.len(), 20);
        assert!(
            snap.top_blocked
                .windows(2)
                .all(|w| w[0].count >= w[1].count)
        );

        // Filtering by onlyBlocked, client, q, and limit=0 -> clamped to 1.
        let filtered = log.snapshot(true, Some("ad0."), Some("192.168.1.10"), 0);
        assert_eq!(filtered.entries.len(), 1);
        assert_eq!(filtered.entries[0].outcome, "blocked");
        assert_eq!(filtered.entries[0].client, "192.168.1.10");
        assert!(filtered.entries[0].domain.contains("ad0."));

        // blocked_counts map stays capped at 2000 unique domains.
        for i in 0..2500_u64 {
            log.record(
                "127.0.0.1".into(),
                format!("unique-ad-{i}.example"),
                "A".into(),
                "blocked",
                1,
                None,
                None,
            );
        }
        assert_eq!(log.blocked_counts.len(), BLOCKED_COUNTS_LIMIT);
        assert_eq!(log.entries.len(), QUERY_LOG_LIMIT);

        log.clear();
        let after = log.snapshot(false, None, None, 200);
        assert!(after.entries.is_empty());
        assert!(after.top_blocked.is_empty());
        assert_eq!(after.total_queries, 0);
        assert_eq!(after.total_blocked, 0);
    }

    #[tokio::test]
    async fn dns_rewrites_exact_suffix_and_nodata() {
        use super::super::settings::DnsRewrite;

        // Unused upstream that should NEVER be hit for matched rewrites.
        let upstream_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_sock.local_addr().unwrap();

        let blocklist_raw = (0..1000)
            .map(|i| format!("ad{i}.example\n"))
            .chain(std::iter::once("blocked.homelab.lan\n".into()))
            .collect::<String>();
        let blocklist_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(blocklist_file.path(), blocklist_raw).unwrap();
        let blocklist = Arc::new(Blocklist::read(blocklist_file.path()).unwrap());

        let settings = Settings {
            protocol: "plain".into(),
            primary: upstream_addr.to_string(),
            secondary: String::new(),
            cache: true,
            adblock: true,
            rewrites: vec![
                DnsRewrite {
                    domain: "homelab.lan".into(),
                    match_mode: RewriteMatch::Suffix,
                    ip: "192.168.1.10".into(),
                },
                DnsRewrite {
                    domain: "a.homelab.lan".into(),
                    match_mode: RewriteMatch::Suffix,
                    ip: "192.168.1.20".into(),
                },
                DnsRewrite {
                    domain: "nas.homelab.lan".into(),
                    match_mode: RewriteMatch::Exact,
                    ip: "192.168.1.50".into(),
                },
                DnsRewrite {
                    domain: "v6.homelab.lan".into(),
                    match_mode: RewriteMatch::Exact,
                    ip: "fd00::42".into(),
                },
            ],
            ..Settings::fallback()
        }
        .validate()
        .unwrap();

        let query_log = Arc::new(Mutex::new(DnsQueryLog::default()));
        let resolver = Resolver::new(
            settings,
            blocklist,
            Some("127.0.0.1:53".parse().unwrap()),
            Arc::clone(&query_log),
            Arc::default(),
            Arc::default(),
        );
        let exchange = Exchange::new().unwrap();

        let make_query = |domain: &str, qtype: RecordType| {
            let mut req = test_query().unwrap();
            req.queries[0] = Query::query(Name::from_ascii(domain).unwrap(), qtype);
            req
        };

        // 1. Exact beats suffix; authoritative TTL 60 A record.
        let r_exact = resolver
            .resolve_for(
                &exchange,
                &make_query("nas.homelab.lan.", RecordType::A),
                Some("192.168.1.77".parse().unwrap()),
            )
            .await;
        assert_eq!(r_exact.metadata.response_code, ResponseCode::NoError);
        assert!(r_exact.metadata.authoritative);
        assert_eq!(r_exact.answers.len(), 1);
        assert_eq!(r_exact.answers[0].ttl, 60);
        assert_eq!(
            r_exact.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 168, 1, 50)))
        );

        // 2. IPv4 rewrite queried for AAAA returns NODATA (NoError, 0 answers).
        let r_nodata_aaaa = resolver
            .resolve_for(
                &exchange,
                &make_query("nas.homelab.lan.", RecordType::AAAA),
                Some("192.168.1.77".parse().unwrap()),
            )
            .await;
        assert_eq!(r_nodata_aaaa.metadata.response_code, ResponseCode::NoError);
        assert!(r_nodata_aaaa.answers.is_empty());

        // 3. IPv4 rewrite queried for TXT also returns NODATA.
        let r_nodata_txt = resolver
            .resolve_for(
                &exchange,
                &make_query("nas.homelab.lan.", RecordType::TXT),
                Some("192.168.1.77".parse().unwrap()),
            )
            .await;
        assert_eq!(r_nodata_txt.metadata.response_code, ResponseCode::NoError);
        assert!(r_nodata_txt.answers.is_empty());

        // 4. Longest suffix match wins (sub.a.homelab.lan -> 192.168.1.20, not 192.168.1.10).
        let r_longest = resolver
            .resolve_for(
                &exchange,
                &make_query("sub.a.homelab.lan.", RecordType::A),
                Some("192.168.1.77".parse().unwrap()),
            )
            .await;
        assert_eq!(
            r_longest.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 168, 1, 20)))
        );

        // 5. Rewrite takes priority BEFORE HaGeZi blocklist and native_name.
        let r_before_block = resolver
            .resolve_for(
                &exchange,
                &make_query("blocked.homelab.lan.", RecordType::A),
                Some("192.168.1.77".parse().unwrap()),
            )
            .await;
        assert_eq!(r_before_block.metadata.response_code, ResponseCode::NoError);
        assert_eq!(
            r_before_block.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 168, 1, 10)))
        );

        // 6. IPv6 rewrite: AAAA returns IPv6, A returns NODATA.
        let r_v6 = resolver
            .resolve_for(
                &exchange,
                &make_query("v6.homelab.lan.", RecordType::AAAA),
                Some("192.168.1.77".parse().unwrap()),
            )
            .await;
        assert_eq!(r_v6.metadata.response_code, ResponseCode::NoError);
        assert_eq!(
            r_v6.answers[0].data,
            RData::AAAA(AAAA("fd00::42".parse::<Ipv6Addr>().unwrap()))
        );
        let r_v6_a = resolver
            .resolve_for(
                &exchange,
                &make_query("v6.homelab.lan.", RecordType::A),
                Some("192.168.1.77".parse().unwrap()),
            )
            .await;
        assert_eq!(r_v6_a.metadata.response_code, ResponseCode::NoError);
        assert!(r_v6_a.answers.is_empty());

        // 7. Suffix boundary check: badhomelab.lan must NOT match suffix homelab.lan.
        assert!(resolver.match_rewrite("badhomelab.lan").is_none());

        // 8. Query log recorded outcome="rewrite" with answer=Some(ip).
        let snap = query_log.lock().unwrap().snapshot(false, None, None, 20);
        assert_eq!(snap.entries.len(), 7);
        assert!(snap.entries.iter().all(|e| e.outcome == "rewrite"));
        assert_eq!(snap.entries[0].domain, "v6.homelab.lan");
        assert_eq!(snap.entries[0].answer.as_deref(), Some("fd00::42"));
        assert_eq!(snap.entries[6].domain, "nas.homelab.lan");
        assert_eq!(snap.entries[6].answer.as_deref(), Some("192.168.1.50"));
        assert_eq!(snap.entries[6].client, "192.168.1.77");
    }

    #[tokio::test]
    async fn ipv6_guard_suppresses_aaaa_and_strips_https_ipv6hint_rrsig_and_ad_without_cache_poisoning()
     {
        use super::super::settings::DnsRewrite;
        use hickory_proto::rr::rdata::{NULL, svcb::IpHint};
        use routehub_policy::{Config as PolicyConfig, Device as PolicyDevice, Options};

        // Compile a policy where Device A (192.168.1.10) routes example.org via VPN,
        // while Device B (192.168.1.20) routes example.org direct.
        let mut options = Options {
            lan: Some("192.168.1.0/24".parse().unwrap()),
            ..Default::default()
        };
        options.targets.insert("vpn-1".into(), "vless".into());
        let policy = Arc::new(
            routehub_policy::compile(
                &PolicyConfig {
                    default_target: "direct".into(),
                    rules: vec![],
                    devices: vec![
                        PolicyDevice {
                            mac: "aa:bb:cc:dd:ee:01".into(),
                            addresses: vec!["192.168.1.10".into()],
                            mode: "override".into(),
                            default_target: "vpn-1".into(),
                            ..Default::default()
                        },
                        PolicyDevice {
                            mac: "aa:bb:cc:dd:ee:02".into(),
                            addresses: vec!["192.168.1.20".into()],
                            mode: "override".into(),
                            default_target: "direct".into(),
                            ..Default::default()
                        },
                    ],
                    named_sets: vec![],
                },
                &options,
            )
            .unwrap(),
        );

        let udp_up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = udp_up.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((len, src)) = udp_up.recv_from(&mut buf).await {
                let req = Message::from_vec(&buf[..len]).unwrap();
                let q = &req.queries[0];
                let mut reply = error_reply(&req, ResponseCode::NoError);
                reply.metadata.authentic_data = true;
                match q.query_type() {
                    RecordType::AAAA => {
                        reply.answers.push(Record::from_rdata(
                            q.name().clone(),
                            120,
                            RData::AAAA(AAAA("2606:2800:220:1::1".parse().unwrap())),
                        ));
                    }
                    RecordType::HTTPS => {
                        let svcb = SVCB::new(
                            1,
                            Name::root(),
                            vec![
                                (
                                    SvcParamKey::Ipv4Hint,
                                    SvcParamValue::Ipv4Hint(IpHint(vec![A(Ipv4Addr::new(
                                        93, 184, 216, 34,
                                    ))])),
                                ),
                                (
                                    SvcParamKey::Ipv6Hint,
                                    SvcParamValue::Ipv6Hint(IpHint(vec![AAAA(
                                        "2606:2800:220:1::1".parse().unwrap(),
                                    )])),
                                ),
                            ],
                        );
                        reply.answers.push(Record::from_rdata(
                            q.name().clone(),
                            120,
                            RData::HTTPS(HTTPS(svcb)),
                        ));
                        // Synthetic RRSIG covering RecordType::HTTPS (type code 65 = 0x0041)
                        let mut sig_wire = vec![0x00, 0x41];
                        sig_wire.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
                        reply.answers.push(Record::from_rdata(
                            q.name().clone(),
                            120,
                            RData::Unknown {
                                code: RecordType::RRSIG,
                                rdata: NULL::with(sig_wire),
                            },
                        ));
                    }
                    _ => {}
                }
                udp_up.send_to(&reply.to_vec().unwrap(), src).await.unwrap();
            }
        });

        let settings = Settings {
            protocol: "plain".into(),
            primary: upstream_addr.to_string(),
            secondary: String::new(),
            cache: true,
            adblock: false,
            rewrites: vec![DnsRewrite {
                domain: "nas6.example.org".into(),
                match_mode: RewriteMatch::Exact,
                ip: "fd00::99".into(),
            }],
            ipv6_guard: Ipv6GuardMode::VpnOnly,
            ..Settings::fallback()
        }
        .validate()
        .unwrap();

        let query_log = Arc::new(Mutex::new(DnsQueryLog::default()));
        let live_policy = Arc::new(RwLock::new(Some(LivePolicy {
            policy_gen: 1,
            policy,
        })));
        let resolver = Resolver::new(
            settings,
            Arc::default(),
            None,
            Arc::clone(&query_log),
            live_policy,
            Arc::default(),
        );
        let exchange = Exchange::new().unwrap();

        let make_query = |domain: &str, qtype: RecordType| {
            let mut req = test_query().unwrap();
            req.queries[0] = Query::query(Name::from_ascii(domain).unwrap(), qtype);
            req
        };
        let dev_a: IpAddr = "192.168.1.10".parse().unwrap(); // VPN
        let dev_b: IpAddr = "192.168.1.20".parse().unwrap(); // direct

        // 1. Device B (direct) queries AAAA -> allowed and cached.
        let r_b_aaaa = resolver
            .resolve_for(
                &exchange,
                &make_query("example.org.", RecordType::AAAA),
                Some(dev_b),
            )
            .await;
        assert_eq!(r_b_aaaa.metadata.response_code, ResponseCode::NoError);
        assert_eq!(r_b_aaaa.answers.len(), 1);

        // 2. Device A (VPN) queries AAAA for SAME domain -> MUST NOT get Device B's cached AAAA!
        let r_a_aaaa = resolver
            .resolve_for(
                &exchange,
                &make_query("example.org.", RecordType::AAAA),
                Some(dev_a),
            )
            .await;
        assert_eq!(r_a_aaaa.metadata.response_code, ResponseCode::NoError);
        assert!(
            r_a_aaaa.answers.is_empty(),
            "VPN device must receive synthetic NODATA for AAAA"
        );
        let log_snap = query_log.lock().unwrap().snapshot(false, None, None, 10);
        assert_eq!(log_snap.entries[0].outcome, "aaaa-suppressed");

        // 3. IPv6 rewrite is preserved even for Device A (evaluated BEFORE IPv6 guard).
        let r_a_rw = resolver
            .resolve_for(
                &exchange,
                &make_query("nas6.example.org.", RecordType::AAAA),
                Some(dev_a),
            )
            .await;
        assert_eq!(r_a_rw.answers.len(), 1);
        assert_eq!(
            r_a_rw.answers[0].data,
            RData::AAAA(AAAA("fd00::99".parse().unwrap()))
        );

        // 4. Device A queries HTTPS (Type 65) -> ipv6hint stripped, RRSIG dropped, AD cleared!
        let r_a_https = resolver
            .resolve_for(
                &exchange,
                &make_query("example.org.", RecordType::HTTPS),
                Some(dev_a),
            )
            .await;
        assert!(
            !r_a_https.metadata.authentic_data,
            "AD flag must be cleared"
        );
        assert!(
            r_a_https
                .answers
                .iter()
                .all(|r| r.record_type() != RecordType::RRSIG),
            "RRSIG covering HTTPS must be dropped"
        );
        let RData::HTTPS(https_a) = &r_a_https.answers[0].data else {
            panic!("expected HTTPS record");
        };
        assert!(
            https_a
                .0
                .svc_params
                .iter()
                .any(|(k, _)| *k == SvcParamKey::Ipv4Hint),
            "ipv4hint must be preserved"
        );
        assert!(
            https_a
                .0
                .svc_params
                .iter()
                .all(|(k, _)| *k != SvcParamKey::Ipv6Hint),
            "ipv6hint must be stripped for VPN client"
        );

        // 5. Device B (direct) queries HTTPS (hits cache!) -> MUST still see intact ipv6hint, RRSIG, and AD!
        let r_b_https = resolver
            .resolve_for(
                &exchange,
                &make_query("example.org.", RecordType::HTTPS),
                Some(dev_b),
            )
            .await;
        assert!(
            r_b_https.metadata.authentic_data,
            "direct client must keep AD=true from unmodified cache"
        );
        assert!(
            r_b_https
                .answers
                .iter()
                .any(|r| r.record_type() == RecordType::RRSIG),
            "direct client must keep RRSIG from unmodified cache"
        );
        let RData::HTTPS(https_b) = &r_b_https.answers[0].data else {
            panic!("expected HTTPS record");
        };
        assert!(
            https_b
                .0
                .svc_params
                .iter()
                .any(|(k, _)| *k == SvcParamKey::Ipv6Hint),
            "direct client must keep ipv6hint"
        );

        upstream.abort();
    }

    #[tokio::test]
    async fn custom_blacklist_blocks_exact_and_subdomains_and_via_vpn_fallback_works() {
        // 1. Direct upstream UDP server returning 93.184.216.34
        let udp_up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let direct_addr = udp_up.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, src)) = udp_up.recv_from(&mut buf).await {
                let req = Message::from_vec(&buf[..len]).unwrap();
                let ans = answer_for(&req, 60);
                udp_up.send_to(&ans.to_vec().unwrap(), src).await.unwrap();
            }
        });

        let settings = Settings {
            protocol: "plain".into(),
            primary: direct_addr.to_string(),
            secondary: String::new(),
            cache: false,
            adblock: false,
            blocked_domains: vec!["blocked.test".into()],
            via_vpn: true,
            fallback_direct: true,
            ..Settings::fallback()
        }
        .validate()
        .unwrap();
        let query_log = Arc::new(Mutex::new(DnsQueryLog::default()));
        let resolver = Resolver::new(
            settings,
            Arc::default(),
            None,
            Arc::clone(&query_log),
            Arc::default(),
            Arc::default(),
        );
        let exchange = Exchange::new().unwrap();

        // Exact and subdomain match in custom blockedDomains -> NXDomain + logged as blocked
        for name in ["blocked.test.", "sub.blocked.test."] {
            let mut req = test_query().unwrap();
            req.queries[0] = Query::query(Name::from_ascii(name).unwrap(), RecordType::A);
            let reply = resolver
                .resolve_for_with_vpn(&exchange, &req, None, None, None)
                .await;
            assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
        }
        let log_snap = query_log.lock().unwrap().snapshot(true, None, None, 10);
        assert_eq!(log_snap.total_blocked, 2);

        // viaVpn=true + fallbackDirect=true + socks=None -> falls back to direct & increments counter!
        let counter = AtomicU64::new(0);
        let allowed_req = test_query().unwrap();
        let reply = resolver
            .resolve_for_with_vpn(&exchange, &allowed_req, None, None, Some(&counter))
            .await;
        assert!(has_answer(&reply));
        assert_eq!(counter.load(Ordering::Relaxed), 1);

        // viaVpn=true + fallbackDirect=false + socks=None -> fails with ServFail (no direct leak!)
        let strict_settings = Settings {
            protocol: "plain".into(),
            primary: direct_addr.to_string(),
            secondary: String::new(),
            cache: false,
            adblock: false,
            via_vpn: true,
            fallback_direct: false,
            ..Settings::fallback()
        }
        .validate()
        .unwrap();
        let strict_resolver = Resolver::new(
            strict_settings,
            Arc::default(),
            None,
            Arc::new(Mutex::new(DnsQueryLog::default())),
            Arc::default(),
            Arc::default(),
        );
        let strict_reply = strict_resolver
            .resolve_for_with_vpn(&exchange, &allowed_req, None, None, None)
            .await;
        assert_eq!(strict_reply.metadata.response_code, ResponseCode::ServFail);

        // Mock SOCKS5 server (RFC 1928 + RFC 1929 auth + CONNECT) for plain-over-VPN!
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = match socks_listener.local_addr().unwrap() {
            SocketAddr::V4(v4) => v4,
            _ => unreachable!(),
        };
        let socks_task = tokio::spawn(async move {
            let (mut stream, _) = socks_listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            stream.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x02]);
            stream.write_all(&[0x05, 0x02]).await.unwrap();
            let ver = stream.read_u8().await.unwrap();
            assert_eq!(ver, 0x01);
            let ulen = stream.read_u8().await.unwrap() as usize;
            let mut u = vec![0u8; ulen];
            stream.read_exact(&mut u).await.unwrap();
            let plen = stream.read_u8().await.unwrap() as usize;
            let mut p = vec![0u8; plen];
            stream.read_exact(&mut p).await.unwrap();
            assert_eq!(u, b"health-u");
            assert_eq!(p, b"health-p");
            stream.write_all(&[0x01, 0x00]).await.unwrap();
            // Read CONNECT IPv4 (10 bytes: ver, cmd, rsv, atyp=1, 4 ipv4, 2 port)
            let mut req_hdr = [0u8; 10];
            stream.read_exact(&mut req_hdr).await.unwrap();
            assert_eq!(&req_hdr[..4], &[0x05, 0x01, 0x00, 0x01]);
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            // Answer DNS over TCP inside SOCKS5 tunnel!
            let frame = read_frame(&mut stream).await.unwrap();
            let q = Message::from_vec(&frame).unwrap();
            let ans = answer_for(&q, 120);
            write_frame(&mut stream, &ans.to_vec().unwrap())
                .await
                .unwrap();
        });

        let socks = SocksFallback {
            address: socks_addr,
            user: "health-u".into(),
            password: "health-p".into(),
        };
        let tunneled = strict_resolver
            .resolve_for_with_vpn(&exchange, &allowed_req, None, Some(&socks), None)
            .await;
        assert!(has_answer(&tunneled));
        assert_eq!(tunneled.answers[0].ttl, 120);

        socks_task.await.unwrap();
        upstream.abort();
    }

    #[tokio::test]
    async fn reverse_ip_cache_tracks_client_scope_ambiguity_cached_hits_and_ignores_private_ips() {
        use super::super::settings::DnsRewrite;

        // 1. Direct unit checks on ReverseIpCache
        let mut cache = ReverseIpCache::default();
        let t0 = Instant::now();
        let client_a: IpAddr = "192.168.1.10".parse().unwrap();
        let client_b: IpAddr = "192.168.1.20".parse().unwrap();
        let pub_ip: IpAddr = "93.184.216.34".parse().unwrap();
        let pub_v6: IpAddr = "2606:2800:220:1::1".parse().unwrap();

        // Private / loopback / unspecified / ULA / link-local MUST be ignored.
        for ignored in [
            "0.0.0.0",
            "::",
            "127.0.0.1",
            "::1",
            "192.168.1.50",
            "10.0.0.1",
            "172.16.0.5",
            "169.254.1.2",
            "fc00::1",
            "fe80::1",
        ] {
            let ip: IpAddr = ignored.parse().unwrap();
            cache.record_at(Some(client_a), ip, "local.example", t0);
            assert_eq!(cache.lookup_at(Some(client_a), ip, t0), None);
            assert_eq!(cache.lookup_at(None, ip, t0), None);
        }

        // Public IPv4 and IPv6 are recorded for both (Some(client), ip) and (None, ip).
        cache.record_at(Some(client_a), pub_ip, "alpha.example", t0);
        cache.record_at(Some(client_a), pub_v6, "alpha.example", t0);
        assert_eq!(
            cache.lookup_at(Some(client_a), pub_ip, t0),
            Some(("alpha.example".into(), false))
        );
        assert_eq!(
            cache.lookup_at(Some(client_a), pub_v6, t0),
            Some(("alpha.example".into(), false))
        );
        assert_eq!(cache.lookup_at(Some(client_b), pub_ip, t0), None);
        assert_eq!(
            cache.lookup_at(None, pub_ip, t0),
            Some(("alpha.example".into(), false))
        );

        // Client B resolves a DIFFERENT domain to the same CDN IP:
        // Client A stays unambiguous ("alpha.example", false),
        // Client B stays unambiguous ("beta.example", false),
        // Global fallback (None, pub_ip) becomes ambiguous ("beta.example", true)!
        cache.record_at(
            Some(client_b),
            pub_ip,
            "beta.example",
            t0 + Duration::from_secs(5),
        );
        assert_eq!(
            cache.lookup_at(Some(client_a), pub_ip, t0 + Duration::from_secs(10)),
            Some(("alpha.example".into(), false))
        );
        assert_eq!(
            cache.lookup_at(Some(client_b), pub_ip, t0 + Duration::from_secs(10)),
            Some(("beta.example".into(), false))
        );
        assert_eq!(
            cache.lookup_at(None, pub_ip, t0 + Duration::from_secs(10)),
            Some(("beta.example".into(), true))
        );

        // Client A resolves a second domain to the same IP -> Client A becomes ambiguous too.
        cache.record_at(
            Some(client_a),
            pub_ip,
            "gamma.example",
            t0 + Duration::from_secs(15),
        );
        assert_eq!(
            cache.lookup_at(Some(client_a), pub_ip, t0 + Duration::from_secs(20)),
            Some(("gamma.example".into(), true))
        );

        // TTL expiry (10 min): expired entry returns None and re-inserting resets ambiguity.
        let after_ttl = t0 + REVERSE_IP_CACHE_TTL + Duration::from_secs(20);
        assert_eq!(cache.lookup_at(Some(client_a), pub_ip, after_ttl), None);
        cache.record_at(Some(client_a), pub_ip, "fresh.example", after_ttl);
        assert_eq!(
            cache.lookup_at(Some(client_a), pub_ip, after_ttl),
            Some(("fresh.example".into(), false))
        );

        // Bounded capacity (1024 entries): inserting 1200 entries evicts oldest and never exceeds 1024.
        let mut bounded = ReverseIpCache::default();
        for i in 0..1200_u32 {
            let ip = IpAddr::V4(Ipv4Addr::new(
                198,
                51,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            ));
            bounded.record_at(
                None,
                ip,
                &format!("d{i}.example"),
                t0 + Duration::from_millis(u64::from(i)),
            );
        }
        assert!(bounded.entries.len() <= REVERSE_IP_CACHE_LIMIT);

        // 2. End-to-end resolver test: upstream answer, cached hit for another client, and public rewrite!
        let udp_up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = udp_up.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, src)) = udp_up.recv_from(&mut buf).await {
                let req = Message::from_vec(&buf[..len]).unwrap();
                let mut ans = answer_for(&req, 120);
                // Add a second public A record to verify ALL A/AAAA records are captured
                ans.answers.push(Record::from_rdata(
                    req.queries[0].name().clone(),
                    120,
                    RData::A(A(Ipv4Addr::new(93, 184, 216, 35))),
                ));
                udp_up.send_to(&ans.to_vec().unwrap(), src).await.unwrap();
            }
        });

        let settings = Settings {
            protocol: "plain".into(),
            primary: upstream_addr.to_string(),
            secondary: String::new(),
            cache: true,
            adblock: false,
            rewrites: vec![DnsRewrite {
                domain: "rewritten.example".into(),
                match_mode: RewriteMatch::Exact,
                ip: "198.51.100.77".into(),
            }],
            ..Settings::fallback()
        }
        .validate()
        .unwrap();

        let rev_cache = Arc::new(Mutex::new(ReverseIpCache::default()));
        let resolver = Resolver::new(
            settings,
            Arc::default(),
            None,
            Arc::new(Mutex::new(DnsQueryLog::default())),
            Arc::default(),
            Arc::clone(&rev_cache),
        );
        let exchange = Exchange::new().unwrap();

        // Upstream query by client A records BOTH A answers (203.0.113.7 + 93.184.216.35) for client A
        let req_a = test_query().unwrap();
        let _ = resolver
            .resolve_for(&exchange, &req_a, Some(client_a))
            .await;
        assert_eq!(
            rev_cache
                .lock()
                .unwrap()
                .lookup(Some(client_a), "203.0.113.7".parse().unwrap()),
            Some(("example.org".into(), false))
        );
        assert_eq!(
            rev_cache
                .lock()
                .unwrap()
                .lookup(Some(client_a), "93.184.216.35".parse().unwrap()),
            Some(("example.org".into(), false))
        );

        // Cached hit for client B MUST also record (Some(client_b), ip)!
        let mut req_b = test_query().unwrap();
        req_b.metadata.id = req_a.metadata.id.wrapping_add(1);
        let _ = resolver
            .resolve_for(&exchange, &req_b, Some(client_b))
            .await;
        assert_eq!(
            rev_cache
                .lock()
                .unwrap()
                .lookup(Some(client_b), "203.0.113.7".parse().unwrap()),
            Some(("example.org".into(), false))
        );

        // Rewrite hit with public IP MUST also record into reverse cache!
        let mut req_rw = test_query().unwrap();
        req_rw.queries[0] = Query::query(
            Name::from_ascii("rewritten.example.").unwrap(),
            RecordType::A,
        );
        let _ = resolver
            .resolve_for(&exchange, &req_rw, Some(client_a))
            .await;
        assert_eq!(
            rev_cache
                .lock()
                .unwrap()
                .lookup(Some(client_a), "198.51.100.77".parse().unwrap()),
            Some(("rewritten.example".into(), false))
        );

        upstream.abort();
    }

    #[tokio::test]
    async fn direct_split_routes_direct_domains_over_wan_isolates_cache_and_falls_back_on_failure()
    {
        use routehub_policy::{Config as PolicyConfig, Device as PolicyDevice, Options, Rule};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        // Direct upstream returns 77.88.8.1 (or ServFail when direct_fail is toggled on).
        let direct_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let direct_addr = direct_sock.local_addr().unwrap();
        let direct_hits = Arc::new(AtomicUsize::new(0));
        let direct_fail = Arc::new(AtomicBool::new(false));
        let d_hits = Arc::clone(&direct_hits);
        let d_fail = Arc::clone(&direct_fail);
        let direct_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, src)) = direct_sock.recv_from(&mut buf).await {
                d_hits.fetch_add(1, Ordering::SeqCst);
                let req = Message::from_vec(&buf[..len]).unwrap();
                let reply = if d_fail.load(Ordering::SeqCst) {
                    error_reply(&req, ResponseCode::ServFail)
                } else {
                    let mut ans = error_reply(&req, ResponseCode::NoError);
                    ans.answers.push(Record::from_rdata(
                        req.queries[0].name().clone(),
                        60,
                        RData::A(A(Ipv4Addr::new(77, 88, 8, 1))),
                    ));
                    ans
                };
                direct_sock
                    .send_to(&reply.to_vec().unwrap(), src)
                    .await
                    .unwrap();
            }
        });

        // Primary upstream returns 9.9.9.1.
        let primary_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let primary_addr = primary_sock.local_addr().unwrap();
        let primary_hits = Arc::new(AtomicUsize::new(0));
        let p_hits = Arc::clone(&primary_hits);
        let primary_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, src)) = primary_sock.recv_from(&mut buf).await {
                p_hits.fetch_add(1, Ordering::SeqCst);
                let req = Message::from_vec(&buf[..len]).unwrap();
                let mut ans = error_reply(&req, ResponseCode::NoError);
                ans.answers.push(Record::from_rdata(
                    req.queries[0].name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(9, 9, 9, 1))),
                ));
                primary_sock
                    .send_to(&ans.to_vec().unwrap(), src)
                    .await
                    .unwrap();
            }
        });

        // Policy:
        // - ru.example -> direct
        // - vpn.example -> vpn-1
        // - zapret.example -> zapret
        // - Device A (192.168.1.10) -> override default_target=direct (shared.example -> direct)
        // - Device B (192.168.1.20) -> override default_target=vpn-1  (shared.example -> vpn-1)
        let mut options = Options {
            lan: Some("192.168.1.0/24".parse().unwrap()),
            ..Default::default()
        };
        options.targets.insert("vpn-1".into(), "vless".into());
        let policy = Arc::new(
            routehub_policy::compile(
                &PolicyConfig {
                    default_target: "vpn-1".into(),
                    rules: vec![
                        Rule {
                            name: "RU Direct".into(),
                            domain: "ru.example".into(),
                            target: "direct".into(),
                            ..Default::default()
                        },
                        Rule {
                            name: "VPN Domain".into(),
                            domain: "vpn.example".into(),
                            target: "vpn-1".into(),
                            ..Default::default()
                        },
                        Rule {
                            name: "Zapret Domain".into(),
                            domain: "zapret.example".into(),
                            target: "zapret".into(),
                            ..Default::default()
                        },
                    ],
                    devices: vec![
                        PolicyDevice {
                            mac: "aa:bb:cc:dd:ee:01".into(),
                            addresses: vec!["192.168.1.10".into()],
                            mode: "override".into(),
                            default_target: "direct".into(),
                            ..Default::default()
                        },
                        PolicyDevice {
                            mac: "aa:bb:cc:dd:ee:02".into(),
                            addresses: vec!["192.168.1.20".into()],
                            mode: "override".into(),
                            default_target: "vpn-1".into(),
                            ..Default::default()
                        },
                    ],
                    named_sets: vec![],
                },
                &options,
            )
            .unwrap(),
        );

        let settings = Settings {
            protocol: "plain".into(),
            primary: primary_addr.to_string(),
            secondary: String::new(),
            cache: true,
            adblock: false,
            via_vpn: true,
            fallback_direct: false,
            direct_upstream: direct_addr.to_string(),
            ..Settings::fallback()
        }
        .validate()
        .unwrap();

        let query_log = Arc::new(Mutex::new(DnsQueryLog::default()));
        let live_policy = Arc::new(RwLock::new(None));
        let resolver = Resolver::new(
            settings,
            Arc::default(),
            None,
            Arc::clone(&query_log),
            Arc::clone(&live_policy),
            Arc::default(),
        );
        let exchange = Exchange::new().unwrap();

        let make_query = |domain: &str| {
            let mut req = test_query().unwrap();
            req.queries[0] = Query::query(Name::from_ascii(domain).unwrap(), RecordType::A);
            req
        };

        // 1. Fail-closed when live_policy is None -> never touches direct_upstream!
        assert!(!resolver.should_use_direct_upstream("ru.example", None));
        let no_policy_reply = resolver
            .resolve_for_with_vpn(&exchange, &make_query("ru.example."), None, None, None)
            .await;
        assert_eq!(
            no_policy_reply.metadata.response_code,
            ResponseCode::ServFail
        );
        assert_eq!(direct_hits.load(Ordering::SeqCst), 0);

        // Install live policy.
        *live_policy.write().unwrap() = Some(LivePolicy {
            policy_gen: 1,
            policy,
        });

        // 2. Direct domain routes strictly to direct_upstream over WAN even when via_vpn=true,
        //    fallback_direct=false, and socks=None (NEVER uses VPN)!
        let r_ru = resolver
            .resolve_for_with_vpn(&exchange, &make_query("ru.example."), None, None, None)
            .await;
        assert_eq!(
            r_ru.answers[0].data,
            RData::A(A(Ipv4Addr::new(77, 88, 8, 1)))
        );
        assert_eq!(direct_hits.load(Ordering::SeqCst), 1);
        assert_eq!(primary_hits.load(Ordering::SeqCst), 0);
        let status = resolver.status();
        assert!(status.direct_status.as_ref().is_some_and(|s| s.ok));
        let log_snap = query_log.lock().unwrap().snapshot(false, None, None, 5);
        assert_eq!(
            log_snap.entries[0].upstream.as_deref(),
            Some(direct_addr.to_string().as_str())
        );

        // 3. VPN and Zapret domains NEVER touch direct_upstream!
        assert!(!resolver.should_use_direct_upstream("vpn.example", None));
        assert!(!resolver.should_use_direct_upstream("zapret.example", None));
        let r_vpn = resolver
            .resolve_for_with_vpn(&exchange, &make_query("vpn.example."), None, None, None)
            .await;
        assert_eq!(r_vpn.metadata.response_code, ResponseCode::ServFail);
        let r_zapret = resolver
            .resolve_for_with_vpn(&exchange, &make_query("zapret.example."), None, None, None)
            .await;
        assert_eq!(r_zapret.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(direct_hits.load(Ordering::SeqCst), 1);

        // 4. Switch to via_vpn=false to test cache isolation & fallback to primary!
        let plain_settings = Settings {
            protocol: "plain".into(),
            primary: primary_addr.to_string(),
            secondary: String::new(),
            cache: true,
            adblock: false,
            via_vpn: false,
            direct_upstream: direct_addr.to_string(),
            ..Settings::fallback()
        }
        .validate()
        .unwrap();
        let resolver2 = Resolver::new(
            plain_settings,
            Arc::default(),
            None,
            Arc::new(Mutex::new(DnsQueryLog::default())),
            Arc::clone(&live_policy),
            Arc::default(),
        );
        let dev_a: IpAddr = "192.168.1.10".parse().unwrap(); // direct
        let dev_b: IpAddr = "192.168.1.20".parse().unwrap(); // vpn-1

        // Device A (direct) caches shared.example under direct_split=true -> 77.88.8.1
        let ra = resolver2
            .resolve_for(&exchange, &make_query("shared.example."), Some(dev_a))
            .await;
        assert_eq!(ra.answers[0].data, RData::A(A(Ipv4Addr::new(77, 88, 8, 1))));
        // Device B (vpn) MUST NOT hit Device A's direct_split cache -> gets primary 9.9.9.1!
        let rb = resolver2
            .resolve_for(&exchange, &make_query("shared.example."), Some(dev_b))
            .await;
        assert_eq!(rb.answers[0].data, RData::A(A(Ipv4Addr::new(9, 9, 9, 1))));

        // 5. Failure on direct_upstream falls back automatically to primary, and after 2 failures
        //    enters 30s cooldown so the 3rd query skips direct_upstream completely!
        direct_fail.store(true, Ordering::SeqCst);
        let hits_before_fail = direct_hits.load(Ordering::SeqCst);
        for i in 0..2 {
            let r = resolver2
                .resolve_for(&exchange, &make_query(&format!("f{i}.ru.example.")), None)
                .await;
            assert_eq!(r.answers[0].data, RData::A(A(Ipv4Addr::new(9, 9, 9, 1))));
        }
        assert_eq!(direct_hits.load(Ordering::SeqCst), hits_before_fail + 2);
        let st_cool = resolver2.status();
        assert_eq!(
            st_cool.direct_status.as_ref().map(|s| s.state),
            Some("cooldown")
        );
        // 3rd query skips direct_upstream immediately during cooldown
        let r3 = resolver2
            .resolve_for(&exchange, &make_query("f2.ru.example."), None)
            .await;
        assert_eq!(r3.answers[0].data, RData::A(A(Ipv4Addr::new(9, 9, 9, 1))));
        assert_eq!(direct_hits.load(Ordering::SeqCst), hits_before_fail + 2);

        direct_task.abort();
        primary_task.abort();
    }

    async fn read_http_post_body(stream: &mut TcpStream) -> Option<Vec<u8>> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers = std::str::from_utf8(&buf[..header_end]).ok()?;
        let content_len = headers
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        Some(buf[header_end..header_end + content_len].to_vec())
    }

    #[tokio::test]
    async fn doh_retries_once_on_stale_keepalive_reset_without_recording_failure_or_cooldown() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let stale_resets = Arc::new(AtomicUsize::new(0));
        let conns_srv = Arc::clone(&connections);
        let resets_srv = Arc::clone(&stale_resets);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let conn_idx = conns_srv.fetch_add(1, Ordering::SeqCst) + 1;
                let resets = Arc::clone(&resets_srv);
                tokio::spawn(async move {
                    if conn_idx == 1 {
                        // First request on keep-alive connection succeeds.
                        let Some(body) = read_http_post_body(&mut stream).await else {
                            return;
                        };
                        let req = Message::from_vec(&body).unwrap();
                        let wire = answer_for(&req, 60).to_vec().unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {DNS_MEDIA_TYPE}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            wire.len()
                        );
                        stream.write_all(resp.as_bytes()).await.unwrap();
                        stream.write_all(&wire).await.unwrap();
                        stream.flush().await.unwrap();

                        // When the pooled client reuses this keep-alive socket for request #2,
                        // abruptly close the socket without a response to simulate a stale peer reset.
                        let mut peek = [0u8; 16];
                        if stream.read(&mut peek).await.unwrap_or(0) > 0 {
                            resets.fetch_add(1, Ordering::SeqCst);
                        }
                        drop(stream);
                    } else {
                        // Fresh retry connection succeeds cleanly.
                        let Some(body) = read_http_post_body(&mut stream).await else {
                            return;
                        };
                        let req = Message::from_vec(&body).unwrap();
                        let wire = answer_for(&req, 60).to_vec().unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {DNS_MEDIA_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            wire.len()
                        );
                        stream.write_all(resp.as_bytes()).await.unwrap();
                        stream.write_all(&wire).await.unwrap();
                        stream.flush().await.unwrap();
                    }
                });
            }
        });

        let endpoint = format!("http://{addr}/dns-query");
        let settings = Settings {
            protocol: "doh".into(),
            primary: endpoint,
            secondary: String::new(),
            cache: false,
            adblock: false,
            ..Settings::fallback()
        };
        let resolver = Resolver::new(
            settings,
            Arc::default(),
            None,
            Arc::new(Mutex::new(DnsQueryLog::default())),
            Arc::default(),
            Arc::default(),
        );
        let exchange = Exchange::new().unwrap();

        // Request 1 warms the pooled keep-alive connection.
        let r1 = resolver.resolve(&exchange, &test_query().unwrap()).await;
        assert!(has_answer(&r1));
        assert_eq!(connections.load(Ordering::SeqCst), 1);

        // Request 2 hits the stale keep-alive socket on conn #1, gets abruptly closed,
        // transparently retries ONCE on the non-pooled http_fresh client (conn #2), and succeeds!
        let r2 = resolver.resolve(&exchange, &test_query().unwrap()).await;
        assert!(has_answer(&r2));
        assert_eq!(stale_resets.load(Ordering::SeqCst), 1);
        assert_eq!(connections.load(Ordering::SeqCst), 2);

        let status = resolver.status();
        assert!(status.primary_ok);
        assert_eq!(status.primary_status.state, "ok");
        assert_eq!(status.primary_status.consecutive_failures, 0);

        // HTTP 5xx must NEVER be retried.
        let err_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let err_addr = err_listener.local_addr().unwrap();
        let err_hits = Arc::new(AtomicUsize::new(0));
        let err_hits_srv = Arc::clone(&err_hits);
        let err_server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = err_listener.accept().await else {
                    break;
                };
                err_hits_srv.fetch_add(1, Ordering::SeqCst);
                let _ = read_http_post_body(&mut stream).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });
        let err_url = format!("http://{err_addr}/dns-query");
        let err_res = exchange.send("doh", &err_url, &test_query().unwrap()).await;
        assert!(err_res.is_err());
        assert_eq!(err_hits.load(Ordering::SeqCst), 1);

        server.abort();
        err_server.abort();
    }

    #[tokio::test]
    async fn ipv6_guard_vpn_only_suppresses_aaaa_when_ipv4_routes_to_vpn_cidr() {
        use routehub_policy::{Config as PolicyConfig, Options, Rule};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let udp_up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = udp_up.local_addr().unwrap();
        let a_hits = Arc::new(AtomicUsize::new(0));
        let aaaa_hits = Arc::new(AtomicUsize::new(0));
        let a_hits_srv = Arc::clone(&a_hits);
        let aaaa_hits_srv = Arc::clone(&aaaa_hits);

        let upstream = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((len, src)) = udp_up.recv_from(&mut buf).await {
                let req = Message::from_vec(&buf[..len]).unwrap();
                let q = &req.queries[0];
                let qname = canonical_name(&q.name().to_ascii());
                let mut reply = error_reply(&req, ResponseCode::NoError);
                match q.query_type() {
                    RecordType::A => {
                        a_hits_srv.fetch_add(1, Ordering::SeqCst);
                        let ipv4 = match qname.as_str() {
                            "vpn-cidr.example" => Ipv4Addr::new(198, 51, 100, 42),
                            "aaaa-first.example" => Ipv4Addr::new(198, 51, 100, 77),
                            "direct-ip.example" => Ipv4Addr::new(203, 0, 113, 10),
                            _ => Ipv4Addr::new(203, 0, 113, 99),
                        };
                        reply.answers.push(Record::from_rdata(
                            q.name().clone(),
                            120,
                            RData::A(A(ipv4)),
                        ));
                    }
                    RecordType::AAAA => {
                        aaaa_hits_srv.fetch_add(1, Ordering::SeqCst);
                        let ipv6: Ipv6Addr = match qname.as_str() {
                            "vpn-cidr.example" => "2001:db8::42".parse().unwrap(),
                            "aaaa-first.example" => "2001:db8::77".parse().unwrap(),
                            "direct-ip.example" => "2001:db8::10".parse().unwrap(),
                            _ => "2001:db8::99".parse().unwrap(),
                        };
                        reply.answers.push(Record::from_rdata(
                            q.name().clone(),
                            120,
                            RData::AAAA(AAAA(ipv6)),
                        ));
                    }
                    _ => {}
                }
                udp_up.send_to(&reply.to_vec().unwrap(), src).await.unwrap();
            }
        });

        let compile_policy = |cidr: Option<&str>| {
            let mut options = Options {
                lan: Some("192.168.1.0/24".parse().unwrap()),
                ..Default::default()
            };
            options.targets.insert("vpn-1".into(), "vless".into());
            let rules = cidr
                .map(|prefix| {
                    vec![Rule {
                        name: "VPN CIDR".into(),
                        cidr: prefix.into(),
                        target: "vpn-1".into(),
                        ..Default::default()
                    }]
                })
                .unwrap_or_default();
            Arc::new(
                routehub_policy::compile(
                    &PolicyConfig {
                        default_target: "direct".into(),
                        rules,
                        devices: vec![],
                        named_sets: vec![],
                    },
                    &options,
                )
                .unwrap(),
            )
        };

        let live_policy = Arc::new(RwLock::new(Some(LivePolicy {
            policy_gen: 1,
            policy: compile_policy(Some("198.51.100.0/24")),
        })));
        let query_log = Arc::new(Mutex::new(DnsQueryLog::default()));
        let settings = Settings {
            protocol: "plain".into(),
            primary: upstream_addr.to_string(),
            secondary: String::new(),
            cache: true,
            adblock: false,
            ipv6_guard: Ipv6GuardMode::VpnOnly,
            ..Settings::fallback()
        }
        .validate()
        .unwrap();
        let resolver = Resolver::new(
            settings,
            Arc::default(),
            None,
            Arc::clone(&query_log),
            Arc::clone(&live_policy),
            Arc::default(),
        );
        let exchange = Exchange::new().unwrap();
        let client: IpAddr = "192.168.1.55".parse().unwrap();

        let make_query = |domain: &str, qtype: RecordType| {
            let mut req = test_query().unwrap();
            req.queries[0] = Query::query(Name::from_ascii(domain).unwrap(), qtype);
            req
        };

        // Direct helper check on ip_routes_to_vpn.
        assert!(
            resolver.ip_routes_to_vpn(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)), Some(client))
        );
        assert!(
            !resolver.ip_routes_to_vpn(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), Some(client))
        );

        // 1. A resolves first -> IPv4 is in VPN CIDR -> subsequent AAAA is suppressed immediately!
        let r_a = resolver
            .resolve_for(
                &exchange,
                &make_query("vpn-cidr.example.", RecordType::A),
                Some(client),
            )
            .await;
        assert!(has_answer(&r_a));
        assert_eq!(a_hits.load(Ordering::SeqCst), 1);

        let r_aaaa = resolver
            .resolve_for(
                &exchange,
                &make_query("vpn-cidr.example.", RecordType::AAAA),
                Some(client),
            )
            .await;
        assert_eq!(r_aaaa.metadata.response_code, ResponseCode::NoError);
        assert!(r_aaaa.answers.is_empty());
        assert_eq!(aaaa_hits.load(Ordering::SeqCst), 0);
        assert_eq!(a_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            query_log
                .lock()
                .unwrap()
                .snapshot(false, None, None, 1)
                .entries[0]
                .outcome,
            "aaaa-suppressed"
        );

        // 2. AAAA arrives FIRST (Happy Eyeballs) -> internal bounded A probe sees VPN CIDR,
        //    suppresses AAAA, AND populates normal A cache so client's subsequent A hits cache at 0ms!
        let r_aaaa_first = resolver
            .resolve_for(
                &exchange,
                &make_query("aaaa-first.example.", RecordType::AAAA),
                Some(client),
            )
            .await;
        assert_eq!(r_aaaa_first.metadata.response_code, ResponseCode::NoError);
        assert!(r_aaaa_first.answers.is_empty());
        assert_eq!(aaaa_hits.load(Ordering::SeqCst), 0);
        assert_eq!(a_hits.load(Ordering::SeqCst), 2);
        assert_eq!(
            query_log
                .lock()
                .unwrap()
                .snapshot(false, None, None, 1)
                .entries[0]
                .outcome,
            "aaaa-suppressed"
        );

        let r_a_followup = resolver
            .resolve_for(
                &exchange,
                &make_query("aaaa-first.example.", RecordType::A),
                Some(client),
            )
            .await;
        assert_eq!(
            r_a_followup.answers[0].data,
            RData::A(A(Ipv4Addr::new(198, 51, 100, 77)))
        );
        // Must have been served from A cache populated by the internal probe!
        assert_eq!(a_hits.load(Ordering::SeqCst), 2);
        assert_eq!(
            query_log
                .lock()
                .unwrap()
                .snapshot(false, None, None, 1)
                .entries[0]
                .outcome,
            "cached"
        );

        // 3. VpnOnly + IPv4 in direct -> AAAA returned normally!
        let r_direct_aaaa = resolver
            .resolve_for(
                &exchange,
                &make_query("direct-ip.example.", RecordType::AAAA),
                Some(client),
            )
            .await;
        assert_eq!(r_direct_aaaa.metadata.response_code, ResponseCode::NoError);
        assert_eq!(
            r_direct_aaaa.answers[0].data,
            RData::AAAA(AAAA("2001:db8::10".parse().unwrap()))
        );
        assert_eq!(aaaa_hits.load(Ordering::SeqCst), 1);

        // 4. policy_gen change invalidates cached CIDR verdicts in both directions!
        *live_policy.write().unwrap() = Some(LivePolicy {
            policy_gen: 2,
            policy: compile_policy(Some("203.0.113.0/24")),
        });
        // vpn-cidr.example (198.51.100.42) is now direct -> AAAA allowed!
        let r_now_direct = resolver
            .resolve_for(
                &exchange,
                &make_query("vpn-cidr.example.", RecordType::AAAA),
                Some(client),
            )
            .await;
        assert_eq!(
            r_now_direct.answers[0].data,
            RData::AAAA(AAAA("2001:db8::42".parse().unwrap()))
        );
        // direct-ip.example (203.0.113.10) is now VPN CIDR -> AAAA suppressed!
        let r_now_vpn = resolver
            .resolve_for(
                &exchange,
                &make_query("direct-ip.example.", RecordType::AAAA),
                Some(client),
            )
            .await;
        assert_eq!(r_now_vpn.metadata.response_code, ResponseCode::NoError);
        assert!(r_now_vpn.answers.is_empty());

        // 5. ipv6Guard == Off -> AAAA returned even when IPv4 is in VPN CIDR, with ZERO A probes!
        let off_settings = Settings {
            protocol: "plain".into(),
            primary: upstream_addr.to_string(),
            secondary: String::new(),
            cache: false,
            adblock: false,
            ipv6_guard: Ipv6GuardMode::Off,
            ..Settings::fallback()
        }
        .validate()
        .unwrap();
        let off_resolver = Resolver::new(
            off_settings,
            Arc::default(),
            None,
            Arc::new(Mutex::new(DnsQueryLog::default())),
            Arc::clone(&live_policy),
            Arc::default(),
        );
        let a_hits_before_off = a_hits.load(Ordering::SeqCst);
        let r_off = off_resolver
            .resolve_for(
                &exchange,
                &make_query("direct-ip.example.", RecordType::AAAA),
                Some(client),
            )
            .await;
        assert_eq!(
            r_off.answers[0].data,
            RData::AAAA(AAAA("2001:db8::10".parse().unwrap()))
        );
        assert_eq!(a_hits.load(Ordering::SeqCst), a_hits_before_off);

        upstream.abort();
    }

    #[tokio::test]
    async fn ipv6_guard_cidr_edge_cases_direct_override_https_hints_via_vpn_rewrite_block_and_ttl0()
    {
        use super::super::settings::DnsRewrite;
        use hickory_proto::rr::rdata::svcb::IpHint;
        use routehub_policy::{Config as PolicyConfig, Options, Rule};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let udp_up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = udp_up.local_addr().unwrap();
        let a_hits = Arc::new(AtomicUsize::new(0));
        let aaaa_hits = Arc::new(AtomicUsize::new(0));
        let https_hits = Arc::new(AtomicUsize::new(0));
        let a_hits_srv = Arc::clone(&a_hits);
        let aaaa_hits_srv = Arc::clone(&aaaa_hits);
        let https_hits_srv = Arc::clone(&https_hits);

        let upstream = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((len, src)) = udp_up.recv_from(&mut buf).await {
                let req = Message::from_vec(&buf[..len]).unwrap();
                let q = &req.queries[0];
                let qname = canonical_name(&q.name().to_ascii());
                let mut reply = error_reply(&req, ResponseCode::NoError);
                match q.query_type() {
                    RecordType::A => {
                        a_hits_srv.fetch_add(1, Ordering::SeqCst);
                        let (ipv4, ttl) = match qname.as_str() {
                            "nakamacloud.io" => (Ipv4Addr::new(198, 51, 100, 88), 120),
                            "warm-https.example" => (Ipv4Addr::new(198, 51, 100, 64), 120),
                            "zero-ttl.example" => (Ipv4Addr::new(203, 0, 113, 5), 0),
                            _ => (Ipv4Addr::new(198, 51, 100, 99), 120),
                        };
                        reply.answers.push(Record::from_rdata(
                            q.name().clone(),
                            ttl,
                            RData::A(A(ipv4)),
                        ));
                    }
                    RecordType::AAAA => {
                        aaaa_hits_srv.fetch_add(1, Ordering::SeqCst);
                        let ipv6: Ipv6Addr = match qname.as_str() {
                            "nakamacloud.io" => "2600:1901:0:aa34::".parse().unwrap(),
                            "zero-ttl.example" => "2001:db8::5".parse().unwrap(),
                            _ => "2001:db8::99".parse().unwrap(),
                        };
                        reply.answers.push(Record::from_rdata(
                            q.name().clone(),
                            120,
                            RData::AAAA(AAAA(ipv6)),
                        ));
                    }
                    RecordType::HTTPS => {
                        https_hits_srv.fetch_add(1, Ordering::SeqCst);
                        let (v4, v6) = match qname.as_str() {
                            "cold-https.example" => (
                                Ipv4Addr::new(198, 51, 100, 65),
                                "2001:db8::65".parse::<Ipv6Addr>().unwrap(),
                            ),
                            "warm-https.example" => (
                                Ipv4Addr::new(198, 51, 100, 64),
                                "2001:db8::64".parse::<Ipv6Addr>().unwrap(),
                            ),
                            _ => (
                                Ipv4Addr::new(203, 0, 113, 77),
                                "2001:db8::77".parse::<Ipv6Addr>().unwrap(),
                            ),
                        };
                        let svcb = SVCB::new(
                            1,
                            Name::root(),
                            vec![
                                (
                                    SvcParamKey::Ipv4Hint,
                                    SvcParamValue::Ipv4Hint(IpHint(vec![A(v4)])),
                                ),
                                (
                                    SvcParamKey::Ipv6Hint,
                                    SvcParamValue::Ipv6Hint(IpHint(vec![AAAA(v6)])),
                                ),
                            ],
                        );
                        reply.answers.push(Record::from_rdata(
                            q.name().clone(),
                            120,
                            RData::HTTPS(HTTPS(svcb)),
                        ));
                    }
                    _ => {}
                }
                udp_up.send_to(&reply.to_vec().unwrap(), src).await.unwrap();
            }
        });

        let mut options = Options {
            lan: Some("192.168.1.0/24".parse().unwrap()),
            ..Default::default()
        };
        options.targets.insert("vpn-1".into(), "vless".into());
        let policy = Arc::new(
            routehub_policy::compile(
                &PolicyConfig {
                    default_target: "direct".into(),
                    rules: vec![
                        // Explicit direct domain rule BEFORE VPN CIDR rule!
                        Rule {
                            name: "Hunt Direct".into(),
                            domain: "nakamacloud.io".into(),
                            target: "direct".into(),
                            ..Default::default()
                        },
                        Rule {
                            name: "VPN CIDR".into(),
                            cidr: "198.51.100.0/24".into(),
                            target: "vpn-1".into(),
                            ..Default::default()
                        },
                    ],
                    devices: vec![],
                    named_sets: vec![],
                },
                &options,
            )
            .unwrap(),
        );
        let live_policy = Arc::new(RwLock::new(Some(LivePolicy {
            policy_gen: 1,
            policy,
        })));
        let settings = Settings {
            protocol: "plain".into(),
            primary: upstream_addr.to_string(),
            secondary: String::new(),
            cache: true,
            adblock: false,
            ipv6_guard: Ipv6GuardMode::VpnOnly,
            blocked_domains: vec!["blocked-vpn.example".into()],
            rewrites: vec![DnsRewrite {
                domain: "rewritten-vpn.example".into(),
                match_mode: RewriteMatch::Exact,
                ip: "fd00::1234".into(),
            }],
            ..Settings::fallback()
        }
        .validate()
        .unwrap();
        let resolver = Resolver::new(
            settings,
            Arc::default(),
            None,
            Arc::new(Mutex::new(DnsQueryLog::default())),
            Arc::clone(&live_policy),
            Arc::default(),
        );
        let exchange = Exchange::new().unwrap();
        let client: IpAddr = "192.168.1.55".parse().unwrap();

        let make_query = |domain: &str, qtype: RecordType| {
            let mut req = test_query().unwrap();
            req.queries[0] = Query::query(Name::from_ascii(domain).unwrap(), qtype);
            req
        };

        // 1. Explicit direct domain BEFORE VPN CIDR -> MUST NOT suppress AAAA even though IPv4 is in 198.51.100.0/24!
        let r_direct_override = resolver
            .resolve_for(
                &exchange,
                &make_query("nakamacloud.io.", RecordType::AAAA),
                Some(client),
            )
            .await;
        assert_eq!(
            r_direct_override.answers[0].data,
            RData::AAAA(AAAA("2600:1901:0:aa34::".parse().unwrap()))
        );

        // 2. Cold HTTPS (Type 65) with ipv4hint in VPN CIDR -> strips ipv6hint with ZERO A probes!
        let a_before_cold_https = a_hits.load(Ordering::SeqCst);
        let r_cold_https = resolver
            .resolve_for(
                &exchange,
                &make_query("cold-https.example.", RecordType::HTTPS),
                Some(client),
            )
            .await;
        assert_eq!(a_hits.load(Ordering::SeqCst), a_before_cold_https);
        let RData::HTTPS(cold_https) = &r_cold_https.answers[0].data else {
            panic!("expected HTTPS record");
        };
        assert!(
            cold_https
                .0
                .svc_params
                .iter()
                .any(|(k, _)| *k == SvcParamKey::Ipv4Hint)
        );
        assert!(
            cold_https
                .0
                .svc_params
                .iter()
                .all(|(k, _)| *k != SvcParamKey::Ipv6Hint),
            "cold HTTPS reply with VPN ipv4hint must have ipv6hint stripped"
        );

        // 3. Warm HTTPS (after A is cached) -> strips ipv6hint with ZERO extra A probes!
        let _ = resolver
            .resolve_for(
                &exchange,
                &make_query("warm-https.example.", RecordType::A),
                Some(client),
            )
            .await;
        let a_after_warm = a_hits.load(Ordering::SeqCst);
        let r_warm_https = resolver
            .resolve_for(
                &exchange,
                &make_query("warm-https.example.", RecordType::HTTPS),
                Some(client),
            )
            .await;
        assert_eq!(a_hits.load(Ordering::SeqCst), a_after_warm);
        let RData::HTTPS(warm_https) = &r_warm_https.answers[0].data else {
            panic!("expected HTTPS record");
        };
        assert!(
            warm_https
                .0
                .svc_params
                .iter()
                .all(|(k, _)| *k != SvcParamKey::Ipv6Hint),
            "warm HTTPS reply for VPN CIDR domain must have ipv6hint stripped"
        );

        // 4. Local rewrite and blocked domain MUST bypass internal A probe completely!
        let a_before_bypass = a_hits.load(Ordering::SeqCst);
        let r_rw = resolver
            .resolve_for(
                &exchange,
                &make_query("rewritten-vpn.example.", RecordType::AAAA),
                Some(client),
            )
            .await;
        assert_eq!(
            r_rw.answers[0].data,
            RData::AAAA(AAAA("fd00::1234".parse().unwrap()))
        );
        let r_blk = resolver
            .resolve_for(
                &exchange,
                &make_query("blocked-vpn.example.", RecordType::AAAA),
                Some(client),
            )
            .await;
        assert_eq!(r_blk.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(a_hits.load(Ordering::SeqCst), a_before_bypass);

        // 5. via_vpn=true, fallback_direct=false, socks=None during AAAA-first -> ZERO WAN leak!
        let strict_vpn_settings = Settings {
            protocol: "plain".into(),
            primary: upstream_addr.to_string(),
            secondary: String::new(),
            cache: false,
            adblock: false,
            via_vpn: true,
            fallback_direct: false,
            ipv6_guard: Ipv6GuardMode::VpnOnly,
            ..Settings::fallback()
        }
        .validate()
        .unwrap();
        let strict_resolver = Resolver::new(
            strict_vpn_settings,
            Arc::default(),
            None,
            Arc::new(Mutex::new(DnsQueryLog::default())),
            Arc::clone(&live_policy),
            Arc::default(),
        );
        let a_before_strict = a_hits.load(Ordering::SeqCst);
        let aaaa_before_strict = aaaa_hits.load(Ordering::SeqCst);
        let r_strict = strict_resolver
            .resolve_for_with_vpn(
                &exchange,
                &make_query("no-leak.example.", RecordType::AAAA),
                Some(client),
                None,
                None,
            )
            .await;
        assert_eq!(r_strict.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(a_hits.load(Ordering::SeqCst), a_before_strict);
        assert_eq!(aaaa_hits.load(Ordering::SeqCst), aaaa_before_strict);

        // 6. ttl == 0 A answer removes stale prior verdict from ipv4_vpn_cache!
        resolver.ipv4_vpn_cache.lock().unwrap().insert(
            1,
            "zero-ttl.example",
            client_ipv4_bucket(Some(client)),
            true,
            Duration::from_secs(60),
            Instant::now(),
        );
        let _ = resolver
            .resolve_for(
                &exchange,
                &make_query("zero-ttl.example.", RecordType::A),
                Some(client),
            )
            .await;
        assert_eq!(
            resolver.ipv4_vpn_cache.lock().unwrap().get(
                1,
                "zero-ttl.example",
                client_ipv4_bucket(Some(client)),
                Instant::now(),
            ),
            None,
            "TTL=0 A answer must remove prior cached CIDR verdict"
        );
        assert!(https_hits.load(Ordering::SeqCst) >= 2);

        upstream.abort();
    }
}
