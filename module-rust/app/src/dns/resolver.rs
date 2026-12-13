use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, ensure};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType, rdata::opt::EdnsCode},
};
use ipnet::IpNet;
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

use super::settings::{Blocklist, Settings, canonical_name};

const WIRE_LIMIT: usize = u16::MAX as usize;
const CACHE_LIMIT: usize = 1024;
const CACHE_BYTES: usize = 512 << 10;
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

pub(super) struct Exchange {
    pub http: reqwest::Client,
    tls: TlsConnector,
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

impl Exchange {
    pub fn new() -> Result<Self> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(2)
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            .build()?;
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_protocol_versions(&[&version::TLS13, &version::TLS12])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            http,
            tls: TlsConnector::from(Arc::new(tls)),
        })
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
                let connection = TcpStream::connect((host.as_str(), port)).await?;
                let mut secured = self
                    .tls
                    .connect(ServerName::try_from(host)?, connection)
                    .await?;
                stream_exchange(&mut secured, &wire).await?
            }
            "doh" => {
                let mut response = self
                    .http
                    .post(endpoint)
                    .header(reqwest::header::ACCEPT, DNS_MEDIA_TYPE)
                    .header(reqwest::header::CONTENT_TYPE, DNS_MEDIA_TYPE)
                    .body(wire)
                    .send()
                    .await?;
                let content = response
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.split(';').next())
                    .is_some_and(|value| value.trim().eq_ignore_ascii_case(DNS_MEDIA_TYPE));
                ensure!(
                    response.status() == reqwest::StatusCode::OK && content,
                    "сервер DoH не вернул DNS-сообщение"
                );
                ensure!(
                    response
                        .content_length()
                        .is_none_or(|size| size <= WIRE_LIMIT as u64),
                    "некорректный размер сообщения DoH"
                );
                let mut wire = Vec::new();
                while let Some(chunk) = response.chunk().await? {
                    ensure!(
                        chunk.len() <= WIRE_LIMIT - wire.len(),
                        "некорректный размер сообщения DoH"
                    );
                    wire.extend_from_slice(&chunk);
                }
                Message::from_vec(&wire)?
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
}

impl Default for HealthTracker {
    fn default() -> Self {
        Self {
            active: ActiveUpstream::None,
            primary: EndpointHealth::default(),
            secondary: EndpointHealth::default(),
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
) -> HealthTracker {
    let mut tracker = HealthTracker::default();
    let Ok(question) = test_query() else {
        return tracker;
    };
    let now = Instant::now();
    match probe_single_upstream(exchange, &settings.protocol, &settings.primary, &question).await {
        Ok(ms) => {
            tracker.primary.record_success(ms);
            tracker.active = ActiveUpstream::Primary;
            return tracker;
        }
        Err(err) => {
            tracker.primary.record_failure(now, err);
        }
    }
    if !settings.secondary.is_empty() {
        match probe_single_upstream(exchange, &settings.protocol, &settings.secondary, &question)
            .await
        {
            Ok(ms) => {
                tracker.secondary.record_success(ms);
                tracker.active = ActiveUpstream::Fallback;
                return tracker;
            }
            Err(err) => {
                tracker.secondary.record_failure(now, err);
            }
        }
    }
    tracker.active = ActiveUpstream::None;
    tracker
}

pub struct Resolver {
    pub settings: Settings,
    pub blocklist: Arc<Blocklist>,
    pub native: Option<SocketAddr>,
    cache: Mutex<Cache>,
    health: Mutex<HealthTracker>,
}

impl Resolver {
    pub fn new(settings: Settings, blocklist: Arc<Blocklist>, native: Option<SocketAddr>) -> Self {
        Self {
            settings,
            blocklist,
            native,
            cache: Mutex::new(Cache::default()),
            health: Mutex::new(HealthTracker::default()),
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
        ResolverStatus {
            active: health.active.as_str(),
            primary_ok: primary_status.ok,
            secondary_ok: secondary_status.as_ref().is_some_and(|s| s.ok),
            primary_status,
            secondary_status,
        }
    }

    fn excluded(&self, name: &str) -> bool {
        suffix_match(name, |suffix| {
            self.settings.exceptions.iter().any(|entry| entry == suffix)
        })
    }

    pub fn blocked(&self, name: &str) -> bool {
        self.settings.adblock
            && !self.excluded(name)
            && suffix_match(name, |suffix| self.blocklist.contains(suffix))
    }

    pub fn sample_blocked(&self) -> bool {
        if !self.settings.adblock || self.blocklist.is_empty() {
            return false;
        }
        SAMPLE_AD_DOMAINS.iter().any(|domain| self.blocked(domain))
            || self.blocklist.iter().any(|domain| self.blocked(domain))
    }

    pub async fn resolve(&self, exchange: &Exchange, request: &Message) -> Message {
        let [question] = &request.queries[..] else {
            return error_reply(request, ResponseCode::Refused);
        };
        if request.metadata.message_type != MessageType::Query
            || request.metadata.op_code != OpCode::Query
            || question.query_class() != DNSClass::IN
            || request.signature.is_some()
        {
            return error_reply(request, ResponseCode::Refused);
        }
        let name = canonical_name(&question.name().to_ascii());
        if let Some(native) = self.native.filter(|_| native_name(&name)) {
            // Do not expose DHCP hostnames or reverse records to public resolvers.
            return timeout(Duration::from_secs(2), plain(native, request))
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_else(|| error_reply(request, ResponseCode::ServFail));
        }
        if self.blocked(&name) {
            return error_reply(request, ResponseCode::NXDomain);
        }
        let has_ecs = request.edns.as_ref().is_some_and(|edns| {
            edns.options()
                .as_ref()
                .iter()
                .any(|(code, _)| *code == EdnsCode::Subnet)
        });
        let use_cache = self.settings.cache && request.metadata.recursion_desired && !has_ecs;
        let key = CacheKey {
            name,
            kind: question.query_type(),
            dnssec: request
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok),
            checking: request.metadata.checking_disabled,
        };
        if use_cache
            && let Some(answer) =
                self.cache
                    .lock()
                    .expect("DNS cache")
                    .get(&key, request, Instant::now())
        {
            return answer;
        }

        let has_secondary = !self.settings.secondary.is_empty();
        let now = Instant::now();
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
            let started = Instant::now();
            let result = timeout(
                UPSTREAM_TIMEOUT,
                exchange.send(&self.settings.protocol, endpoint, request),
            )
            .await;
            let answer = match result {
                Ok(Ok(answer))
                    if !matches!(
                        answer.metadata.response_code,
                        ResponseCode::ServFail | ResponseCode::Refused
                    ) =>
                {
                    let latency = started.elapsed().as_millis() as u64;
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
                matches!(&record.data, RData::CNAME(name) if self.blocked(&canonical_name(&name.0.to_ascii())))
            }) {
                return error_reply(request, ResponseCode::NXDomain);
            }
            if use_cache {
                self.cache
                    .lock()
                    .expect("DNS cache")
                    .insert(key, &answer, Instant::now());
            }
            return answer;
        }
        self.health.lock().expect("DNS health").active = ActiveUpstream::None;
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
        let result = timeout(Duration::from_secs(2), plain(address, &request))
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
        let resolver = Resolver::new(settings, Arc::default(), None);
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
        let resolver = Resolver::new(settings, Arc::default(), None);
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
}
