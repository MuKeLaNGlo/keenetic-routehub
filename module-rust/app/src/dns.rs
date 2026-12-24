mod resolver;
mod settings;

use std::{
    borrow::Cow,
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use hickory_proto::op::{Message, ResponseCode};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream, UdpSocket},
    process::Command,
    sync::{Mutex, Semaphore},
    task::{JoinHandle, JoinSet, spawn_blocking},
    time::timeout,
};
use url::Url;

pub use self::resolver::{DnsLogEntry, DnsLogSnapshot, DnsQueryLog, LivePolicy};
pub use self::settings::{Ipv6GuardMode, SETTINGS_LIMIT, Settings};
use self::{
    resolver::{
        Exchange, Resolver, ResolverStatus, ReverseIpCache, error_reply, has_answer,
        parse_plain_target, plain, probe_upstream_health, read_frame, test_query, udp_wire,
        write_frame,
    },
    settings::{BLOCKLIST_LIMIT, Blocklist, asset, parse_direct_upstream},
};
use crate::{
    config::ExtraLanSegment,
    geo_cache::sanitize_http_validator,
    upstream_http::{ClientOptions, send_with_fallback},
    vpn_health::{Health, SocksFallback},
};

pub const PROBE_LIMIT: usize = 3072;
const UPSTREAM_LISTS: [&str; 2] = [
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/",
    "https://hagezi-mirror.dnsbunker.org/wildcard/",
];
const BLOCKLIST_REFRESH_SECS: i64 = 86_400;
const BLOCKLIST_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(25);
const MAX_META_BYTES: u64 = 16 << 10;
const QUERY_LIMIT: usize = 32;
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const RECONCILE_INTERVAL: Duration = Duration::from_secs(20);
const BOOT_SETTING_ERROR: &str =
    "Сохранённые настройки DNS не загружены. Проверьте конфигурацию и список фильтрации.";
const BOOT_LIST_ERROR: &str =
    "Список HaGeZi отсутствует или повреждён. Запущено фоновое обновление.";
const LIST_ERROR: &str =
    "список HaGeZi не загружен. Проверьте доступ к источникам списка и повторите";
const LAN_UNAVAILABLE: &str = "перенаправление DNS для LAN недоступно в этом запуске RouteHub";
const LAN_STATUS_ERROR: &str = "Маршрут DNS для LAN недоступен. Проверьте интерфейс и firewall.";
const LAN_START_ERROR: &str =
    "Перенаправление DNS не запустилось. Keenetic использует штатный DNS.";
const LISTENER_ERROR: &str = "Сокет DNS занят или недоступен. Проверьте адрес резолвера.";

fn is_false(flag: &bool) -> bool {
    !flag
}

fn is_zero_u64(val: &u64) -> bool {
    *val == 0
}

fn format_extra_segments_env(segments: &[ExtraLanSegment]) -> String {
    segments
        .iter()
        .filter(|s| s.enabled)
        .map(|s| format!("{}:{}:{}", s.iface, s.cidr, s.router_ip))
        .collect::<Vec<_>>()
        .join(";")
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct BlocklistMeta {
    #[serde(skip_serializing_if = "Option::is_none")]
    source_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_modified: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_checked_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_error: Option<String>,
}

#[derive(Clone, Debug, Default)]
struct BlocklistRuntime {
    list_id: String,
    updated_at: Option<DateTime<Utc>>,
    last_checked_at: Option<DateTime<Utc>>,
    size_bytes: Option<u64>,
    last_error: Option<String>,
    consecutive_failures: u32,
    last_attempt_at: Option<DateTime<Utc>>,
}

impl BlocklistRuntime {
    fn from_disk(dns_path: &Path, settings: &Settings) -> Self {
        if !settings.adblock {
            return Self::default();
        }
        let list_id = settings.lists[0].clone();
        let txt_path = blocklist_txt_path(dns_path, &list_id);
        let meta = read_blocklist_meta(dns_path, &list_id);
        let file_meta = fs::symlink_metadata(&txt_path).ok().filter(|m| m.is_file());
        let size_bytes = file_meta.as_ref().map(|m| m.len());
        let file_mtime = file_meta
            .and_then(|m| m.modified().ok())
            .map(DateTime::<Utc>::from);
        let updated_at = meta.updated_at.or(file_mtime);
        let last_checked_at = meta.last_checked_at.or(updated_at);
        Self {
            list_id,
            updated_at,
            last_checked_at,
            size_bytes,
            last_error: meta.last_error,
            consecutive_failures: 0,
            last_attempt_at: None,
        }
    }

    fn backoff_delta(&self) -> chrono::TimeDelta {
        match self.consecutive_failures {
            0 | 1 => chrono::TimeDelta::minutes(30),
            2 => chrono::TimeDelta::hours(2),
            _ => chrono::TimeDelta::hours(6),
        }
    }

    fn next_refresh_at(&self) -> Option<DateTime<Utc>> {
        if self.list_id.is_empty() {
            return None;
        }
        if self.consecutive_failures > 0
            && let Some(attempt) = self.last_attempt_at
        {
            return Some(attempt + self.backoff_delta());
        }
        let base = match (self.updated_at, self.last_checked_at) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        base.map(|at| at + chrono::TimeDelta::seconds(BLOCKLIST_REFRESH_SECS))
    }

    fn is_due(&self, now: DateTime<Utc>, list_empty: bool) -> bool {
        if self.consecutive_failures > 0
            && let Some(attempt) = self.last_attempt_at
        {
            return now >= attempt + self.backoff_delta();
        }
        if list_empty {
            return true;
        }
        self.next_refresh_at().is_none_or(|due| now >= due)
    }
}

fn blocklist_txt_path(dns_path: &Path, id: &str) -> PathBuf {
    dns_path.with_file_name(format!("dns-hagezi-{id}.txt"))
}

fn blocklist_meta_path(dns_path: &Path, id: &str) -> PathBuf {
    dns_path.with_file_name(format!("dns-hagezi-{id}.meta.json"))
}

fn read_blocklist_meta(dns_path: &Path, id: &str) -> BlocklistMeta {
    let path = blocklist_meta_path(dns_path, id);
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return BlocklistMeta::default();
    };
    let Ok(meta) = file.metadata() else {
        return BlocklistMeta::default();
    };
    if !meta.is_file() || meta.len() > MAX_META_BYTES {
        return BlocklistMeta::default();
    }
    let Ok(mut parsed) = serde_json::from_reader::<_, BlocklistMeta>(file.take(MAX_META_BYTES + 1))
    else {
        return BlocklistMeta::default();
    };
    parsed.etag = parsed.etag.as_deref().and_then(sanitize_http_validator);
    parsed.last_modified = parsed
        .last_modified
        .as_deref()
        .and_then(sanitize_http_validator);
    parsed
}

fn write_blocklist_meta(dns_path: &Path, id: &str, meta: &BlocklistMeta) -> Result<()> {
    let path = blocklist_meta_path(dns_path, id);
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut bytes = serde_json::to_vec_pretty(meta)?;
    bytes.push(b'\n');
    let mut pending = tempfile::Builder::new()
        .prefix(".dns-hagezi-meta-")
        .tempfile_in(dir)?;
    pending.as_file_mut().write_all(&bytes)?;
    pending.as_file().sync_all()?;
    pending
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    pending
        .persist(&path)
        .map_err(|err| err.error)
        .context("не удалось сохранить метаданные списка HaGeZi")?;
    Ok(())
}

async fn write_blocklist_meta_async(dns_path: PathBuf, id: String, meta: BlocklistMeta) {
    let _ = spawn_blocking(move || write_blocklist_meta(&dns_path, &id, &meta)).await;
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Overview {
    #[serde(flatten)]
    settings: Settings,
    enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    listen: Option<SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lan_listen: Option<SocketAddr>,
    lan_available: bool,
    lan_active: bool,
    blocklist_entries: usize,
    sample_blocked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    blocklist_updated_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    blocklist_next_refresh_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    blocklist_size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    blocklist_error: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    blocklist_refreshing: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
    #[serde(skip_serializing_if = "Ipv6GuardMode::is_off")]
    ipv6_guard_mode: Ipv6GuardMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipv6_dns_mode: Option<String>,
    #[serde(skip_serializing_if = "is_zero_u64")]
    vpn_fallback_count: u64,
    #[serde(flatten)]
    status: ResolverStatus,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProbeInput {
    pub protocol: String,
    pub primary: String,
    pub secondary: String,
    #[serde(rename = "directUpstream", default)]
    pub direct_upstream: String,
    #[serde(rename = "viaVpn", default)]
    pub via_vpn: bool,
    #[serde(rename = "fallbackDirect", default)]
    pub fallback_direct: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Probe {
    role: &'static str,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    latency_ms: Option<u64>,
    message: Cow<'static, str>,
}

#[derive(Debug)]
pub struct DnsError {
    pub status: u16,
    pub message: String,
}

impl DnsError {
    fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

pub struct LanDns {
    helper: PathBuf,
    listen: SocketAddr,
    source: IpNet,
    interface: String,
}

impl LanDns {
    pub fn new(
        helper_dir: &Path,
        interface: &str,
        source: IpNet,
        panel_ip: Ipv4Addr,
        listen_port: u16,
        allowed: IpNet,
    ) -> Option<Self> {
        let helper = helper_dir.join("routehub-dns");
        let meta = helper.metadata().ok()?;
        if !meta.is_file()
            || meta.permissions().mode() & 0o100 == 0
            || !crate::config::interface_name(interface)
            || !panel_ip.is_private()
            || !source.contains(&IpAddr::V4(panel_ip))
            || !allowed.contains(&source.addr())
            || source.prefix_len() < allowed.prefix_len()
            || matches!(listen_port, 0 | 53)
        {
            return None;
        }
        Some(Self {
            helper,
            listen: SocketAddr::from((panel_ip, listen_port)),
            source,
            interface: interface.into(),
        })
    }

    fn native(&self) -> SocketAddr {
        SocketAddr::new(self.listen.ip(), 53)
    }

    async fn apply(
        &self,
        enabled: bool,
        ipv6_guard: Ipv6GuardMode,
        extra_segments: &[ExtraLanSegment],
    ) -> Result<()> {
        let mut command = Command::new(&self.helper);
        command
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let extra_env = format_extra_segments_env(extra_segments);
        command.env("ROUTEHUB_DNS_EXTRA_SEGMENTS", &extra_env);
        if enabled {
            command
                .arg("start")
                .arg(&self.interface)
                .arg(self.source.to_string())
                .arg(self.listen.ip().to_string())
                .arg(self.listen.port().to_string())
                .arg(std::process::id().to_string());
            if !ipv6_guard.is_off() {
                command.arg(ipv6_guard.as_str());
            }
        } else {
            command.arg("stop");
        }
        let output = timeout(Duration::from_secs(5), command.output()).await??;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = stderr.trim();
            if detail.is_empty() {
                bail!("DNS helper returned {}", output.status);
            }
            eprintln!("routehub-dns failed ({}): {detail}", output.status);
            bail!("DNS helper returned {}: {detail}", output.status);
        }
        Ok(())
    }

    async fn ipv6_probe(&self) -> String {
        let mut command = Command::new(&self.helper);
        command
            .kill_on_drop(true)
            .arg("ipv6-probe")
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        match timeout(Duration::from_secs(2), command.output()).await {
            Ok(Ok(output)) if output.status.success() => {
                match String::from_utf8_lossy(&output.stdout).trim() {
                    "nat6" => "nat6".into(),
                    "reject6" => "reject6".into(),
                    _ => "unavailable".into(),
                }
            }
            _ => "unavailable".into(),
        }
    }

    async fn active(&self) -> bool {
        let mut command = Command::new(&self.helper);
        command
            .kill_on_drop(true)
            .arg("status")
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        timeout(Duration::from_secs(2), command.output())
            .await
            .is_ok_and(|result| {
                result.is_ok_and(|output| {
                    output.status.success() && output.stdout.trim_ascii() == b"active"
                })
            })
    }
}

struct Core {
    resolver: RwLock<Arc<Resolver>>,
    exchange: Exchange,
    query_log: Arc<std::sync::Mutex<DnsQueryLog>>,
    live_policy: Arc<RwLock<Option<LivePolicy>>>,
    reverse_ip_cache: Arc<std::sync::Mutex<ReverseIpCache>>,
    health: Option<Arc<Health>>,
    vpn_fallback_count: AtomicU64,
}

impl Core {
    fn resolver(&self) -> Arc<Resolver> {
        Arc::clone(&self.resolver.read().expect("DNS resolver"))
    }

    async fn resolve(&self, query: &Message, client: Option<IpAddr>) -> Message {
        let resolver = self.resolver();
        let started = Instant::now();
        let socks = self.health.as_ref().and_then(|h| h.socks_fallback());
        match timeout(
            QUERY_TIMEOUT,
            resolver.resolve_for_with_vpn(
                &self.exchange,
                query,
                client,
                socks.as_ref(),
                Some(&self.vpn_fallback_count),
            ),
        )
        .await
        {
            Ok(reply) => reply,
            Err(_) => {
                resolver.record_external_error(query, client, started);
                error_reply(query, ResponseCode::ServFail)
            }
        }
    }
}

struct RefreshGuard(Arc<AtomicBool>);

impl RefreshGuard {
    fn new(flag: Arc<AtomicBool>) -> Self {
        flag.store(true, Ordering::Release);
        Self(flag)
    }
}

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct BoundExtraListener {
    addr: SocketAddr,
    allowed: Arc<RwLock<Vec<IpNet>>>,
    handles: Vec<JoinHandle<()>>,
}

pub struct DnsControl {
    path: PathBuf,
    core: Arc<Core>,
    listen: Option<SocketAddr>,
    listener_error: bool,
    primary_allowed: IpNet,
    allowed_subnets: Arc<RwLock<Vec<IpNet>>>,
    extra_segments: Arc<RwLock<Vec<ExtraLanSegment>>>,
    extra_listeners: Mutex<Vec<BoundExtraListener>>,
    lan: Option<Arc<LanDns>>,
    lan_active: Arc<AtomicBool>,
    lan_start_failed: Arc<AtomicBool>,
    boot_error: Arc<RwLock<Option<&'static str>>>,
    updates: Arc<Mutex<()>>,
    blocklist_refresh_lock: Arc<Mutex<()>>,
    blocklist_refreshing: Arc<AtomicBool>,
    blocklist_runtime: Arc<RwLock<BlocklistRuntime>>,
    health: Option<Arc<Health>>,
    ipv6_dns_mode: RwLock<Option<String>>,
    probes: Semaphore,
    listeners: Vec<JoinHandle<()>>,
}

impl DnsControl {
    pub async fn start(
        data_dir: PathBuf,
        listen: Option<SocketAddr>,
        allowed: IpNet,
        lan: Option<LanDns>,
        health: Option<Arc<Health>>,
        handoff_lan_active: bool,
        extra_segments: Vec<ExtraLanSegment>,
    ) -> Result<Self> {
        let path = data_dir.join("dns.json");
        let (settings, blocklist, boot_error, missing_list, bl_runtime) = spawn_blocking({
            let path = path.clone();
            move || {
                let (settings, blocklist, boot_error, missing_list) = bootstrap(&path);
                let bl_runtime = BlocklistRuntime::from_disk(&path, &settings);
                (settings, blocklist, boot_error, missing_list, bl_runtime)
            }
        })
        .await?;
        let enable_lan = settings.lan;
        let initial_ipv6_guard = settings.ipv6_guard;
        let query_log = Arc::new(std::sync::Mutex::new(DnsQueryLog::default()));
        let live_policy = Arc::new(RwLock::new(None));
        let reverse_ip_cache = Arc::new(std::sync::Mutex::new(ReverseIpCache::default()));
        let core = Arc::new(Core {
            resolver: RwLock::new(Arc::new(Resolver::new(
                settings,
                blocklist,
                None,
                Arc::clone(&query_log),
                Arc::clone(&live_policy),
                Arc::clone(&reverse_ip_cache),
            ))),
            exchange: Exchange::new()?,
            query_log,
            live_policy,
            reverse_ip_cache,
            health: health.clone(),
            vpn_fallback_count: AtomicU64::new(0),
        });
        let mut initial_allowed = vec![allowed];
        for seg in extra_segments.iter().filter(|s| s.enabled) {
            if let Ok(net) = seg.cidr.parse::<IpNet>() {
                initial_allowed.push(net);
            }
        }
        let mut control = Self {
            path,
            core,
            listen,
            listener_error: false,
            primary_allowed: allowed,
            allowed_subnets: Arc::new(RwLock::new(initial_allowed)),
            extra_segments: Arc::new(RwLock::new(extra_segments.clone())),
            extra_listeners: Mutex::new(Vec::new()),
            lan: None,
            lan_active: Arc::new(AtomicBool::new(false)),
            lan_start_failed: Arc::new(AtomicBool::new(false)),
            boot_error: Arc::new(RwLock::new(boot_error)),
            updates: Arc::new(Mutex::new(())),
            blocklist_refresh_lock: Arc::new(Mutex::new(())),
            blocklist_refreshing: Arc::new(AtomicBool::new(false)),
            blocklist_runtime: Arc::new(RwLock::new(bl_runtime)),
            health,
            ipv6_dns_mode: RwLock::new(None),
            probes: Semaphore::new(2),
            listeners: Vec::new(),
        };
        if let Some(listen) = listen {
            match control
                .bind(listen, Arc::clone(&control.allowed_subnets))
                .await
            {
                Ok(actual) => control.listen = Some(actual),
                Err(_) => control.listener_error = true,
            }
        }
        if let Some(lan) = lan {
            let lan_allowed = Arc::new(RwLock::new(vec![lan.source]));
            if control.listen.is_some()
                && !control.listener_error
                && (control.listen == Some(lan.listen)
                    || control.bind(lan.listen, lan_allowed).await.is_ok())
            {
                let previous = control.core.resolver();
                *control.core.resolver.write().expect("DNS resolver") = Arc::new(Resolver::new(
                    previous.settings.clone(),
                    Arc::clone(&previous.blocklist),
                    Some(lan.native()),
                    Arc::clone(&control.core.query_log),
                    Arc::clone(&control.core.live_policy),
                    Arc::clone(&control.core.reverse_ip_cache),
                ));
                control.lan = Some(Arc::new(lan));
                let _ = control.rebind_extra_listeners(&extra_segments).await;
                control.refresh_ipv6_probe().await;
                if enable_lan {
                    let fast_handoff = handoff_lan_active
                        && control.lan.as_ref().is_some_and(|l| l.helper.is_file());
                    if fast_handoff && control.lan.as_ref().unwrap().active().await {
                        // SIGUSR2 handoff: adopt live LAN DNS redirect immediately so
                        // `routehub-dns watch` sees the new PID without waiting on upstream probes.
                        if control.apply_lan(true, initial_ipv6_guard).await.is_err() {
                            control.lan_start_failed.store(true, Ordering::Release);
                        }
                    } else {
                        let socks = control.health.as_ref().and_then(|h| h.socks_fallback());
                        let health = probe_upstream_health(
                            &control.core.exchange,
                            &previous.settings,
                            socks.as_ref(),
                        )
                        .await;
                        let upstream_ok = health.any_ok();
                        control.core.resolver().seed_health(health);
                        if !upstream_ok
                            || control.apply_lan(true, initial_ipv6_guard).await.is_err()
                        {
                            control.lan_start_failed.store(true, Ordering::Release);
                        }
                    }
                } else {
                    let _ = control.apply_lan(false, Ipv6GuardMode::Off).await;
                }
            } else {
                let _ = lan.apply(false, Ipv6GuardMode::Off, &[]).await;
            }
        }
        if missing_list {
            control.spawn_blocklist_refresh_if_idle(false);
        }
        control.listeners.push(tokio::spawn(reconcile_loop(
            control.path.clone(),
            Arc::clone(&control.core),
            control.lan.clone(),
            Arc::clone(&control.extra_segments),
            Arc::clone(&control.lan_active),
            Arc::clone(&control.lan_start_failed),
            Arc::clone(&control.boot_error),
            Arc::clone(&control.updates),
            Arc::clone(&control.blocklist_refresh_lock),
            Arc::clone(&control.blocklist_refreshing),
            Arc::clone(&control.blocklist_runtime),
            control.health.clone(),
        )));
        Ok(control)
    }

    fn spawn_blocklist_refresh_if_idle(&self, force: bool) {
        let Ok(guard) = self.blocklist_refresh_lock.clone().try_lock_owned() else {
            return;
        };
        let path = self.path.clone();
        let core = Arc::clone(&self.core);
        let boot_error = Arc::clone(&self.boot_error);
        let updates = Arc::clone(&self.updates);
        let refreshing = Arc::clone(&self.blocklist_refreshing);
        let runtime = Arc::clone(&self.blocklist_runtime);
        let health = self.health.clone();
        tokio::spawn(async move {
            let _lock = guard;
            let _ = refresh_blocklist_task(
                path,
                core,
                boot_error,
                updates,
                refreshing,
                runtime,
                health.as_ref().and_then(|h| h.socks_fallback()),
                force,
            )
            .await;
        });
    }

    async fn bind(
        &mut self,
        listen: SocketAddr,
        allowed: Arc<RwLock<Vec<IpNet>>>,
    ) -> Result<SocketAddr> {
        ensure!(
            matches!(listen.ip(), IpAddr::V4(ip) if ip.is_loopback() || ip.is_private()),
            "DNS должен слушать IPv4 LAN или loopback"
        );
        let tcp = TcpListener::bind(listen).await?;
        let actual = tcp.local_addr()?;
        let udp = UdpSocket::bind(actual).await?;
        let permits = Arc::new(Semaphore::new(QUERY_LIMIT));
        self.listeners.push(tokio::spawn(serve_udp(
            udp,
            Arc::clone(&allowed),
            Arc::clone(&self.core),
            Arc::clone(&permits),
        )));
        self.listeners.push(tokio::spawn(serve_tcp(
            tcp,
            allowed,
            Arc::clone(&self.core),
            permits,
        )));
        Ok(actual)
    }

    async fn rebind_extra_listeners(&self, segments: &[ExtraLanSegment]) -> Result<()> {
        let Some(port) = self.lan.as_ref().map(|l| l.listen.port()) else {
            return Ok(());
        };
        let mut desired: Vec<(SocketAddr, IpNet)> = Vec::new();
        for seg in segments.iter().filter(|s| s.enabled) {
            let ip = seg.router_ip.parse::<Ipv4Addr>().with_context(|| {
                format!(
                    "некорректный routerIp {:?} сегмента {}",
                    seg.router_ip, seg.iface
                )
            })?;
            let net = seg.cidr.parse::<IpNet>().with_context(|| {
                format!("некорректная подсеть {:?} сегмента {}", seg.cidr, seg.iface)
            })?;
            desired.push((SocketAddr::from((ip, port)), net));
        }

        let mut existing = self.extra_listeners.lock().await;
        let mut newly_bound: Vec<(SocketAddr, TcpListener, UdpSocket, IpNet)> = Vec::new();
        for &(addr, net) in &desired {
            if existing.iter().any(|entry| entry.addr == addr) {
                continue;
            }
            let tcp = TcpListener::bind(addr)
                .await
                .with_context(|| format!("не удалось открыть TCP DNS на {addr}"))?;
            let actual = tcp
                .local_addr()
                .with_context(|| format!("не удалось получить адрес TCP DNS {addr}"))?;
            let udp = UdpSocket::bind(actual)
                .await
                .with_context(|| format!("не удалось открыть UDP DNS на {actual}"))?;
            newly_bound.push((addr, tcp, udp, net));
        }

        // All new binds succeeded; remove obsolete listeners and await handle shutdown.
        let mut removed = Vec::new();
        let mut kept = Vec::with_capacity(existing.len());
        for entry in existing.drain(..) {
            if let Some(&(_, net)) = desired.iter().find(|&&(addr, _)| addr == entry.addr) {
                *entry
                    .allowed
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = vec![net];
                kept.push(entry);
            } else {
                removed.push(entry);
            }
        }
        for entry in removed {
            for h in entry.handles {
                h.abort();
                let _ = h.await;
            }
        }
        *existing = kept;

        for (addr, tcp, udp, net) in newly_bound {
            let allowed = Arc::new(RwLock::new(vec![net]));
            let permits = Arc::new(Semaphore::new(QUERY_LIMIT));
            let handles = vec![
                tokio::spawn(serve_udp(
                    udp,
                    Arc::clone(&allowed),
                    Arc::clone(&self.core),
                    Arc::clone(&permits),
                )),
                tokio::spawn(serve_tcp(
                    tcp,
                    Arc::clone(&allowed),
                    Arc::clone(&self.core),
                    permits,
                )),
            ];
            existing.push(BoundExtraListener {
                addr,
                allowed,
                handles,
            });
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn attach_test_lan_port(&mut self, port: u16, helper: &Path) {
        self.lan = Some(Arc::new(LanDns {
            helper: helper.to_path_buf(),
            listen: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            source: "127.0.0.0/8".parse().unwrap(),
            interface: "br0".into(),
        }));
    }

    pub async fn sync_extra_segments(&self, segments: &[ExtraLanSegment]) -> Result<(), DnsError> {
        let _guard = self.updates.lock().await;
        let prev_allowed = self
            .allowed_subnets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let prev_segments = self
            .extra_segments
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();

        self.rebind_extra_listeners(segments).await.map_err(|err| {
            DnsError::new(
                422,
                format!("не удалось открыть DNS для дополнительных сегментов: {err}"),
            )
        })?;

        let mut next_allowed = vec![self.primary_allowed];
        for seg in segments.iter().filter(|s| s.enabled) {
            if let Ok(net) = seg.cidr.parse::<IpNet>() {
                next_allowed.push(net);
            }
        }
        *self
            .allowed_subnets
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next_allowed;
        *self
            .extra_segments
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = segments.to_vec();

        if self.lan_active.load(Ordering::Acquire) {
            let guard = self.core.resolver().settings.ipv6_guard;
            if let Err(err) = self.apply_lan(true, guard).await {
                *self
                    .allowed_subnets
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = prev_allowed;
                *self
                    .extra_segments
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = prev_segments.clone();
                let _ = self.rebind_extra_listeners(&prev_segments).await;
                let _ = self.apply_lan(true, guard).await;
                return Err(err);
            }
        }
        Ok(())
    }

    async fn refresh_ipv6_probe(&self) {
        let mode = match &self.lan {
            Some(lan) => Some(lan.ipv6_probe().await),
            None => None,
        };
        *self
            .ipv6_dns_mode
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = mode;
    }

    pub fn update_policy(&self, policy: Arc<routehub_policy::Plan>) {
        let mut guard = self
            .core
            .live_policy
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let policy_gen = guard
            .as_ref()
            .map_or(1, |entry| entry.policy_gen.wrapping_add(1));
        *guard = Some(LivePolicy { policy_gen, policy });
    }

    pub fn current_settings(&self) -> Settings {
        self.core.resolver().settings.clone()
    }

    pub fn trigger_blocklist_refresh(&self) {
        self.spawn_blocklist_refresh_if_idle(true);
    }

    /// Restore DNS settings from an encrypted backup without hard-failing when
    /// a HaGeZi blocklist file is not yet downloaded locally (triggers background fetch).
    pub async fn restore_settings(&self, settings: Settings) -> Result<(), DnsError> {
        let mut next = settings
            .validate()
            .map_err(|error| DnsError::new(400, error.to_string()))?;
        self.check_not_self_listener(&next)?;
        let _guard = self.updates.lock().await;
        let current = self.core.resolver();
        let was_lan = self.lan_active.load(Ordering::Acquire);
        if next.lan && self.lan.is_none() {
            next.lan = false;
        }
        let mut missing_list = false;
        let (blocklist, next_bl_runtime) = if !next.adblock {
            (Arc::default(), BlocklistRuntime::default())
        } else {
            let list_id = next.lists[0].clone();
            let txt_path = blocklist_txt_path(&self.path, &list_id);
            match read_list(txt_path).await {
                Ok(list) => (list, BlocklistRuntime::from_disk(&self.path, &next)),
                Err(_) => {
                    missing_list = true;
                    (
                        Arc::default(),
                        BlocklistRuntime {
                            list_id,
                            ..BlocklistRuntime::default()
                        },
                    )
                }
            }
        };

        let mut pending = tempfile::Builder::new()
            .prefix(".dns-plan-")
            .tempfile_in(self.path.parent().unwrap_or(Path::new(".")))
            .map_err(|_| DnsError::new(422, "не удалось записать настройки DNS"))?;
        serde_json::to_writer(pending.as_file_mut(), &next)
            .map_err(|_| DnsError::new(422, "не удалось записать настройки DNS"))?;
        pending
            .as_file()
            .sync_all()
            .map_err(|_| DnsError::new(422, "не удалось записать настройки DNS"))?;

        if next.lan != was_lan || (next.lan && next.ipv6_guard != current.settings.ipv6_guard) {
            self.apply_lan(next.lan, next.ipv6_guard).await?;
        }
        if pending.persist(&self.path).is_err() {
            if next.lan != was_lan || next.ipv6_guard != current.settings.ipv6_guard {
                let _ = self.apply_lan(was_lan, current.settings.ipv6_guard).await;
            }
            return Err(DnsError::new(422, "не удалось применить настройки DNS"));
        }

        *self.blocklist_runtime.write().expect("DNS blocklist state") = next_bl_runtime;
        *self.boot_error.write().expect("DNS status") = missing_list.then_some(BOOT_LIST_ERROR);
        let resolver = Resolver::new(
            next,
            blocklist,
            current.native,
            Arc::clone(&self.core.query_log),
            Arc::clone(&self.core.live_policy),
            Arc::clone(&self.core.reverse_ip_cache),
        );
        resolver.copy_health_from(&current);
        *self.core.resolver.write().expect("DNS resolver") = Arc::new(resolver);
        drop(_guard);
        if missing_list {
            self.spawn_blocklist_refresh_if_idle(false);
        }
        Ok(())
    }

    pub fn active_blocklist_id(&self) -> Option<String> {
        let resolver = self.core.resolver();
        resolver
            .settings
            .adblock
            .then(|| resolver.settings.lists.first().cloned())
            .flatten()
    }

    pub fn query_log_snapshot(
        &self,
        only_blocked: bool,
        q: Option<&str>,
        client: Option<&str>,
        limit: usize,
    ) -> DnsLogSnapshot {
        self.core
            .query_log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot(only_blocked, q, client, limit)
    }

    pub fn clear_query_log(&self) {
        self.core
            .query_log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    pub fn lookup_ip(&self, client_ip: Option<IpAddr>, ip: IpAddr) -> Option<(String, bool)> {
        self.core
            .reverse_ip_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .lookup(client_ip, ip)
    }

    pub async fn snapshot(&self) -> Overview {
        let resolver = self.core.resolver();
        let requested = self.lan_active.load(Ordering::Acquire);
        let lan_active = if let Some(lan) = self.lan.as_ref().filter(|_| requested) {
            lan.active().await
        } else {
            false
        };
        let lan_start_failed = self.lan_start_failed.load(Ordering::Acquire);
        let error = if self.listener_error {
            Some(LISTENER_ERROR)
        } else if requested && !lan_active {
            Some(LAN_STATUS_ERROR)
        } else if lan_start_failed && resolver.settings.lan && self.lan.is_some() && !lan_active {
            Some(LAN_START_ERROR)
        } else {
            *self.boot_error.read().expect("DNS status")
        };
        let (
            blocklist_updated_at,
            blocklist_next_refresh_at,
            blocklist_size_bytes,
            blocklist_error,
            blocklist_refreshing,
        ) = if resolver.settings.adblock {
            let bl = self.blocklist_runtime.read().expect("DNS blocklist state");
            (
                bl.updated_at,
                bl.next_refresh_at(),
                bl.size_bytes,
                bl.last_error.clone(),
                self.blocklist_refreshing.load(Ordering::Acquire),
            )
        } else {
            (None, None, None, None, false)
        };
        let ipv6_guard_mode = resolver.settings.ipv6_guard;
        let ipv6_dns_mode = if ipv6_guard_mode.is_off() {
            None
        } else {
            let cached = self
                .ipv6_dns_mode
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            Some(cached.unwrap_or_else(|| "unavailable".into()))
        };
        Overview {
            settings: resolver.settings.clone(),
            enabled: self.listen.is_some() && !self.listener_error,
            listen: self.listen,
            lan_listen: self.lan.as_ref().map(|lan| lan.listen),
            lan_available: self.lan.is_some(),
            lan_active,
            blocklist_entries: resolver.blocklist.len(),
            sample_blocked: resolver.sample_blocked(),
            blocklist_updated_at,
            blocklist_next_refresh_at,
            blocklist_size_bytes,
            blocklist_error,
            blocklist_refreshing,
            error,
            ipv6_guard_mode,
            ipv6_dns_mode,
            vpn_fallback_count: self.core.vpn_fallback_count.load(Ordering::Relaxed),
            status: resolver.status(),
        }
    }

    pub async fn refresh_blocklist(&self) -> Result<Overview, DnsError> {
        let current = self.core.resolver();
        if !current.settings.adblock {
            return Err(DnsError::new(422, "Фильтрация рекламы HaGeZi выключена"));
        }
        let _refresh_guard = self
            .blocklist_refresh_lock
            .clone()
            .try_lock_owned()
            .map_err(|_| DnsError::new(429, "Обновление списка HaGeZi уже выполняется"))?;
        let fallback = self.health.as_ref().and_then(|h| h.socks_fallback());
        refresh_blocklist_task(
            self.path.clone(),
            Arc::clone(&self.core),
            Arc::clone(&self.boot_error),
            Arc::clone(&self.updates),
            Arc::clone(&self.blocklist_refreshing),
            Arc::clone(&self.blocklist_runtime),
            fallback,
            true,
        )
        .await
        .map_err(|err| DnsError::new(422, err.to_string()))?;
        Ok(self.snapshot().await)
    }

    async fn apply_lan(&self, enabled: bool, ipv6_guard: Ipv6GuardMode) -> Result<(), DnsError> {
        if let Some(lan) = &self.lan {
            let segments = self
                .extra_segments
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            lan.apply(enabled, ipv6_guard, &segments)
                .await
                .map_err(|error| {
                eprintln!("DNS LAN helper error: {error}");
                DnsError::new(
                    422,
                    if enabled {
                        format!(
                            "Keenetic не подтвердил перенаправление DNS, проверьте интерфейс и состояние firewall ({error})"
                        )
                    } else {
                        format!("не удалось отключить перенаправление DNS ({error})")
                    },
                )
            })?;
        } else if enabled {
            return Err(DnsError::new(422, LAN_UNAVAILABLE));
        }
        self.lan_active.store(enabled, Ordering::Release);
        if enabled {
            self.lan_start_failed.store(false, Ordering::Release);
        }
        self.refresh_ipv6_probe().await;
        Ok(())
    }

    fn check_not_self_plain_endpoint(&self, endpoint: &str) -> Result<(), DnsError> {
        let addr = parse_plain_target(endpoint)
            .map_err(|_| DnsError::new(400, "некорректный адрес DNS-сервера"))?;
        let ip = addr.ip().to_canonical();
        let port = addr.port();
        let matches_listen = self
            .listen
            .is_some_and(|listen| listen.port() == port && (listen.ip() == ip || ip.is_loopback()));
        let matches_lan = self.lan.as_ref().is_some_and(|lan| {
            lan.listen.port() == port && (lan.listen.ip() == ip || ip.is_loopback())
        });
        if matches_listen || matches_lan {
            return Err(DnsError::new(
                400,
                "нельзя указать собственный порт слушателя RouteHub в качестве внешнего DNS",
            ));
        }
        Ok(())
    }

    fn check_not_self_listener(&self, settings: &Settings) -> Result<(), DnsError> {
        if settings.protocol == "plain" {
            for endpoint in [&settings.primary, &settings.secondary] {
                if !endpoint.is_empty() {
                    self.check_not_self_plain_endpoint(endpoint)?;
                }
            }
        }
        if !settings.direct_upstream.is_empty() {
            let (direct_proto, direct_ep) = parse_direct_upstream(&settings.direct_upstream);
            if direct_proto == "plain" {
                self.check_not_self_plain_endpoint(direct_ep)?;
            }
        }
        Ok(())
    }

    pub async fn apply(&self, settings: Settings) -> Result<Overview, DnsError> {
        let mut next = settings
            .validate()
            .map_err(|error| DnsError::new(400, error.to_string()))?;
        self.check_not_self_listener(&next)?;

        let current_before = self.core.resolver();
        let was_lan_before = self.lan_active.load(Ordering::Acquire);
        if next.lan && self.lan.is_none() {
            if current_before.settings.lan {
                next.lan = false;
            } else {
                return Err(DnsError::new(422, LAN_UNAVAILABLE));
            }
        }

        // Perform network upstream checks and HaGeZi downloads without holding self.updates.
        let need_upstream_check = next.protocol != current_before.settings.protocol
            || next.primary != current_before.settings.primary
            || next.secondary != current_before.settings.secondary
            || next.direct_upstream != current_before.settings.direct_upstream
            || next.via_vpn != current_before.settings.via_vpn
            || (next.lan && !was_lan_before);
        let fallback = self.health.as_ref().and_then(|h| h.socks_fallback());
        let upstream_health = if need_upstream_check {
            let health = probe_upstream_health(&self.core.exchange, &next, fallback.as_ref()).await;
            if !health.any_ok() {
                return Err(DnsError::new(
                    422,
                    "ни один DNS-сервер не ответил на проверку. Сохранены действующие настройки",
                ));
            }
            Some(health)
        } else {
            None
        };
        let fetched_blocklist = if !next.adblock {
            Some((Arc::default(), None))
        } else if current_before.settings.adblock
            && next.lists == current_before.settings.lists
            && !current_before.blocklist.is_empty()
        {
            None
        } else {
            let (list, bl_meta) =
                load_blocklist_initial(&self.path, &next.lists[0], fallback.as_ref())
                    .await
                    .map_err(|_| DnsError::new(422, LIST_ERROR))?;
            Some((list, Some(bl_meta)))
        };

        let _guard = self.updates.lock().await;
        let current = self.core.resolver();
        let previous = &current.settings;
        let was_lan = self.lan_active.load(Ordering::Acquire);
        // Compare settings equality (not Arc::ptr_eq) so background HaGeZi
        // refreshes swapping Arc<Resolver> never trigger spurious 409 Conflicts.
        if current.settings != current_before.settings || was_lan != was_lan_before {
            return Err(DnsError::new(
                409,
                "Настройки DNS изменились во время сохранения, повторите операцию",
            ));
        }
        let (blocklist, next_bl_runtime) = match fetched_blocklist {
            Some((list, runtime_opt)) => (list, runtime_opt),
            None if previous.adblock
                && next.lists == previous.lists
                && !current.blocklist.is_empty() =>
            {
                (Arc::clone(&current.blocklist), None)
            }
            None => {
                return Err(DnsError::new(
                    409,
                    "Настройки DNS изменились во время сохранения, повторите операцию",
                ));
            }
        };

        let mut pending = tempfile::Builder::new()
            .prefix(".dns-plan-")
            .tempfile_in(self.path.parent().unwrap_or(Path::new(".")))
            .map_err(|_| DnsError::new(422, "не удалось записать настройки DNS"))?;
        serde_json::to_writer(pending.as_file_mut(), &next)
            .map_err(|_| DnsError::new(422, "не удалось записать настройки DNS"))?;
        pending
            .as_file()
            .sync_all()
            .map_err(|_| DnsError::new(422, "не удалось записать настройки DNS"))?;

        let mut live_lan = false;
        if next.lan
            && was_lan
            && let Some(lan) = &self.lan
        {
            live_lan = lan.active().await;
        }
        if next.lan != was_lan
            || (next.lan && !live_lan)
            || (next.lan && next.ipv6_guard != previous.ipv6_guard)
        {
            self.apply_lan(next.lan, next.ipv6_guard).await?;
        } else if !next.lan
            && let Some(lan) = &self.lan
            && lan.active().await
        {
            self.apply_lan(false, Ipv6GuardMode::Off).await?;
        }
        if pending.persist(&self.path).is_err() {
            if next.lan != was_lan || next.ipv6_guard != previous.ipv6_guard {
                let _ = self.apply_lan(was_lan, previous.ipv6_guard).await;
            }
            return Err(DnsError::new(422, "не удалось применить настройки DNS"));
        }

        let active_list = next.adblock.then(|| next.lists[0].clone());
        let dir_path = self.path.clone();
        let _ =
            spawn_blocking(move || cleanup_unused_blocklists(&dir_path, active_list.as_deref()))
                .await;

        {
            let mut bl = self.blocklist_runtime.write().expect("DNS blocklist state");
            if !next.adblock {
                *bl = BlocklistRuntime::default();
            } else if let Some(rt) = next_bl_runtime {
                *bl = rt;
            }
        }

        self.lan_start_failed.store(false, Ordering::Release);
        *self.boot_error.write().expect("DNS status") = None;
        let resolver = Resolver::new(
            next,
            blocklist,
            current.native,
            Arc::clone(&self.core.query_log),
            Arc::clone(&self.core.live_policy),
            Arc::clone(&self.core.reverse_ip_cache),
        );
        if let Some(health) = upstream_health {
            resolver.seed_health(health);
        } else {
            resolver.copy_health_from(&current);
        }
        *self.core.resolver.write().expect("DNS resolver") = Arc::new(resolver);
        Ok(self.snapshot().await)
    }

    pub async fn test(&self, input: ProbeInput) -> Result<Vec<Probe>, DnsError> {
        let _permit = self
            .probes
            .try_acquire()
            .map_err(|_| DnsError::new(429, "Дождитесь текущей проверки DNS"))?;
        let settings = Settings {
            protocol: input.protocol,
            primary: input.primary,
            secondary: input.secondary,
            direct_upstream: input.direct_upstream,
            via_vpn: input.via_vpn,
            fallback_direct: input.fallback_direct.unwrap_or(true),
            ..Settings::default()
        }
        .validate()
        .map_err(|error| DnsError::new(400, error.to_string()))?;
        self.check_not_self_listener(&settings)?;
        let primary = self.probe("primary", &settings, &settings.primary);
        let secondary = async {
            if settings.secondary.is_empty() {
                None
            } else {
                Some(
                    self.probe("secondary", &settings, &settings.secondary)
                        .await,
                )
            }
        };
        let direct = async {
            if settings.direct_upstream.is_empty() {
                None
            } else {
                Some(self.probe_direct(&settings.direct_upstream).await)
            }
        };
        let listener = self.probe_listener();
        let lan = self.probe_lan();
        let adblock = self.probe_adblock();
        let (p, s, d, l, ln, ab) = tokio::join!(primary, secondary, direct, listener, lan, adblock);
        let mut out = vec![p];
        if let Some(sec) = s {
            out.push(sec);
        }
        if let Some(dir) = d {
            out.push(dir);
        }
        out.extend([l, ln, ab]);
        Ok(out)
    }

    async fn probe_direct(&self, raw_endpoint: &str) -> Probe {
        let started = Instant::now();
        let (protocol, endpoint) = parse_direct_upstream(raw_endpoint);
        let success = if let Ok(question) = test_query() {
            timeout(
                Duration::from_secs(3),
                self.core.exchange.send(protocol, endpoint, &question),
            )
            .await
            .is_ok_and(|result| result.is_ok_and(|message| has_answer(&message)))
        } else {
            false
        };
        if success {
            return Probe {
                role: "direct",
                status: "ok",
                latency_ms: Some(started.elapsed().as_millis() as u64),
                message: "Прямой DNS-сервер ответил на запрос".into(),
            };
        }
        Probe {
            role: "direct",
            status: "failed",
            latency_ms: None,
            message: "Нет подтверждённого ответа прямого DNS".into(),
        }
    }

    async fn probe(&self, role: &'static str, settings: &Settings, endpoint: &str) -> Probe {
        let started = Instant::now();
        let socks = self.health.as_ref().and_then(|h| h.socks_fallback());
        let success = if let Ok(question) = test_query() {
            timeout(
                Duration::from_secs(3),
                self.core.exchange.send_with_policy(
                    settings,
                    endpoint,
                    &question,
                    socks.as_ref(),
                    None,
                ),
            )
            .await
            .is_ok_and(|result| result.is_ok_and(|message| has_answer(&message)))
        } else {
            false
        };
        if success {
            return Probe {
                role,
                status: "ok",
                latency_ms: Some(started.elapsed().as_millis() as u64),
                message: "DNS-сервер ответил на запрос".into(),
            };
        }
        Probe {
            role,
            status: "failed",
            latency_ms: None,
            message: "Нет подтверждённого ответа DNS".into(),
        }
    }

    async fn probe_listener(&self) -> Probe {
        if self.listener_error {
            return Probe {
                role: "listener",
                status: "failed",
                latency_ms: None,
                message: LISTENER_ERROR.into(),
            };
        }
        let Some(listen) = self.listen else {
            return Probe {
                role: "listener",
                status: "unavailable",
                latency_ms: None,
                message: "Локальный DNS-слушатель отключён".into(),
            };
        };
        let started = Instant::now();
        let ok = if let Ok(question) = test_query() {
            timeout(Duration::from_secs(6), plain(listen, &question))
                .await
                .is_ok_and(|res| res.is_ok())
        } else {
            false
        };
        if ok {
            Probe {
                role: "listener",
                status: "ok",
                latency_ms: Some(started.elapsed().as_millis() as u64),
                message: "Локальный DNS-резолвер отвечает на запросы".into(),
            }
        } else {
            Probe {
                role: "listener",
                status: "failed",
                latency_ms: None,
                message: "Локальный DNS-резолвер не отвечает на запросы".into(),
            }
        }
    }

    async fn probe_lan(&self) -> Probe {
        let resolver = self.core.resolver();
        if !resolver.settings.lan {
            return Probe {
                role: "lan",
                status: "ok",
                latency_ms: None,
                message: "Перенаправление DNS для LAN отключено".into(),
            };
        }
        let Some(lan) = &self.lan else {
            return Probe {
                role: "lan",
                status: "failed",
                latency_ms: None,
                message: "Перенаправление LAN включено, но недоступно в этом запуске".into(),
            };
        };
        if lan.active().await {
            Probe {
                role: "lan",
                status: "ok",
                latency_ms: None,
                message: "Перенаправление DNS для LAN активно".into(),
            }
        } else {
            Probe {
                role: "lan",
                status: "failed",
                latency_ms: None,
                message: "Перенаправление LAN включено, но неактивно в firewall".into(),
            }
        }
    }

    async fn probe_adblock(&self) -> Probe {
        let resolver = self.core.resolver();
        if !resolver.settings.adblock {
            Probe {
                role: "adblock",
                status: "ok",
                latency_ms: None,
                message: "Фильтрация рекламы HaGeZi отключена".into(),
            }
        } else if resolver.blocklist.is_empty() {
            Probe {
                role: "adblock",
                status: "failed",
                latency_ms: None,
                message: "Фильтрация HaGeZi включена, но список блокировки пуст".into(),
            }
        } else {
            Probe {
                role: "adblock",
                status: "ok",
                latency_ms: None,
                message: format!(
                    "Фильтрация HaGeZi активна ({} доменов)",
                    resolver.blocklist.len()
                )
                .into(),
            }
        }
    }

    pub async fn shutdown(&self) {
        let _guard = self.updates.lock().await;
        if self.lan_active.load(Ordering::Acquire) {
            let _ = self.apply_lan(false, Ipv6GuardMode::Off).await;
        }
        for listener in &self.listeners {
            listener.abort();
        }
        if let Ok(mut extra) = self.extra_listeners.try_lock() {
            for entry in extra.drain(..) {
                for listener in entry.handles {
                    listener.abort();
                }
            }
        }
    }
}

impl Drop for DnsControl {
    fn drop(&mut self) {
        for listener in &self.listeners {
            listener.abort();
        }
        if let Ok(mut extra) = self.extra_listeners.try_lock() {
            for entry in extra.drain(..) {
                for listener in entry.handles {
                    listener.abort();
                }
            }
        }
    }
}

enum BlocklistFetchOutcome {
    NotModified {
        checked_at: DateTime<Utc>,
        meta: BlocklistMeta,
    },
    Updated {
        list: Arc<Blocklist>,
        size_bytes: u64,
        meta: BlocklistMeta,
    },
}

fn blocklist_http_options(https_only: bool) -> ClientOptions {
    ClientOptions::new(
        BLOCKLIST_DOWNLOAD_TIMEOUT,
        "RouteHub-DNS",
        reqwest::redirect::Policy::none,
    )
    .with_https_only(https_only)
}

async fn load_blocklist_initial(
    dns_path: &Path,
    id: &str,
    fallback: Option<&SocksFallback>,
) -> Result<(Arc<Blocklist>, BlocklistRuntime)> {
    let path = blocklist_txt_path(dns_path, id);
    let fresh = path
        .metadata()
        .and_then(|meta| meta.modified())
        .is_ok_and(|created| {
            SystemTime::now()
                .duration_since(created)
                .unwrap_or_default()
                < Duration::from_secs(BLOCKLIST_REFRESH_SECS as u64)
        });
    if fresh && let Ok(list) = read_list(path.clone()).await {
        let size_bytes = fs::symlink_metadata(&path).ok().map(|m| m.len());
        let file_mtime = fs::symlink_metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok())
            .map(DateTime::<Utc>::from);
        let meta = read_blocklist_meta(dns_path, id);
        let updated_at = meta.updated_at.or(file_mtime);
        return Ok((
            list,
            BlocklistRuntime {
                list_id: id.to_owned(),
                updated_at,
                last_checked_at: meta.last_checked_at.or(updated_at),
                size_bytes,
                last_error: None,
                consecutive_failures: 0,
                last_attempt_at: None,
            },
        ));
    }
    let name = asset(id).context("неизвестный список DNS")?;
    let urls: Vec<String> = UPSTREAM_LISTS
        .iter()
        .map(|base| format!("{base}{name}"))
        .collect();
    match fetch_blocklist_from_urls(dns_path, id, &urls, fallback, true, false).await {
        Ok(BlocklistFetchOutcome::Updated {
            list,
            size_bytes,
            meta,
        }) => Ok((
            list,
            BlocklistRuntime {
                list_id: id.to_owned(),
                updated_at: meta.updated_at,
                last_checked_at: meta.last_checked_at,
                size_bytes: Some(size_bytes),
                last_error: None,
                consecutive_failures: 0,
                last_attempt_at: None,
            },
        )),
        Ok(BlocklistFetchOutcome::NotModified { checked_at, meta }) => {
            let list = read_list(path.clone()).await?;
            let size_bytes = fs::symlink_metadata(&path).ok().map(|m| m.len());
            Ok((
                list,
                BlocklistRuntime {
                    list_id: id.to_owned(),
                    updated_at: meta.updated_at,
                    last_checked_at: Some(checked_at),
                    size_bytes,
                    last_error: None,
                    consecutive_failures: 0,
                    last_attempt_at: None,
                },
            ))
        }
        Err(err) => {
            // Initial enable/switch may fall back to an existing stale file on disk.
            if let Ok(list) = read_list(path.clone()).await {
                let size_bytes = fs::symlink_metadata(&path).ok().map(|m| m.len());
                let file_mtime = fs::symlink_metadata(&path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .map(DateTime::<Utc>::from);
                let meta = read_blocklist_meta(dns_path, id);
                let updated_at = meta.updated_at.or(file_mtime);
                return Ok((
                    list,
                    BlocklistRuntime {
                        list_id: id.to_owned(),
                        updated_at,
                        last_checked_at: meta.last_checked_at,
                        size_bytes,
                        last_error: Some(err.to_string()),
                        consecutive_failures: 1,
                        last_attempt_at: Some(Utc::now()),
                    },
                ));
            }
            Err(err)
        }
    }
}

async fn fetch_blocklist_from_urls(
    dns_path: &Path,
    id: &str,
    urls: &[String],
    fallback: Option<&SocksFallback>,
    https_only: bool,
    allow_not_modified: bool,
) -> Result<BlocklistFetchOutcome> {
    let txt_path = blocklist_txt_path(dns_path, id);
    let has_local_file = fs::symlink_metadata(&txt_path).is_ok_and(|m| m.is_file());
    let stored_meta = read_blocklist_meta(dns_path, id);
    let opts = blocklist_http_options(https_only);
    let mut last_err = anyhow::anyhow!(LIST_ERROR);

    for candidate_url in urls {
        let parsed = match Url::parse(candidate_url) {
            Ok(url) => url,
            Err(err) => {
                last_err = err.into();
                continue;
            }
        };
        // Only send ETag / Last-Modified when stored source_url matches this candidate URL,
        // isolating Primary GitHub validators from Mirror validators!
        let can_conditional = allow_not_modified
            && has_local_file
            && stored_meta.source_url.as_deref() == Some(candidate_url.as_str());
        let if_none_match = if can_conditional {
            stored_meta.etag.as_deref()
        } else {
            None
        };
        let if_modified_since = if can_conditional {
            stored_meta.last_modified.as_deref()
        } else {
            None
        };

        let result = timeout(
            BLOCKLIST_DOWNLOAD_TIMEOUT + Duration::from_secs(5),
            download_list_conditional(
                &opts,
                fallback,
                &parsed,
                txt_path.clone(),
                if_none_match,
                if_modified_since,
                &stored_meta,
            ),
        )
        .await;

        match result {
            Ok(Ok(outcome)) => {
                match &outcome {
                    BlocklistFetchOutcome::NotModified { meta, .. }
                    | BlocklistFetchOutcome::Updated { meta, .. } => {
                        write_blocklist_meta_async(
                            dns_path.to_path_buf(),
                            id.to_owned(),
                            meta.clone(),
                        )
                        .await;
                    }
                }
                return Ok(outcome);
            }
            Ok(Err(err)) => {
                last_err = err;
            }
            Err(_) => {
                last_err = anyhow::anyhow!("превышено время загрузки списка HaGeZi");
            }
        }
    }
    Err(last_err)
}

async fn download_list_conditional(
    opts: &ClientOptions,
    fallback: Option<&SocksFallback>,
    url: &Url,
    path: PathBuf,
    if_none_match: Option<&str>,
    if_modified_since: Option<&str>,
    previous_meta: &BlocklistMeta,
) -> Result<BlocklistFetchOutcome> {
    let mut response = send_with_fallback(url, opts, fallback, |client, u| {
        let mut req = client.get(u.clone());
        if let Some(etag) = if_none_match {
            req = req.header(reqwest::header::IF_NONE_MATCH, etag);
        }
        if let Some(lms) = if_modified_since {
            req = req.header(reqwest::header::IF_MODIFIED_SINCE, lms);
        }
        req
    })
    .await?;

    let now = Utc::now();
    let resp_etag = response
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_http_validator);
    let resp_lms = response
        .headers()
        .get(reqwest::header::LAST_MODIFIED)
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_http_validator);

    if response.status() == reqwest::StatusCode::NOT_MODIFIED {
        let file_mtime = fs::symlink_metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok())
            .map(DateTime::<Utc>::from);
        let meta = BlocklistMeta {
            source_url: Some(url.to_string()),
            etag: resp_etag.or_else(|| previous_meta.etag.clone()),
            last_modified: resp_lms.or_else(|| previous_meta.last_modified.clone()),
            updated_at: previous_meta.updated_at.or(file_mtime),
            last_checked_at: Some(now),
            last_error: None,
        };
        return Ok(BlocklistFetchOutcome::NotModified {
            checked_at: now,
            meta,
        });
    }

    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "не удалось загрузить выбранный список HaGeZi (HTTP {})",
        response.status().as_u16()
    );
    ensure!(
        response
            .content_length()
            .is_none_or(|size| size <= BLOCKLIST_LIMIT),
        "некорректный файл HaGeZi"
    );

    let dir = path.parent().unwrap_or(Path::new("."));
    if let Some(cap) = crate::storage::disk(dir) {
        let needed = response
            .content_length()
            .unwrap_or(1 << 20)
            .saturating_add(crate::storage::RESERVE);
        ensure!(
            cap.available >= needed,
            "недостаточно свободного места для обновления списка HaGeZi"
        );
    }

    let pending = tempfile::Builder::new()
        .prefix(".dns-list-")
        .tempfile_in(dir)?;
    let mut file = tokio::fs::File::from_std(pending.reopen()?);
    let mut size = 0_u64;
    while let Some(chunk) = response.chunk().await? {
        size += chunk.len() as u64;
        ensure!(size <= BLOCKLIST_LIMIT, "некорректный файл HaGeZi");
        file.write_all(&chunk).await?;
    }
    file.sync_all().await?;
    drop(file);

    let list = spawn_blocking(move || {
        let list = Blocklist::read(pending.path())?;
        pending.persist(path)?;
        Ok::<_, anyhow::Error>(Arc::new(list))
    })
    .await??;

    let meta = BlocklistMeta {
        source_url: Some(url.to_string()),
        etag: resp_etag,
        last_modified: resp_lms,
        updated_at: Some(now),
        last_checked_at: Some(now),
        last_error: None,
    };
    Ok(BlocklistFetchOutcome::Updated {
        list,
        size_bytes: size,
        meta,
    })
}

fn cleanup_unused_blocklists(dns_path: &Path, active_id: Option<&str>) {
    let Some(dir) = dns_path.parent() else {
        return;
    };
    let active_txt = active_id.map(|id| format!("dns-hagezi-{id}.txt"));
    let active_meta = active_id.map(|id| format!("dns-hagezi-{id}.meta.json"));
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let is_unused_txt = name.starts_with("dns-hagezi-")
            && name.ends_with(".txt")
            && active_txt.as_deref() != Some(name);
        let is_unused_meta = name.starts_with("dns-hagezi-")
            && name.ends_with(".meta.json")
            && active_meta.as_deref() != Some(name);
        if is_unused_txt || is_unused_meta {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn refresh_blocklist_task(
    dns_path: PathBuf,
    core: Arc<Core>,
    boot_error: Arc<RwLock<Option<&'static str>>>,
    updates: Arc<Mutex<()>>,
    refreshing: Arc<AtomicBool>,
    runtime: Arc<RwLock<BlocklistRuntime>>,
    fallback: Option<SocksFallback>,
    force: bool,
) -> Result<()> {
    let _active_guard = RefreshGuard::new(refreshing);
    let (list_id, list_empty) = {
        let current = core.resolver();
        if !current.settings.adblock {
            return Ok(());
        }
        (
            current.settings.lists[0].clone(),
            current.blocklist.is_empty(),
        )
    };
    if !force {
        let due = {
            let bl = runtime.read().expect("DNS blocklist state");
            bl.is_due(Utc::now(), list_empty)
        };
        if !due {
            return Ok(());
        }
    }
    let name = asset(&list_id).context("неизвестный список DNS")?;
    let urls: Vec<String> = UPSTREAM_LISTS
        .iter()
        .map(|base| format!("{base}{name}"))
        .collect();
    // Periodic/manual refresh never re-parses the existing flash file on failure.
    let outcome = fetch_blocklist_from_urls(
        &dns_path,
        &list_id,
        &urls,
        fallback.as_ref(),
        true,
        !list_empty,
    )
    .await;

    match outcome {
        Ok(BlocklistFetchOutcome::NotModified { checked_at, meta }) => {
            let mut bl = runtime.write().expect("DNS blocklist state");
            if bl.list_id == list_id || bl.list_id.is_empty() {
                bl.list_id = list_id;
                bl.updated_at = meta.updated_at.or(bl.updated_at);
                bl.last_checked_at = Some(checked_at);
                bl.last_error = None;
                bl.consecutive_failures = 0;
                bl.last_attempt_at = Some(checked_at);
            }
            Ok(())
        }
        Ok(BlocklistFetchOutcome::Updated {
            list,
            size_bytes,
            meta,
        }) => {
            let _guard = updates.lock().await;
            let current = core.resolver();
            if !current.settings.adblock
                || current.settings.lists.first().map(String::as_str) != Some(list_id.as_str())
            {
                let active_id = current
                    .settings
                    .adblock
                    .then(|| current.settings.lists.first().cloned())
                    .flatten();
                let cleanup_path = dns_path.clone();
                let _ = spawn_blocking(move || {
                    cleanup_unused_blocklists(&cleanup_path, active_id.as_deref())
                })
                .await;
                return Ok(());
            }
            let next = Resolver::new(
                current.settings.clone(),
                list,
                current.native,
                Arc::clone(&core.query_log),
                Arc::clone(&core.live_policy),
                Arc::clone(&core.reverse_ip_cache),
            );
            next.copy_health_from(&current);
            *core.resolver.write().expect("DNS resolver") = Arc::new(next);
            let mut err = boot_error.write().expect("DNS status");
            if *err == Some(BOOT_LIST_ERROR) {
                *err = None;
            }
            let mut bl = runtime.write().expect("DNS blocklist state");
            *bl = BlocklistRuntime {
                list_id,
                updated_at: meta.updated_at,
                last_checked_at: meta.last_checked_at,
                size_bytes: Some(size_bytes),
                last_error: None,
                consecutive_failures: 0,
                last_attempt_at: meta.last_checked_at,
            };
            Ok(())
        }
        Err(err) => {
            let reason = err.to_string();
            let now = Utc::now();
            let dns_path_bg = dns_path.clone();
            let list_id_bg = list_id.clone();
            let reason_bg = reason.clone();
            let _ = spawn_blocking(move || {
                let mut meta = read_blocklist_meta(&dns_path_bg, &list_id_bg);
                if meta.last_error.as_deref() != Some(reason_bg.as_str()) {
                    meta.last_error = Some(reason_bg);
                    let _ = write_blocklist_meta(&dns_path_bg, &list_id_bg, &meta);
                }
            })
            .await;
            let mut bl = runtime.write().expect("DNS blocklist state");
            if bl.list_id == list_id || bl.list_id.is_empty() {
                bl.list_id = list_id;
                bl.last_error = Some(reason);
                bl.consecutive_failures = bl.consecutive_failures.saturating_add(1);
                bl.last_attempt_at = Some(now);
            }
            Err(err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_loop(
    dns_path: PathBuf,
    core: Arc<Core>,
    lan: Option<Arc<LanDns>>,
    extra_segments: Arc<RwLock<Vec<ExtraLanSegment>>>,
    lan_active: Arc<AtomicBool>,
    lan_start_failed: Arc<AtomicBool>,
    boot_error: Arc<RwLock<Option<&'static str>>>,
    updates: Arc<Mutex<()>>,
    blocklist_refresh_lock: Arc<Mutex<()>>,
    blocklist_refreshing: Arc<AtomicBool>,
    blocklist_runtime: Arc<RwLock<BlocklistRuntime>>,
    health: Option<Arc<Health>>,
) {
    let mut ticker = tokio::time::interval(RECONCILE_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    loop {
        ticker.tick().await;
        if let Some(lan) = &lan {
            let current = core.resolver();
            if current.settings.lan {
                if lan.active().await {
                    lan_active.store(true, Ordering::Release);
                    lan_start_failed.store(false, Ordering::Release);
                } else {
                    let socks = health.as_ref().and_then(|h| h.socks_fallback());
                    let upstream =
                        probe_upstream_health(&core.exchange, &current.settings, socks.as_ref())
                            .await;
                    let upstream_ok = upstream.any_ok();
                    current.seed_health(upstream);
                    if upstream_ok && let Ok(_guard) = updates.try_lock() {
                        let latest = core.resolver();
                        let segs = extra_segments
                            .read()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone();
                        if latest.settings.lan
                            && !lan.active().await
                            && lan
                                .apply(true, latest.settings.ipv6_guard, &segs)
                                .await
                                .is_ok()
                        {
                            lan_active.store(true, Ordering::Release);
                            lan_start_failed.store(false, Ordering::Release);
                        }
                    }
                }
            }
        }
        // Spawn periodic HaGeZi refresh asynchronously so 20s LAN firewall
        // self-healing is NEVER blocked by slow upstream downloads.
        let need_refresh = {
            let current = core.resolver();
            current.settings.adblock
                && blocklist_runtime
                    .read()
                    .expect("DNS blocklist state")
                    .is_due(Utc::now(), current.blocklist.is_empty())
        };
        if need_refresh && let Ok(guard) = blocklist_refresh_lock.clone().try_lock_owned() {
            let dns_path = dns_path.clone();
            let core = Arc::clone(&core);
            let boot_error = Arc::clone(&boot_error);
            let updates = Arc::clone(&updates);
            let refreshing = Arc::clone(&blocklist_refreshing);
            let runtime = Arc::clone(&blocklist_runtime);
            let fallback = health.as_ref().and_then(|h| h.socks_fallback());
            tokio::spawn(async move {
                let _lock = guard;
                let _ = refresh_blocklist_task(
                    dns_path, core, boot_error, updates, refreshing, runtime, fallback, false,
                )
                .await;
            });
        }
    }
}

fn bootstrap(path: &Path) -> (Settings, Arc<Blocklist>, Option<&'static str>, bool) {
    let Ok(settings) = Settings::from_file(path) else {
        return (
            Settings::fallback(),
            Arc::default(),
            Some(BOOT_SETTING_ERROR),
            false,
        );
    };
    if !settings.adblock {
        return (settings, Arc::default(), None, false);
    }
    let name = format!("dns-hagezi-{}.txt", settings.lists[0]);
    match Blocklist::read(&path.with_file_name(name)) {
        Ok(list) => (settings, Arc::new(list), None, false),
        Err(_) => (settings, Arc::default(), Some(BOOT_LIST_ERROR), true),
    }
}

async fn read_list(path: PathBuf) -> Result<Arc<Blocklist>> {
    spawn_blocking(move || Blocklist::read(&path).map(Arc::new)).await?
}

fn allowed_client(source: SocketAddr, allowed: &[IpNet], listen: SocketAddr) -> bool {
    // A service bound to loopback is for router-originated traffic.
    if listen.ip().is_loopback() {
        source.ip().is_loopback()
    } else {
        let ip = source.ip().to_canonical();
        allowed.iter().any(|net| net.contains(&ip))
    }
}

async fn serve_udp(
    socket: UdpSocket,
    allowed: Arc<RwLock<Vec<IpNet>>>,
    core: Arc<Core>,
    permits: Arc<Semaphore>,
) {
    let Ok(listen) = socket.local_addr() else {
        return;
    };
    let socket = Arc::new(socket);
    let mut packet = [0u8; 4096];
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            incoming = socket.recv_from(&mut packet) => {
                let Ok((n, source)) = incoming else { return };
                let ok = {
                    let guard = allowed.read().unwrap_or_else(std::sync::PoisonError::into_inner);
                    allowed_client(source, &guard, listen)
                };
                if !ok { continue; }
                let Ok(query) = Message::from_vec(&packet[..n]) else { continue };
                let client_ip = source.ip().to_canonical();
                if let Ok(permit) = Arc::clone(&permits).try_acquire_owned() {
                    let socket = Arc::clone(&socket);
                    let core = Arc::clone(&core);
                    tasks.spawn(async move {
                        let _permit = permit;
                        let answer = core.resolve(&query, Some(client_ip)).await;
                        if let Ok(wire) = udp_wire(&answer, &query) {
                            let _ = socket.send_to(&wire, source).await;
                        }
                    });
                } else {
                    core.resolver()
                        .record_external_error(&query, Some(client_ip), Instant::now());
                    let answer = error_reply(&query, ResponseCode::ServFail);
                    if let Ok(wire) = udp_wire(&answer, &query) {
                        let _ = socket.send_to(&wire, source).await;
                    }
                }
            }
        }
    }
}

async fn serve_tcp(
    listener: TcpListener,
    allowed: Arc<RwLock<Vec<IpNet>>>,
    core: Arc<Core>,
    permits: Arc<Semaphore>,
) {
    let Ok(listen) = listener.local_addr() else {
        return;
    };
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            incoming = listener.accept() => {
                let Ok((stream, source)) = incoming else { return };
                let ok = {
                    let guard = allowed.read().unwrap_or_else(std::sync::PoisonError::into_inner);
                    allowed_client(source, &guard, listen)
                };
                if !ok { continue; }
                let client_ip = source.ip().to_canonical();
                if let Ok(permit) = Arc::clone(&permits).try_acquire_owned() {
                    let core = Arc::clone(&core);
                    tasks.spawn(async move {
                        let _permit = permit;
                        let _ = tcp_queries(stream, client_ip, core).await;
                    });
                }
            }
        }
    }
}

async fn tcp_queries(mut stream: TcpStream, client: IpAddr, core: Arc<Core>) -> Result<()> {
    loop {
        let packet = timeout(Duration::from_secs(4), read_frame(&mut stream)).await??;
        let query = Message::from_vec(&packet)?;
        let answer = core.resolve(&query, Some(client)).await;
        timeout(QUERY_TIMEOUT, write_frame(&mut stream, &answer.to_vec()?)).await??;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::{Name, RecordType};
    use std::fs;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn serves_loopback_udp_and_tcp_from_saved_blocklist() {
        let directory = tempfile::tempdir().unwrap();
        let blocklist = (0..1000)
            .map(|i| format!("ad{i}.example\n"))
            .collect::<String>();
        fs::write(directory.path().join("dns-hagezi-normal.txt"), blocklist).unwrap();
        let config = Settings {
            adblock: true,
            ..Settings::fallback()
        };
        let mut output = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
        serde_json::to_writer(&mut output, &config).unwrap();
        output.persist(directory.path().join("dns.json")).unwrap();
        let control = DnsControl::start(
            directory.path().into(),
            Some("127.0.0.1:0".parse().unwrap()),
            "127.0.0.0/8".parse().unwrap(),
            None,
            None,
            false,
            Vec::new(),
        )
        .await
        .unwrap();
        let status = control.snapshot().await;
        assert!(status.enabled);
        assert_eq!(status.blocklist_entries, 1000);
        let endpoint = status.listen.unwrap();
        let mut request = test_query().unwrap();
        request.queries[0] = Query::query(
            Name::from_ascii("sub.ad30.example.").unwrap(),
            RecordType::A,
        );
        let query = request.to_vec().unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.connect(endpoint).await.unwrap();
        udp.send(&query).await.unwrap();
        let mut packet = [0; 512];
        let size = timeout(Duration::from_secs(5), udp.recv(&mut packet))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            Message::from_vec(&packet[..size])
                .unwrap()
                .metadata
                .response_code,
            ResponseCode::NXDomain
        );
        let mut tcp = TcpStream::connect(endpoint).await.unwrap();
        write_frame(&mut tcp, &query).await.unwrap();
        let response = timeout(Duration::from_secs(5), read_frame(&mut tcp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            Message::from_vec(&response).unwrap().metadata.response_code,
            ResponseCode::NXDomain
        );
        control.shutdown().await;
    }

    #[tokio::test]
    async fn invalid_dns_setting_and_unavailable_lan_preserve_saved_state() {
        let directory = tempfile::tempdir().unwrap();
        let control = DnsControl::start(
            directory.path().into(),
            None,
            "127.0.0.0/8".parse().unwrap(),
            None,
            None,
            false,
            Vec::new(),
        )
        .await
        .unwrap();
        // Verify default overview omits all optional blocklist metadata fields (matches dns-defaults.body).
        let default_json = serde_json::to_value(control.snapshot().await).unwrap();
        assert!(default_json.get("blocklistUpdatedAt").is_none());
        assert!(default_json.get("blocklistNextRefreshAt").is_none());
        assert!(default_json.get("blocklistSizeBytes").is_none());
        assert!(default_json.get("blocklistError").is_none());
        assert!(default_json.get("blocklistRefreshing").is_none());

        let next = Settings {
            lan: true,
            ..Settings::fallback()
        };
        let result = control.apply(next).await.err().unwrap();
        assert_eq!(result.status, 422);
        assert!(!directory.path().join("dns.json").exists());
        assert!(!control.snapshot().await.settings.lan);
    }

    #[tokio::test]
    async fn bootstrap_preserves_user_settings_when_blocklist_is_missing() {
        let directory = tempfile::tempdir().unwrap();
        let dns_path = directory.path().join("dns.json");
        let saved = Settings {
            protocol: "plain".into(),
            primary: "1.1.1.1:5353".into(),
            secondary: "9.9.9.9".into(),
            cache: false,
            adblock: true,
            lan: true,
            lists: vec!["pro".into()],
            exceptions: vec!["safe.example".into()],
            rewrites: vec![],
            ipv6_guard: Ipv6GuardMode::Off,
            ..Settings::default()
        };
        let mut out = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
        serde_json::to_writer(&mut out, &saved).unwrap();
        out.persist(&dns_path).unwrap();

        let (loaded, blocklist, error, missing_list) = bootstrap(&dns_path);
        assert_eq!(loaded.protocol, "plain");
        assert_eq!(loaded.primary, "1.1.1.1:5353");
        assert_eq!(loaded.secondary, "9.9.9.9");
        assert!(!loaded.cache);
        assert!(loaded.adblock);
        assert!(loaded.lan);
        assert_eq!(loaded.lists, vec!["pro"]);
        assert_eq!(loaded.exceptions, vec!["safe.example"]);
        assert!(blocklist.is_empty());
        assert_eq!(error, Some(BOOT_LIST_ERROR));
        assert!(missing_list);
        assert!(dns_path.exists());
    }

    #[tokio::test]
    async fn apply_normalizes_saved_lan_when_unavailable_and_cleans_unused_lists() {
        use hickory_proto::rr::{RData, Record, rdata::A};

        let directory = tempfile::tempdir().unwrap();
        let normal_list = (0..1000)
            .map(|i| format!("ad{i}.example\n"))
            .chain(std::iter::once("ads.google.com\n".into()))
            .collect::<String>();
        let pro_list = (0..1000)
            .map(|i| format!("pro{i}.example\n"))
            .collect::<String>();
        fs::write(directory.path().join("dns-hagezi-normal.txt"), normal_list).unwrap();
        fs::write(
            directory.path().join("dns-hagezi-normal.meta.json"),
            b"{}\n",
        )
        .unwrap();
        fs::write(directory.path().join("dns-hagezi-pro.txt"), pro_list).unwrap();

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = udp.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, src)) = udp.recv_from(&mut buf).await {
                let req = Message::from_vec(&buf[..len]).unwrap();
                let mut reply = error_reply(&req, ResponseCode::NoError);
                reply.answers.push(Record::from_rdata(
                    req.queries[0].name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
                ));
                udp.send_to(&reply.to_vec().unwrap(), src).await.unwrap();
            }
        });

        let saved = Settings {
            protocol: "plain".into(),
            primary: upstream_addr.to_string(),
            secondary: String::new(),
            cache: true,
            adblock: true,
            lan: true,
            lists: vec!["normal".into()],
            exceptions: vec![],
            rewrites: vec![],
            ipv6_guard: Ipv6GuardMode::Off,
            ..Settings::default()
        };
        let mut out = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
        serde_json::to_writer(&mut out, &saved).unwrap();
        out.persist(directory.path().join("dns.json")).unwrap();

        let control = DnsControl::start(
            directory.path().into(),
            Some("127.0.0.1:0".parse().unwrap()),
            "127.0.0.0/8".parse().unwrap(),
            None,
            None,
            false,
            Vec::new(),
        )
        .await
        .unwrap();

        let snap = control.snapshot().await;
        assert!(snap.sample_blocked);
        assert!(snap.blocklist_size_bytes.is_some());
        assert!(snap.blocklist_updated_at.is_some());
        assert!(snap.blocklist_next_refresh_at.is_some());

        // Saving with lan=true while lan_available=false and previous.lan=true normalizes lan=false.
        let switch_to_pro = Settings {
            lists: vec!["pro".into()],
            ..saved.clone()
        };
        let after_pro = control.apply(switch_to_pro).await.unwrap();
        assert!(!after_pro.settings.lan);
        assert!(after_pro.sample_blocked);
        assert!(!directory.path().join("dns-hagezi-normal.txt").exists());
        assert!(
            !directory
                .path()
                .join("dns-hagezi-normal.meta.json")
                .exists()
        );
        assert!(directory.path().join("dns-hagezi-pro.txt").exists());

        // Test endpoint returns upstream + listener + lan + adblock probes.
        let probes = control
            .test(ProbeInput {
                protocol: "plain".into(),
                primary: upstream_addr.to_string(),
                secondary: String::new(),
                ..ProbeInput::default()
            })
            .await
            .unwrap();
        assert_eq!(probes.len(), 4);
        assert_eq!(probes[0].role, "primary");
        assert_eq!(probes[0].status, "ok");
        assert_eq!(probes[1].role, "listener");
        assert_eq!(probes[1].status, "ok");
        assert_eq!(probes[2].role, "lan");
        assert_eq!(probes[3].role, "adblock");
        assert_eq!(probes[3].status, "ok");

        // Test endpoint with directUpstream includes "direct" probe and apply() populates directStatus.
        let probes_with_direct = control
            .test(ProbeInput {
                protocol: "plain".into(),
                primary: upstream_addr.to_string(),
                secondary: String::new(),
                direct_upstream: upstream_addr.to_string(),
                ..ProbeInput::default()
            })
            .await
            .unwrap();
        assert_eq!(probes_with_direct.len(), 5);
        assert_eq!(probes_with_direct[1].role, "direct");
        assert_eq!(probes_with_direct[1].status, "ok");

        // check_not_self_listener rejects directUpstream pointing to own listener even in DoH mode.
        let own_listen = control.snapshot().await.listen.unwrap();
        let self_loop = control
            .test(ProbeInput {
                protocol: "doh".into(),
                primary: "https://dns.quad9.net/dns-query".into(),
                secondary: String::new(),
                direct_upstream: own_listen.to_string(),
                ..ProbeInput::default()
            })
            .await
            .err()
            .unwrap();
        assert_eq!(self_loop.status, 400);

        let with_direct = Settings {
            lan: false,
            lists: vec!["pro".into()],
            direct_upstream: upstream_addr.to_string(),
            ..saved.clone()
        };
        let after_direct = control.apply(with_direct).await.unwrap();
        let direct_json = serde_json::to_value(&after_direct).unwrap();
        assert_eq!(direct_json["directUpstream"], upstream_addr.to_string());
        assert_eq!(direct_json["directStatus"]["ok"], true);
        assert_eq!(direct_json["directStatus"]["state"], "ok");

        // Disabling adblock removes remaining blocklist file.
        let disable_ab = Settings {
            adblock: false,
            lan: false,
            lists: vec!["pro".into()],
            ..saved
        };
        let after_disable = control.apply(disable_ab).await.unwrap();
        assert!(!after_disable.sample_blocked);
        assert!(!directory.path().join("dns-hagezi-pro.txt").exists());

        control.shutdown().await;
        upstream.abort();
    }

    #[tokio::test]
    async fn blocklist_etag_isolated_between_primary_and_mirror_and_backoff_cadence() {
        let dir = tempfile::tempdir().unwrap();
        let dns_path = dir.path().join("dns.json");
        let list_body = (0..1000)
            .map(|i| format!("track{i}.example\n"))
            .collect::<String>();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body_srv = list_body.clone();
        let server = tokio::spawn(async move {
            // Request 1: /primary -> 200 OK with ETag "primary-tag"
            // Request 2: /primary -> expects If-None-Match: "primary-tag" -> 304 Not Modified
            // Request 3: /primary -> 503 (triggers mirror fallback)
            // Request 4: /mirror  -> MUST NOT receive primary's If-None-Match -> 200 OK with ETag "mirror-tag"
            for step in 0..4 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let inm = req
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("if-none-match:"));
                match step {
                    0 => {
                        assert_eq!(path, "/primary");
                        assert!(inm.is_none());
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nETag: \"primary-tag\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body_srv.len(),
                            body_srv
                        );
                        sock.write_all(resp.as_bytes()).await.unwrap();
                    }
                    1 => {
                        assert_eq!(path, "/primary");
                        assert!(inm.is_some_and(|h| h.contains("\"primary-tag\"")));
                        sock.write_all(
                            b"HTTP/1.1 304 Not Modified\r\nETag: \"primary-tag\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await
                        .unwrap();
                    }
                    2 => {
                        assert_eq!(path, "/primary");
                        sock.write_all(
                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await
                        .unwrap();
                    }
                    3 => {
                        assert_eq!(path, "/mirror");
                        assert!(
                            inm.is_none(),
                            "mirror must NOT receive primary's ETag: {inm:?}"
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nETag: \"mirror-tag\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body_srv.len(),
                            body_srv
                        );
                        sock.write_all(resp.as_bytes()).await.unwrap();
                    }
                    _ => unreachable!(),
                }
            }
        });

        let urls = vec![
            format!("http://{addr}/primary"),
            format!("http://{addr}/mirror"),
        ];
        // Step 1: initial download from primary
        let out1 = fetch_blocklist_from_urls(&dns_path, "normal", &urls, None, false, true)
            .await
            .unwrap();
        assert!(matches!(out1, BlocklistFetchOutcome::Updated { .. }));

        // Step 2: conditional hit on primary -> 304 Not Modified
        let out2 = fetch_blocklist_from_urls(&dns_path, "normal", &urls, None, false, true)
            .await
            .unwrap();
        assert!(matches!(out2, BlocklistFetchOutcome::NotModified { .. }));

        // Step 3 & 4: primary fails 503 -> fallback to mirror WITHOUT sending primary ETag!
        let out3 = fetch_blocklist_from_urls(&dns_path, "normal", &urls, None, false, true)
            .await
            .unwrap();
        assert!(matches!(out3, BlocklistFetchOutcome::Updated { .. }));
        let meta = read_blocklist_meta(&dns_path, "normal");
        assert_eq!(meta.source_url.as_deref(), Some(urls[1].as_str()));
        assert_eq!(meta.etag.as_deref(), Some("\"mirror-tag\""));

        server.await.unwrap();

        // Verify 24h cadence and 30m -> 2h -> 6h backoff schedule.
        let now = Utc::now();
        let mut rt = BlocklistRuntime {
            list_id: "normal".into(),
            updated_at: Some(now - chrono::TimeDelta::hours(25)),
            last_checked_at: Some(now - chrono::TimeDelta::hours(25)),
            size_bytes: Some(1024),
            last_error: None,
            consecutive_failures: 0,
            last_attempt_at: None,
        };
        assert!(
            rt.is_due(now, false),
            "list >= 24h old must be due even when non-empty"
        );
        rt.consecutive_failures = 1;
        rt.last_attempt_at = Some(now);
        assert_eq!(rt.backoff_delta(), chrono::TimeDelta::minutes(30));
        assert!(!rt.is_due(now + chrono::TimeDelta::minutes(29), false));
        assert!(rt.is_due(now + chrono::TimeDelta::minutes(30), false));
        rt.consecutive_failures = 2;
        assert_eq!(rt.backoff_delta(), chrono::TimeDelta::hours(2));
        rt.consecutive_failures = 3;
        assert_eq!(rt.backoff_delta(), chrono::TimeDelta::hours(6));
    }

    #[tokio::test]
    async fn default_overview_matches_dns_defaults_body_and_log_survives_reload() {
        use hickory_proto::rr::{RData, Record, rdata::A};

        let directory = tempfile::tempdir().unwrap();
        let control = DnsControl::start(
            directory.path().into(),
            None,
            "127.0.0.0/8".parse().unwrap(),
            None,
            None,
            false,
            Vec::new(),
        )
        .await
        .unwrap();
        let expected_defaults: serde_json::Value =
            serde_json::from_str(include_str!("../../rust/app-cases/http/dns-defaults.body"))
                .unwrap();
        let actual_defaults = serde_json::to_value(control.snapshot().await).unwrap();
        assert!(
            actual_defaults.get("rewrites").is_none(),
            "empty rewrites must be omitted from GET /api/dns"
        );
        assert!(
            actual_defaults.get("ipv6Guard").is_none(),
            "default ipv6Guard=off must be omitted from GET /api/dns"
        );
        assert!(
            actual_defaults.get("ipv6GuardMode").is_none(),
            "default ipv6GuardMode=off must be omitted from GET /api/dns"
        );
        assert!(
            actual_defaults.get("ipv6DnsMode").is_none(),
            "default ipv6DnsMode must be omitted when ipv6Guard=off"
        );
        assert!(
            actual_defaults.get("directUpstream").is_none(),
            "empty directUpstream must be omitted from GET /api/dns"
        );
        assert!(
            actual_defaults.get("directStatus").is_none(),
            "directStatus must be omitted when directUpstream is empty"
        );
        for (k, v) in expected_defaults.as_object().unwrap() {
            assert_eq!(
                actual_defaults.get(k),
                Some(v),
                "dns-defaults.body key {k} mismatch"
            );
        }
        control.shutdown().await;

        // Verify UDP queries populate log and log persists across Resolver swap in apply().
        let udp_up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = udp_up.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, src)) = udp_up.recv_from(&mut buf).await {
                let req = Message::from_vec(&buf[..len]).unwrap();
                let mut reply = error_reply(&req, ResponseCode::NoError);
                reply.answers.push(Record::from_rdata(
                    req.queries[0].name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
                ));
                udp_up.send_to(&reply.to_vec().unwrap(), src).await.unwrap();
            }
        });

        let dir2 = tempfile::tempdir().unwrap();
        let control2 = DnsControl::start(
            dir2.path().into(),
            Some("127.0.0.1:0".parse().unwrap()),
            "127.0.0.0/8".parse().unwrap(),
            None,
            None,
            false,
            Vec::new(),
        )
        .await
        .unwrap();
        let listen = control2.snapshot().await.listen.unwrap();
        let settings = Settings {
            protocol: "plain".into(),
            primary: upstream_addr.to_string(),
            secondary: String::new(),
            cache: true,
            adblock: false,
            rewrites: vec![self::settings::DnsRewrite {
                domain: "box.lan".into(),
                match_mode: self::settings::RewriteMatch::Exact,
                ip: "192.168.1.50".into(),
            }],
            ..Settings::fallback()
        };
        control2.apply(settings.clone()).await.unwrap();

        let mut req = test_query().unwrap();
        req.queries[0] = Query::query(Name::from_ascii("box.lan.").unwrap(), RecordType::A);
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_sock.connect(listen).await.unwrap();
        client_sock.send(&req.to_vec().unwrap()).await.unwrap();
        let mut buf = [0u8; 512];
        let n = timeout(Duration::from_secs(5), client_sock.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let resp = Message::from_vec(&buf[..n]).unwrap();
        assert_eq!(resp.answers.len(), 1);

        // Apply settings again (swaps Resolver); query log must be preserved!
        let mut settings2 = settings;
        settings2.cache = false;
        control2.apply(settings2).await.unwrap();

        let log_snap = control2.query_log_snapshot(false, None, None, 50);
        assert_eq!(log_snap.total_queries, 1);
        assert_eq!(log_snap.entries.len(), 1);
        assert_eq!(log_snap.entries[0].domain, "box.lan");
        assert_eq!(log_snap.entries[0].outcome, "rewrite");
        assert_eq!(log_snap.entries[0].client, "127.0.0.1");
        assert_eq!(log_snap.entries[0].answer.as_deref(), Some("192.168.1.50"));

        control2.shutdown().await;
        upstream.abort();
    }

    #[tokio::test]
    async fn sync_extra_segments_returns_error_and_preserves_previous_listeners_on_bind_failure() {
        let dir = tempfile::tempdir().unwrap();
        let probe_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let extra_port = probe_tcp.local_addr().unwrap().port();
        drop(probe_tcp);

        let mut control = DnsControl::start(
            dir.path().into(),
            None,
            "127.0.0.0/8".parse().unwrap(),
            None,
            None,
            false,
            Vec::new(),
        )
        .await
        .unwrap();
        // Attach a LanDns handle pointing at our ephemeral port so rebind_extra_listeners binds on it.
        control.lan = Some(Arc::new(LanDns {
            helper: dir.path().join("routehub-dns"),
            listen: SocketAddr::from((Ipv4Addr::LOCALHOST, extra_port)),
            source: "127.0.0.0/8".parse().unwrap(),
            interface: "br0".into(),
        }));

        let first = vec![ExtraLanSegment {
            iface: "br2".into(),
            cidr: "127.0.0.0/8".into(),
            router_ip: "127.0.0.1".into(),
            enabled: true,
        }];
        control.sync_extra_segments(&first).await.unwrap();
        assert_eq!(control.extra_listeners.lock().await.len(), 1);

        // Now try to add a second enabled segment on a non-local IP (192.0.2.99) that cannot bind.
        let failing = vec![
            first[0].clone(),
            ExtraLanSegment {
                iface: "br3".into(),
                cidr: "192.0.2.0/24".into(),
                router_ip: "192.0.2.99".into(),
                enabled: true,
            },
        ];
        let err = control.sync_extra_segments(&failing).await.unwrap_err();
        assert_eq!(err.status, 422);
        // Previous extra listener and extra_segments state MUST be preserved intact.
        assert_eq!(control.extra_listeners.lock().await.len(), 1);
        assert_eq!(
            *control.extra_segments.read().unwrap(),
            first,
            "extra_segments must not advance on bind failure"
        );
        // Verify the preserved TCP listener on 127.0.0.1:extra_port is still accepting connections.
        assert!(
            TcpStream::connect((Ipv4Addr::LOCALHOST, extra_port))
                .await
                .is_ok(),
            "previous extra DNS listener must stay alive after rollback"
        );

        control.shutdown().await;
    }

    #[test]
    fn routehub_dns_cleans_orphan_extra_chains_and_ipv6_jumps_on_remove_and_refresh() {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../module/dns/routehub-dns");
        assert!(script.is_file(), "missing {}", script.display());

        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        let run = tmp.path().join("run");
        let proc_dir = tmp.path().join("proc");
        let db = tmp.path().join("ipt.json");
        let db6 = tmp.path().join("ip6t.json");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&run).unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();

        let owner_pid = 4242u32;
        let owner_dir = proc_dir.join(owner_pid.to_string());
        std::fs::create_dir_all(owner_dir.join("fd")).unwrap();
        std::fs::create_dir_all(owner_dir.join("net")).unwrap();
        std::fs::write(
            owner_dir.join("stat"),
            format!("{owner_pid} (routehub) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 11111 0 0\n"),
        )
        .unwrap();
        std::os::unix::fs::symlink("socket:[77777]", owner_dir.join("fd/3")).unwrap();
        std::os::unix::fs::symlink("socket:[77778]", owner_dir.join("fd/4")).unwrap();
        std::os::unix::fs::symlink("socket:[88888]", owner_dir.join("fd/5")).unwrap();
        std::os::unix::fs::symlink("socket:[88889]", owner_dir.join("fd/6")).unwrap();
        // Port 18955 = 0x4A0B; 192.168.10.1 = 010AA8C0; 192.168.2.1 = 0102A8C0
        std::fs::write(
            owner_dir.join("net/tcp"),
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
               0: 010AA8C0:4A0B 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 77777 1 00000000 100 0 0 10 0\n\
               1: 0102A8C0:4A0B 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 88888 1 00000000 100 0 0 10 0\n",
        )
        .unwrap();
        std::fs::write(
            owner_dir.join("net/udp"),
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
               0: 010AA8C0:4A0B 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 77778 1 00000000 100 0 0 10 0\n\
               1: 0102A8C0:4A0B 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 88889 1 00000000 100 0 0 10 0\n",
        )
        .unwrap();

        let mock_ipt = r#"#!/usr/bin/env python3
import fcntl, json, os, sys
from pathlib import Path
db = Path(os.environ[sys.argv[1]])
args = sys.argv[2:]
if args and args[0] == "-w":
    args = args[1:]
assert args[0] == "-t", args
tname = args[1]
op = args[2]
chain = args[3] if len(args) > 3 else None
rule = args[4:] if len(args) > 4 else []
lock = db.with_suffix(".lock")
with lock.open("w") as lf:
    fcntl.flock(lf, fcntl.LOCK_EX)
    tables = json.loads(db.read_text()) if db.exists() else {
        "nat": {"PREROUTING": [], "OUTPUT": []},
        "filter": {"INPUT": [], "FORWARD": [], "OUTPUT": []},
    }
    table = tables.setdefault(tname, {})
    if op == "-S":
        if chain is None:
            for ch, rules in table.items():
                if ch in ("INPUT", "FORWARD", "OUTPUT", "PREROUTING"):
                    print(f"-P {ch} ACCEPT")
                else:
                    print(f"-N {ch}")
                for r in rules:
                    print("-A", ch, *r)
            sys.exit(0)
        if chain not in table:
            sys.exit(1)
        print(f"-P {chain} ACCEPT" if chain in ("INPUT", "FORWARD", "OUTPUT", "PREROUTING") else f"-N {chain}")
        for r in table[chain]:
            print("-A", chain, *r)
        sys.exit(0)
    elif op == "-N":
        if chain in table: sys.exit(1)
        table[chain] = []
    elif op == "-F":
        if chain not in table: sys.exit(1)
        table[chain] = []
    elif op == "-X":
        if chain not in table or table[chain]: sys.exit(1)
        del table[chain]
    elif op == "-C":
        if chain not in table: sys.exit(1)
        sys.exit(0 if rule in table[chain] else 1)
    elif op == "-A":
        if chain not in table: sys.exit(1)
        table[chain].append(rule)
    elif op == "-I":
        if chain not in table: sys.exit(1)
        pos = 1
        if rule and rule[0].isdigit():
            pos = int(rule[0])
            rule = rule[1:]
        table[chain].insert(max(0, pos - 1), rule)
    elif op == "-D":
        if chain not in table or rule not in table[chain]:
            sys.exit(1)
        table[chain].remove(rule)
    else:
        raise RuntimeError(f"unsupported op {args}")
    db.write_text(json.dumps(tables))
"#;
        let ipt_py = bin.join("mock_ipt.py");
        std::fs::write(&ipt_py, mock_ipt).unwrap();
        std::fs::set_permissions(&ipt_py, std::fs::Permissions::from_mode(0o755)).unwrap();

        for (name, env_var) in [("iptables", "MOCK_IPT4"), ("ip6tables", "MOCK_IPT6")] {
            let wrapper = bin.join(name);
            std::fs::write(
                &wrapper,
                format!(
                    "#!/bin/sh\nexec python3 '{}' {env_var} \"$@\"\n",
                    ipt_py.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        // Mock ip, flock, and ls (for lock_state root ownership check in non-root test env)
        let mock_ip = bin.join("ip");
        std::fs::write(
            &mock_ip,
            "#!/bin/sh\ncase \"$*\" in\n  *br0*) printf '2: br0 inet 192.168.10.1/24 brd 192.168.10.255 scope global br0\\n' ;;\n  *br2*) printf '3: br2 inet 192.168.2.1/24 brd 192.168.2.255 scope global br2\\n' ;;\nesac\n",
        )
        .unwrap();
        std::fs::set_permissions(&mock_ip, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mock_flock = bin.join("flock");
        std::fs::write(&mock_flock, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&mock_flock, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mock_ls = bin.join("ls");
        std::fs::write(
            &mock_ls,
            "#!/bin/sh\nif [ \"$1\" = \"-ldn\" ]; then\n  printf 'drwx------ 2 0 0 64 Jan 1 00:00 %s\\n' \"$2\"\n  exit 0\nfi\nexec /bin/ls \"$@\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&mock_ls, std::fs::Permissions::from_mode(0o755)).unwrap();

        let path_env = format!("{}:/usr/bin:/bin", bin.display());
        let run_dns = |args: &[&str], extra: &str| {
            std::process::Command::new("sh")
                .arg(&script)
                .args(args)
                .env("ROUTEHUB_DNS_RUN", &run)
                .env("ROUTEHUB_DNS_PROC", &proc_dir)
                .env("ROUTEHUB_DNS_PATH", &path_env)
                .env("ROUTEHUB_DNS_EXTRA_SEGMENTS", extra)
                .env("MOCK_IPT4", &db)
                .env("MOCK_IPT6", &db6)
                .output()
                .unwrap()
        };

        // 1. Start with br2 extra segment and ipv6_guard=all-external
        let out1 = run_dns(
            &[
                "start",
                "br0",
                "192.168.10.0/24",
                "192.168.10.1",
                "18955",
                "4242",
                "all-external",
            ],
            "br2:192.168.2.0/24:192.168.2.1",
        );
        assert!(
            out1.status.success(),
            "start with br2 failed: {}",
            String::from_utf8_lossy(&out1.stderr)
        );
        let t4: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&db).unwrap()).unwrap();
        let t6: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&db6).unwrap()).unwrap();
        assert!(t4["nat"].get("RH_DNS_LAN_br2").is_some());
        assert_eq!(t6["filter"]["INPUT"].as_array().unwrap().len(), 4);
        assert_eq!(t6["filter"]["FORWARD"].as_array().unwrap().len(), 4);
        let st1 = run_dns(&["status"], "");
        assert_eq!(String::from_utf8_lossy(&st1.stdout).trim(), "active");

        // 2. Re-run start (idempotent branch) with br2 REMOVED -> must delete RH_DNS_LAN_br2 AND br2 ip6tables jumps!
        let out2 = run_dns(
            &[
                "start",
                "br0",
                "192.168.10.0/24",
                "192.168.10.1",
                "18955",
                "4242",
                "all-external",
            ],
            "",
        );
        assert!(
            out2.status.success(),
            "idempotent start removing br2 failed: {}",
            String::from_utf8_lossy(&out2.stderr)
        );
        let t4_after: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&db).unwrap()).unwrap();
        let t6_after: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&db6).unwrap()).unwrap();
        assert!(
            t4_after["nat"].get("RH_DNS_LAN_br2").is_none(),
            "orphan RH_DNS_LAN_br2 chain must be removed"
        );
        assert_eq!(
            t6_after["filter"]["INPUT"].as_array().unwrap().len(),
            2,
            "removed br2 ip6tables INPUT jumps must be cleaned up"
        );
        assert_eq!(
            t6_after["filter"]["FORWARD"].as_array().unwrap().len(),
            2,
            "removed br2 ip6tables FORWARD jumps must be cleaned up"
        );
        let st2 = run_dns(&["status"], "");
        assert_eq!(String::from_utf8_lossy(&st2.stdout).trim(), "active");

        // 3. Inject orphan RH_DNS_LAN_br9 chain -> status must report degraded, refresh must clean it up!
        let mut t4_mut: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&db).unwrap()).unwrap();
        t4_mut["nat"]["RH_DNS_LAN_br9"] = serde_json::json!([]);
        std::fs::write(&db, serde_json::to_string(&t4_mut).unwrap()).unwrap();
        let st3 = run_dns(&["status"], "");
        assert_eq!(String::from_utf8_lossy(&st3.stdout).trim(), "degraded");
        let ref1 = run_dns(&["refresh"], "");
        assert!(ref1.status.success());
        let t4_cleaned: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&db).unwrap()).unwrap();
        assert!(t4_cleaned["nat"].get("RH_DNS_LAN_br9").is_none());

        // 4. Inject orphan br9 ip6tables jump -> status must report degraded, refresh must clean it up!
        let mut t6_mut: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&db6).unwrap()).unwrap();
        t6_mut["filter"]["INPUT"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!([
                "-i",
                "br9",
                "-p",
                "udp",
                "--dport",
                "53",
                "-j",
                "RH_DNS_LAN6"
            ]));
        std::fs::write(&db6, serde_json::to_string(&t6_mut).unwrap()).unwrap();
        let st4 = run_dns(&["status"], "");
        assert_eq!(String::from_utf8_lossy(&st4.stdout).trim(), "degraded");
        let ref2 = run_dns(&["refresh"], "");
        assert!(ref2.status.success());
        let t6_cleaned: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&db6).unwrap()).unwrap();
        assert_eq!(t6_cleaned["filter"]["INPUT"].as_array().unwrap().len(), 2);

        // Stop cleans up cleanly (and stops any background watch process via state removal)
        let stop = run_dns(&["stop"], "");
        assert!(stop.status.success());
    }
}
