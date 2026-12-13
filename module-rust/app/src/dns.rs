mod resolver;
mod settings;

use std::{
    borrow::Cow,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result, bail, ensure};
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

pub use self::settings::{SETTINGS_LIMIT, Settings};
use self::{
    resolver::{
        Exchange, Resolver, ResolverStatus, error_reply, has_answer, parse_plain_target, plain,
        probe_upstream_health, read_frame, test_query, udp_wire, write_frame,
    },
    settings::{BLOCKLIST_LIMIT, Blocklist, asset},
};

pub const PROBE_LIMIT: usize = 3072;
const UPSTREAM_LISTS: [&str; 2] = [
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/",
    "https://hagezi-mirror.dnsbunker.org/wildcard/",
];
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
    error: Option<&'static str>,
    #[serde(flatten)]
    status: ResolverStatus,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProbeInput {
    pub protocol: String,
    pub primary: String,
    pub secondary: String,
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

    async fn apply(&self, enabled: bool) -> Result<()> {
        let mut command = Command::new(&self.helper);
        command
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if enabled {
            command
                .arg("start")
                .arg(&self.interface)
                .arg(self.source.to_string())
                .arg(self.listen.ip().to_string())
                .arg(self.listen.port().to_string())
                .arg(std::process::id().to_string());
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
}

impl Core {
    fn resolver(&self) -> Arc<Resolver> {
        Arc::clone(&self.resolver.read().expect("DNS resolver"))
    }

    async fn resolve(&self, query: &Message) -> Message {
        let resolver = self.resolver();
        timeout(QUERY_TIMEOUT, resolver.resolve(&self.exchange, query))
            .await
            .unwrap_or_else(|_| error_reply(query, ResponseCode::ServFail))
    }
}

pub struct DnsControl {
    path: PathBuf,
    core: Arc<Core>,
    listen: Option<SocketAddr>,
    listener_error: bool,
    lan: Option<Arc<LanDns>>,
    lan_active: Arc<AtomicBool>,
    lan_start_failed: Arc<AtomicBool>,
    boot_error: Arc<RwLock<Option<&'static str>>>,
    updates: Arc<Mutex<()>>,
    probes: Semaphore,
    listeners: Vec<JoinHandle<()>>,
}

impl DnsControl {
    pub async fn start(
        data_dir: PathBuf,
        listen: Option<SocketAddr>,
        allowed: IpNet,
        lan: Option<LanDns>,
    ) -> Result<Self> {
        let path = data_dir.join("dns.json");
        let (settings, blocklist, boot_error, missing_list) = spawn_blocking({
            let path = path.clone();
            move || bootstrap(&path)
        })
        .await?;
        let enable_lan = settings.lan;
        let core = Arc::new(Core {
            resolver: RwLock::new(Arc::new(Resolver::new(settings, blocklist, None))),
            exchange: Exchange::new()?,
        });
        let mut control = Self {
            path,
            core,
            listen,
            listener_error: false,
            lan: None,
            lan_active: Arc::new(AtomicBool::new(false)),
            lan_start_failed: Arc::new(AtomicBool::new(false)),
            boot_error: Arc::new(RwLock::new(boot_error)),
            updates: Arc::new(Mutex::new(())),
            probes: Semaphore::new(2),
            listeners: Vec::new(),
        };
        if let Some(listen) = listen {
            match control.bind(listen, allowed).await {
                Ok(actual) => control.listen = Some(actual),
                Err(_) => control.listener_error = true,
            }
        }
        if let Some(lan) = lan {
            if control.listen.is_some()
                && !control.listener_error
                && (control.listen == Some(lan.listen)
                    || control.bind(lan.listen, lan.source).await.is_ok())
            {
                let previous = control.core.resolver();
                *control.core.resolver.write().expect("DNS resolver") = Arc::new(Resolver::new(
                    previous.settings.clone(),
                    Arc::clone(&previous.blocklist),
                    Some(lan.native()),
                ));
                control.lan = Some(Arc::new(lan));
                if enable_lan {
                    let health =
                        probe_upstream_health(&control.core.exchange, &previous.settings).await;
                    let upstream_ok = health.any_ok();
                    control.core.resolver().seed_health(health);
                    if !upstream_ok || control.apply_lan(true).await.is_err() {
                        control.lan_start_failed.store(true, Ordering::Release);
                    }
                } else {
                    let _ = control.apply_lan(false).await;
                }
            } else {
                let _ = lan.apply(false).await;
            }
        }
        if missing_list {
            control.listeners.push(tokio::spawn(reconcile_blocklist(
                control.path.clone(),
                Arc::clone(&control.core),
                Arc::clone(&control.boot_error),
                Arc::clone(&control.updates),
            )));
        }
        control.listeners.push(tokio::spawn(reconcile_loop(
            control.path.clone(),
            Arc::clone(&control.core),
            control.lan.clone(),
            Arc::clone(&control.lan_active),
            Arc::clone(&control.lan_start_failed),
            Arc::clone(&control.boot_error),
            Arc::clone(&control.updates),
        )));
        Ok(control)
    }

    async fn bind(&mut self, listen: SocketAddr, allowed: IpNet) -> Result<SocketAddr> {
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
            allowed,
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
        Overview {
            settings: resolver.settings.clone(),
            enabled: self.listen.is_some() && !self.listener_error,
            listen: self.listen,
            lan_listen: self.lan.as_ref().map(|lan| lan.listen),
            lan_available: self.lan.is_some(),
            lan_active,
            blocklist_entries: resolver.blocklist.len(),
            sample_blocked: resolver.sample_blocked(),
            error,
            status: resolver.status(),
        }
    }

    async fn apply_lan(&self, enabled: bool) -> Result<(), DnsError> {
        if let Some(lan) = &self.lan {
            lan.apply(enabled).await.map_err(|error| {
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
        Ok(())
    }

    fn check_not_self_listener(&self, settings: &Settings) -> Result<(), DnsError> {
        if settings.protocol != "plain" {
            return Ok(());
        }
        for endpoint in [&settings.primary, &settings.secondary] {
            if endpoint.is_empty() {
                continue;
            }
            let addr = parse_plain_target(endpoint)
                .map_err(|_| DnsError::new(400, "некорректный адрес DNS-сервера"))?;
            let ip = addr.ip().to_canonical();
            let port = addr.port();
            let matches_listen = self.listen.is_some_and(|listen| {
                listen.port() == port && (listen.ip() == ip || ip.is_loopback())
            });
            let matches_lan = self.lan.as_ref().is_some_and(|lan| {
                lan.listen.port() == port && (lan.listen.ip() == ip || ip.is_loopback())
            });
            if matches_listen || matches_lan {
                return Err(DnsError::new(
                    400,
                    "нельзя указать собственный порт слушателя RouteHub в качестве внешнего DNS",
                ));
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
            || (next.lan && !was_lan_before);
        let upstream_health = if need_upstream_check {
            let health = probe_upstream_health(&self.core.exchange, &next).await;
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
            Some(Arc::default())
        } else if current_before.settings.adblock
            && next.lists == current_before.settings.lists
            && !current_before.blocklist.is_empty()
        {
            None
        } else {
            let list = load_blocklist(&self.core.exchange, &self.path, &next.lists[0])
                .await
                .map_err(|_| DnsError::new(422, LIST_ERROR))?;
            Some(list)
        };

        let _guard = self.updates.lock().await;
        let current = self.core.resolver();
        let previous = &current.settings;
        let was_lan = self.lan_active.load(Ordering::Acquire);
        if !Arc::ptr_eq(&current, &current_before) || was_lan != was_lan_before {
            return Err(DnsError::new(
                409,
                "Настройки DNS изменились во время сохранения, повторите операцию",
            ));
        }
        let blocklist = match fetched_blocklist {
            Some(list) => list,
            None if previous.adblock
                && next.lists == previous.lists
                && !current.blocklist.is_empty() =>
            {
                Arc::clone(&current.blocklist)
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
        if next.lan != was_lan || (next.lan && !live_lan) {
            self.apply_lan(next.lan).await?;
        } else if !next.lan
            && let Some(lan) = &self.lan
            && lan.active().await
        {
            self.apply_lan(false).await?;
        }
        if pending.persist(&self.path).is_err() {
            if next.lan != was_lan {
                let _ = self.apply_lan(was_lan).await;
            }
            return Err(DnsError::new(422, "не удалось применить настройки DNS"));
        }

        let active_list = next.adblock.then(|| next.lists[0].clone());
        let dir_path = self.path.clone();
        let _ =
            spawn_blocking(move || cleanup_unused_blocklists(&dir_path, active_list.as_deref()))
                .await;

        self.lan_start_failed.store(false, Ordering::Release);
        *self.boot_error.write().expect("DNS status") = None;
        let resolver = Resolver::new(next, blocklist, current.native);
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
            ..Settings::default()
        }
        .validate()
        .map_err(|error| DnsError::new(400, error.to_string()))?;
        self.check_not_self_listener(&settings)?;
        let primary = self.probe("primary", &settings.protocol, &settings.primary);
        let listener = self.probe_listener();
        let lan = self.probe_lan();
        let adblock = self.probe_adblock();
        if settings.secondary.is_empty() {
            let (p, l, ln, ab) = tokio::join!(primary, listener, lan, adblock);
            return Ok(vec![p, l, ln, ab]);
        }
        let secondary = self.probe("secondary", &settings.protocol, &settings.secondary);
        let (p, s, l, ln, ab) = tokio::join!(primary, secondary, listener, lan, adblock);
        Ok(vec![p, s, l, ln, ab])
    }

    async fn probe(&self, role: &'static str, protocol: &str, endpoint: &str) -> Probe {
        let started = Instant::now();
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
            let _ = self.apply_lan(false).await;
        }
        for listener in &self.listeners {
            listener.abort();
        }
    }
}

impl Drop for DnsControl {
    fn drop(&mut self) {
        for listener in &self.listeners {
            listener.abort();
        }
    }
}

async fn load_blocklist(exchange: &Exchange, dns_path: &Path, id: &str) -> Result<Arc<Blocklist>> {
    let path = dns_path.with_file_name(format!("dns-hagezi-{id}.txt"));
    let fresh = path
        .metadata()
        .and_then(|meta| meta.modified())
        .is_ok_and(|created| {
            SystemTime::now()
                .duration_since(created)
                .unwrap_or_default()
                < Duration::from_secs(86_400)
        });
    if fresh && let Ok(list) = read_list(path.clone()).await {
        return Ok(list);
    }
    let name = asset(id).context("неизвестный список DNS")?;
    for source in UPSTREAM_LISTS {
        let download = timeout(
            Duration::from_secs(8),
            download_list(exchange, path.clone(), &format!("{source}{name}")),
        )
        .await;
        if let Ok(Ok(list)) = download {
            return Ok(list);
        }
    }
    read_list(path).await
}

async fn download_list(exchange: &Exchange, path: PathBuf, url: &str) -> Result<Arc<Blocklist>> {
    let mut response = exchange.http.get(url).send().await?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "не удалось загрузить выбранный список HaGeZi"
    );
    ensure!(
        response
            .content_length()
            .is_none_or(|size| size <= BLOCKLIST_LIMIT),
        "некорректный файл HaGeZi"
    );
    let pending = tempfile::Builder::new()
        .prefix(".dns-list-")
        .tempfile_in(path.parent().unwrap_or(Path::new(".")))?;
    let mut file = tokio::fs::File::from_std(pending.reopen()?);
    let mut size = 0;
    while let Some(chunk) = response.chunk().await? {
        size += chunk.len() as u64;
        ensure!(size <= BLOCKLIST_LIMIT, "некорректный файл HaGeZi");
        file.write_all(&chunk).await?;
    }
    file.sync_all().await?;
    drop(file);
    spawn_blocking(move || {
        let list = Blocklist::read(pending.path())?;
        pending.persist(path)?;
        Ok(Arc::new(list))
    })
    .await?
}

fn cleanup_unused_blocklists(dns_path: &Path, active_id: Option<&str>) {
    let Some(dir) = dns_path.parent() else {
        return;
    };
    let active_name = active_id.map(|id| format!("dns-hagezi-{id}.txt"));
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
        if name.starts_with("dns-hagezi-")
            && name.ends_with(".txt")
            && active_name.as_deref() != Some(name)
        {
            let _ = std::fs::remove_file(path);
        }
    }
}

async fn reconcile_blocklist(
    dns_path: PathBuf,
    core: Arc<Core>,
    boot_error: Arc<RwLock<Option<&'static str>>>,
    updates: Arc<Mutex<()>>,
) {
    let list_id = {
        let current = core.resolver();
        if !current.settings.adblock || !current.blocklist.is_empty() {
            return;
        }
        current.settings.lists[0].clone()
    };
    let Ok(list) = load_blocklist(&core.exchange, &dns_path, &list_id).await else {
        return;
    };
    let _guard = updates.lock().await;
    let current = core.resolver();
    if !current.settings.adblock
        || current.settings.lists[0] != list_id
        || !current.blocklist.is_empty()
    {
        return;
    }
    let next = Resolver::new(current.settings.clone(), list, current.native);
    next.copy_health_from(&current);
    *core.resolver.write().expect("DNS resolver") = Arc::new(next);
    let mut err = boot_error.write().expect("DNS status");
    if *err == Some(BOOT_LIST_ERROR) {
        *err = None;
    }
}

async fn reconcile_loop(
    dns_path: PathBuf,
    core: Arc<Core>,
    lan: Option<Arc<LanDns>>,
    lan_active: Arc<AtomicBool>,
    lan_start_failed: Arc<AtomicBool>,
    boot_error: Arc<RwLock<Option<&'static str>>>,
    updates: Arc<Mutex<()>>,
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
                    let health = probe_upstream_health(&core.exchange, &current.settings).await;
                    let upstream_ok = health.any_ok();
                    current.seed_health(health);
                    if upstream_ok && let Ok(_guard) = updates.try_lock() {
                        let latest = core.resolver();
                        if latest.settings.lan
                            && !lan.active().await
                            && lan.apply(true).await.is_ok()
                        {
                            lan_active.store(true, Ordering::Release);
                            lan_start_failed.store(false, Ordering::Release);
                        }
                    }
                }
            }
        }
        reconcile_blocklist(
            dns_path.clone(),
            Arc::clone(&core),
            Arc::clone(&boot_error),
            Arc::clone(&updates),
        )
        .await;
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

fn allowed_client(source: SocketAddr, allowed: IpNet, listen: SocketAddr) -> bool {
    // A service bound to loopback is for router-originated traffic.
    if listen.ip().is_loopback() {
        source.ip().is_loopback()
    } else {
        allowed.contains(&source.ip().to_canonical())
    }
}

async fn serve_udp(socket: UdpSocket, allowed: IpNet, core: Arc<Core>, permits: Arc<Semaphore>) {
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
                if !allowed_client(source, allowed, listen) { continue; }
                let Ok(query) = Message::from_vec(&packet[..n]) else { continue };
                if let Ok(permit) = Arc::clone(&permits).try_acquire_owned() {
                    let socket = Arc::clone(&socket);
                    let core = Arc::clone(&core);
                    tasks.spawn(async move {
                        let _permit = permit;
                        let answer = core.resolve(&query).await;
                        if let Ok(wire) = udp_wire(&answer, &query) {
                            let _ = socket.send_to(&wire, source).await;
                        }
                    });
                } else {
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
    allowed: IpNet,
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
                if !allowed_client(source, allowed, listen) { continue; }
                if let Ok(permit) = Arc::clone(&permits).try_acquire_owned() {
                    let core = Arc::clone(&core);
                    tasks.spawn(async move {
                        let _permit = permit;
                        let _ = tcp_queries(stream, core).await;
                    });
                }
            }
        }
    }
}

async fn tcp_queries(mut stream: TcpStream, core: Arc<Core>) -> Result<()> {
    loop {
        let packet = timeout(Duration::from_secs(4), read_frame(&mut stream)).await??;
        let query = Message::from_vec(&packet)?;
        let answer = core.resolve(&query).await;
        timeout(QUERY_TIMEOUT, write_frame(&mut stream, &answer.to_vec()?)).await??;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::{Name, RecordType};
    use std::fs;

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
        let size = timeout(Duration::from_secs(2), udp.recv(&mut packet))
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
        let response = timeout(Duration::from_secs(2), read_frame(&mut tcp))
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
        )
        .await
        .unwrap();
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
        };
        let mut out = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
        serde_json::to_writer(&mut out, &saved).unwrap();
        out.persist(directory.path().join("dns.json")).unwrap();

        let control = DnsControl::start(
            directory.path().into(),
            Some("127.0.0.1:0".parse().unwrap()),
            "127.0.0.0/8".parse().unwrap(),
            None,
        )
        .await
        .unwrap();

        let snap = control.snapshot().await;
        assert!(snap.sample_blocked);

        // Saving with lan=true while lan_available=false and previous.lan=true normalizes lan=false.
        let switch_to_pro = Settings {
            lists: vec!["pro".into()],
            ..saved.clone()
        };
        let after_pro = control.apply(switch_to_pro).await.unwrap();
        assert!(!after_pro.settings.lan);
        assert!(after_pro.sample_blocked);
        assert!(!directory.path().join("dns-hagezi-normal.txt").exists());
        assert!(directory.path().join("dns-hagezi-pro.txt").exists());

        // Test endpoint returns upstream + listener + lan + adblock probes.
        let probes = control
            .test(ProbeInput {
                protocol: "plain".into(),
                primary: upstream_addr.to_string(),
                secondary: String::new(),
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
}
