use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use tempfile::NamedTempFile;
use tokio::{process::Command, time::timeout};

use crate::runtime::Selected;

const TRIAL_BIT: u32 = 0x02000000;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const TEST_BIT: u32 = 0x00100000;

const STRATEGIES: [&str; 4] = ["custom", "variant-1", "variant-2", "variant-3"];
const SERVICES: [&str; 2] = ["youtube", "discord"];

pub const YOUTUBE_DOMAINS: &str = "youtube.com,youtu.be,youtube-nocookie.com,googlevideo.com,ytimg.com,youtubei.googleapis.com,yt3.ggpht.com,ggpht.com,wide-youtube.l.google.com,youtube.googleapis.com,withyoutube.com,jnn-pa.googleapis.com";
pub const DISCORD_DOMAINS: &str = "discord.com,discordapp.com,discordapp.net,discord.gg,discord.media,discord.co,discord.dev,discord.gift,discord.gifts,discordcdn.com,dis.gd,discord-attachments-uploads-prd.storage.googleapis.com,hammerandchisel.ssl.zendesk.com";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZapretCounters {
    pub packets: u64,
    pub bytes: u64,
    pub queue_seq: u64,
    pub diag_packets: u64,
    pub packets_seen: bool,
    pub mode: String,
    pub udp_reachable: bool,
}

impl ZapretCounters {
    pub fn from_raw(
        packets: u64,
        bytes: u64,
        queue_seq: u64,
        diag_packets: u64,
        mode: String,
        udp_reachable: bool,
    ) -> Self {
        Self {
            packets,
            bytes,
            queue_seq,
            diag_packets,
            packets_seen: packets > 0,
            mode,
            udp_reachable,
        }
    }
}

pub struct Zapret {
    helper_dir: PathBuf,
    data_dir: PathBuf,
    probe_slot: tokio::sync::Semaphore,
}

impl Zapret {
    pub fn new(helper_dir: PathBuf, data_dir: PathBuf) -> Self {
        Self {
            helper_dir,
            data_dir,
            probe_slot: tokio::sync::Semaphore::new(1),
        }
    }

    pub fn strategy_known(id: &str) -> bool {
        STRATEGIES.contains(&id)
    }

    pub fn has_strategy(&self, service: &str, id: &str) -> bool {
        self.strategy(service, id).is_ok_and(|data| {
            if id == "custom" {
                data.lines().any(|line| line.starts_with("--lua-desync="))
            } else {
                parse_managed(&data).is_ok()
            }
        })
    }

    pub fn strategies(&self) -> Vec<Value> {
        STRATEGIES
            .into_iter()
            .filter_map(|id| {
                let services: Vec<_> = SERVICES
                    .into_iter()
                    .filter(|service| self.has_strategy(service, id))
                    .collect();
                if services.is_empty() {
                    return None;
                }
                let label = if let Some(number) = id.strip_prefix("variant-") {
                    format!("Конфигурация {number}")
                } else {
                    "Локальная конфигурация".into()
                };
                Some(json!({"id":id,"label":label,"services":services}))
            })
            .collect()
    }

    pub async fn capability(&self) -> bool {
        matches!(
            self.read_helper("capability")
                .await
                .as_deref()
                .map(str::trim),
            Some("connbytes" | "userspace")
        )
    }

    pub async fn engine_status(&self) -> &'static str {
        let output = self.read_helper("status").await;
        match output
            .as_deref()
            .and_then(|line| line.split_whitespace().next())
        {
            Some("inactive") => "inactive",
            Some("running") => "running",
            Some("degraded") => "degraded",
            _ => "unknown",
        }
    }

    pub async fn engine_version(&self) -> Option<String> {
        let output = self.read_helper("engine-version").await?;
        let (_, details) = output.lines().next()?.split_once(" version ")?;
        let version = details.split_whitespace().next()?;
        (version.len() <= 32
            && version.strip_prefix('v').is_some_and(|number| {
                number.starts_with(|c: char| c.is_ascii_digit())
                    && number
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b".+-".contains(&c))
            }))
        .then(|| version.to_owned())
    }

    pub async fn counters(&self, lan_mode: &str) -> Option<ZapretCounters> {
        let udp_reachable = lan_mode == "tproxy";
        timeout(Duration::from_millis(800), async {
            if let Ok(output) = self.helper("counters").output().await
                && output.status.success()
                && let Ok(text) = std::str::from_utf8(&output.stdout)
                && let Some(parsed) = parse_counters_kv(text, udp_reachable)
            {
                return Some(parsed);
            }
            let custom_path = std::env::var_os("ROUTEHUB_ZAPRET_PATH");
            self.counters_direct_with_path(udp_reachable, custom_path.as_deref())
                .await
        })
        .await
        .ok()
        .flatten()
    }

    async fn counters_direct_with_path(
        &self,
        udp_reachable: bool,
        custom_path: Option<&std::ffi::OsStr>,
    ) -> Option<ZapretCounters> {
        let (queue, ipv6, state_mode) = self.read_runtime_hint();
        let (out4, out6) = if ipv6 {
            tokio::join!(
                read_iptables_chain("iptables", custom_path),
                read_iptables_chain("ip6tables", custom_path),
            )
        } else {
            (read_iptables_chain("iptables", custom_path).await, None)
        };

        let mut packets = 0u64;
        let mut bytes = 0u64;
        let mut diag_packets = 0u64;
        let mut chain_present = false;

        if let Some(text) = out4 {
            chain_present = true;
            let (p, b, d) = parse_iptables_counters(&text);
            packets = packets.saturating_add(p);
            bytes = bytes.saturating_add(b);
            diag_packets = d;
        }
        if let Some(text) = out6 {
            chain_present = true;
            let (p, b, _) = parse_iptables_counters(&text);
            packets = packets.saturating_add(p);
            bytes = bytes.saturating_add(b);
        }

        if !chain_present {
            return None;
        }

        let proc_dir = std::env::var_os("ROUTEHUB_ZAPRET_PROC")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/proc"));
        let queue_seq = queue_seq_at(&proc_dir, queue).unwrap_or(0);
        let mode = if let Some(mode) = state_mode {
            mode
        } else {
            detect_queue_mode(&proc_dir)
        };

        Some(ZapretCounters::from_raw(
            packets,
            bytes,
            queue_seq,
            diag_packets,
            mode,
            udp_reachable,
        ))
    }

    fn read_runtime_hint(&self) -> (u16, bool, Option<String>) {
        let mut queue = 314u16;
        let mut ipv6 = false;
        let mut mode = None;

        if let Ok(conf) = std::fs::read_to_string(self.data_dir.join("zapret.conf")) {
            for line in conf.lines() {
                if let Some((key, val)) = line.split_once('=') {
                    match key.trim() {
                        "QUEUE" => {
                            if let Ok(q) = val.trim().parse::<u16>() {
                                queue = q;
                            }
                        }
                        "IPV6" => ipv6 = val.trim() == "1",
                        _ => {}
                    }
                }
            }
        }

        let state_dir = std::env::var_os("ROUTEHUB_ZAPRET_RUN")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/var/run/routehub-zapret"));
        if let Ok(state) = std::fs::read_to_string(state_dir.join("child")) {
            let fields: Vec<_> = state.split_whitespace().collect();
            if fields.len() >= 4
                && let Ok(pid) = fields[0].parse::<i32>()
                && pid > 1
                // SAFETY: kill(pid, 0) only probes process liveness without sending a signal.
                && unsafe { libc::kill(pid, 0) } == 0
            {
                if let Ok(q) = fields[2].parse::<u16>() {
                    queue = q;
                }
                ipv6 = fields[3] == "1";
                if let Some(m) = fields.get(4)
                    && matches!(*m, "connbytes" | "userspace")
                {
                    mode = Some((*m).to_owned());
                }
            }
        }

        (queue, ipv6, mode)
    }

    async fn read_helper(&self, action: &str) -> Option<String> {
        let response = timeout(Duration::from_millis(800), self.helper(action).output())
            .await
            .ok()?
            .ok()?;
        if response.status.success() {
            String::from_utf8(response.stdout).ok()
        } else {
            None
        }
    }

    pub fn validate(&self, selection: &Selected) -> Result<()> {
        self.args(selection, None).map(|_| ())
    }

    pub async fn select(&self, before: &Selected, after: &Selected) -> Result<()> {
        if !before.zapret_differs(after) {
            return Ok(());
        }
        if !after.zapret_active() {
            return self.run("stop", after, None).await;
        }
        self.run("check", after, None).await?;
        if before.zapret_active() {
            self.run("stop", before, None).await?;
        }
        if let Err(error) = self.run("start", after, None).await {
            if before.zapret_active() {
                self.run("start", before, None)
                    .await
                    .context("не удалось восстановить прежнюю стратегию Zapret")?;
            } else {
                let _ = self.run("stop", before, None).await;
            }
            return Err(error);
        }
        Ok(())
    }

    async fn run(
        &self,
        action: &str,
        selection: &Selected,
        trial: Option<(&str, &str)>,
    ) -> Result<()> {
        let mut command = self.helper(action);
        let args = if action == "stop" {
            Vec::new()
        } else {
            self.args(selection, trial)?
        };
        let mut file = None;
        if !args.is_empty() && action != "stop" {
            let mut staged = NamedTempFile::new()?;
            for arg in &args {
                writeln!(staged, "{arg}")?;
            }
            command
                .env("ROUTEHUB_ZAPRET_ARGS", staged.path())
                .env("ROUTEHUB_ZAPRET_MANAGED", "1");
            file = Some(staged);
        }
        let output = timeout(Duration::from_secs(8), command.output())
            .await
            .context("Zapret не ответил вовремя")??;
        drop(file);
        ensure!(
            output.status.success()
                && !(action == "check" && output.stdout.as_slice().trim_ascii() == b"disabled"),
            "Zapret не подтвердил готовность выбранной стратегии"
        );
        Ok(())
    }

    pub async fn cleanup_trial(&self) -> Result<()> {
        let output = timeout(Duration::from_secs(6), self.helper("trial-stop").output())
            .await
            .context("Zapret не ответил при очистке пробной очереди")??;
        ensure!(
            output.status.success(),
            "Не удалось очистить пробную очередь Zapret"
        );
        Ok(())
    }

    async fn run_trial(&self, action: &str, service: &str, id: &str) -> Result<()> {
        let args = self.trial_args(service, id)?;
        let mut command = self.helper(action);
        let mut staged = NamedTempFile::new()?;
        for arg in &args {
            writeln!(staged, "{arg}")?;
        }
        command
            .env("ROUTEHUB_ZAPRET_ARGS", staged.path())
            .env("ROUTEHUB_ZAPRET_MANAGED", "1");
        let output = timeout(Duration::from_secs(8), command.output())
            .await
            .context("Zapret не ответил вовремя")??;
        drop(staged);
        ensure!(
            output.status.success()
                && !(action == "trial-check"
                    && output.stdout.as_slice().trim_ascii() == b"disabled"),
            "Zapret не подтвердил готовность пробной стратегии"
        );
        Ok(())
    }

    pub async fn check_ready(&self, choice: &Selected) -> Result<()> {
        self.run("check", choice, None).await
    }

    pub async fn test(&self, service: &str) -> Result<Value, ()> {
        let _permit = self.probe_slot.try_acquire().map_err(|_| ())?;
        let mut result = self
            .test_marked_via(service, 0, Duration::from_secs(7), "diagnostic")
            .await;
        result["zeroInterruption"] = json!(true);
        Ok(result)
    }

    pub async fn auto(
        &self,
        selected: &Selected,
        service: &str,
    ) -> Result<(Vec<Value>, Option<String>)> {
        let _permit = self
            .probe_slot
            .try_acquire()
            .context("Дождитесь завершения текущей проверки Zapret")?;
        ensure!(
            !(selected.youtube && selected.youtube_strategy == "custom"
                || selected.discord && selected.discord_strategy == "custom"),
            "для проверки отдельных конфигураций отключите общий локальный профиль Zapret"
        );
        let started = std::time::Instant::now();
        let mut outcomes = Vec::new();
        let mut best = None;
        // Zero-interruption parallel trial on queue 315: active queue 314 is NEVER stopped.
        for id in STRATEGIES.into_iter().filter(|id| *id != "custom") {
            if started.elapsed() >= Duration::from_secs(23) {
                outcomes.push(json!({"id":id,"status":"canceled","zeroInterruption":true,"message":"Проверка завершилась до запуска варианта."}));
                continue;
            }
            if !self.has_strategy(service, id) {
                outcomes.push(json!({"id":id,"status":"unavailable","zeroInterruption":true,"message":"Файл стратегии не установлен."}));
                continue;
            }
            if let Err(error) = self.run_trial("trial-check", service, id).await {
                outcomes.push(json!({"id":id,"status":"unavailable","zeroInterruption":true,"message":error.to_string()}));
                continue;
            }
            let mut outcome = if self.run_trial("trial-start", service, id).await.is_ok() {
                self.test_marked_via(
                    service,
                    TRIAL_BIT,
                    Duration::from_secs(4),
                    "trial-diagnostic",
                )
                .await
            } else {
                json!({"status":"unavailable","message":"Не удалось открыть пробную очередь Zapret."})
            };
            let _ = self.cleanup_trial().await;
            let object = outcome.as_object_mut().expect("результат проверки Zapret");
            object.remove("service");
            object.remove("httpStatus");
            outcome["id"] = json!(id);
            outcome["zeroInterruption"] = json!(true);
            if outcome["status"] == "verified"
                && let Some(ms) = outcome["latencyMs"].as_u64()
                && best.is_none_or(|(_, time)| ms < time)
            {
                best = Some((id, ms));
            }
            outcomes.push(outcome);
        }
        Ok((outcomes, best.map(|(id, _)| id.to_owned())))
    }

    async fn runtime_sample(&self, action: &str) -> Option<(u16, u64)> {
        let output = timeout(Duration::from_secs(2), self.helper(action).output())
            .await
            .ok()?
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = std::str::from_utf8(&output.stdout).ok()?;
        let mut fields = text.split_whitespace();
        if fields.next() != Some("running") {
            return None;
        }
        let queue = fields.next()?.strip_prefix("queue=")?.parse().ok()?;
        let packets = fields.next()?.strip_prefix("packets=")?.parse().ok()?;
        fields.next().is_none().then_some((queue, packets))
    }

    async fn test_marked_via(
        &self,
        service: &str,
        extra_mark: u32,
        limit: Duration,
        diagnostic_action: &str,
    ) -> Value {
        let unavailable = || {
            json!({"service":service,"status":"unavailable",
            "message":"Служба Zapret RouteHub не подтвердила готовность очереди."})
        };
        timeout(limit,async {
            let Some((queue,packets))=self.runtime_sample(diagnostic_action).await else { return unavailable(); };
            let before = queue_sample(queue);
            let started = std::time::Instant::now();
            let http=marked_https(service,extra_mark).await;
            let latency=started.elapsed().as_millis() as u64;
            let status=match http {
                Ok(status) if (200..300).contains(&status) => status,
                Ok(status) => return json!({"service":service,"status":"failed","latencyMs":latency,
                    "httpStatus":status,"message":"Проверочный адрес вернул ошибочный статус HTTP."}),
                Err(ProbeError::NoMark) => return json!({"service":service,"status":"unavailable","latencyMs":latency,
                    "message":"Не удалось открыть соединение с меткой Zapret."}),
                #[cfg(target_os="linux")]
                Err(ProbeError::Connection) => return json!({"service":service,"status":"failed","latencyMs":latency,
                    "message":"HTTPS-проверка с меткой Zapret завершилась ошибкой или истекло время ожидания."}),
            };
            let after = self.runtime_sample(diagnostic_action).await;
            let counters=before.zip(queue_sample(queue)).is_some_and(|((pid,seq),(after_pid,after_seq))|
                pid==after_pid && after_seq>seq);
            if counters && after.is_some_and(|(q,current)|q==queue && current>packets) {
                json!({"service":service,"status":"verified","httpStatus":status,"latencyMs":latency,
                    "message":"Проверочный HTTPS-запрос прошёл через диагностическое правило и очередь Zapret RouteHub."})
            } else {
                json!({"service":service,"status":"unverified","httpStatus":status,"latencyMs":latency,
                    "message":"HTTPS с меткой RouteHub ответил. Обработка этого соединения движком Zapret не подтверждена."})
            }
        }).await.unwrap_or_else(|_|json!({"service":service,"status":"failed",
            "message":"HTTPS-проверка с меткой Zapret завершилась ошибкой или истекло время ожидания."}))
    }

    fn helper(&self, action: &str) -> Command {
        let mut command = Command::new(self.helper_dir.join("routehub-zapret"));
        command
            .arg(action)
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .env("ROUTEHUB_ZAPRET_ETC", &self.data_dir)
            .env("ROUTEHUB_ZAPRET_ARGS", "")
            .env("ROUTEHUB_ZAPRET_MANAGED", "0");
        command
    }

    fn strategy(&self, service: &str, id: &str) -> Result<String> {
        ensure!(
            SERVICES.contains(&service) && Self::strategy_known(id),
            "неизвестная стратегия Zapret"
        );
        let path = if id == "custom" {
            self.data_dir.join("zapret.args")
        } else {
            self.data_dir
                .join("zapret-strategies")
                .join(format!("{service}-{id}.args"))
        };
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .context("файл выбранной стратегии Zapret недоступен")?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.permissions().mode() & 0o077 == 0 && meta.len() <= 32 << 10,
            "файл стратегии должен быть приватным и не больше 32 КиБ"
        );
        let mut data = String::new();
        file.take((32 << 10) + 1).read_to_string(&mut data)?;
        ensure!(data.len() <= 32 << 10, "файл стратегии превышает 32 КиБ");
        Ok(data)
    }

    fn trial_args(&self, service: &str, id: &str) -> Result<Vec<String>> {
        let domains = match service {
            "youtube" => YOUTUBE_DOMAINS,
            "discord" => DISCORD_DOMAINS,
            _ => bail!("неизвестный сервис Zapret"),
        };
        let data = self.strategy(service, id)?;
        let (init, recipe) = parse_managed(&data)?;
        let mut shared = Vec::new();
        for argument in init {
            let provisioned = ["zapret-lib.lua", "zapret-antidpi.lua"]
                .iter()
                .find(|name| {
                    argument == format!("--lua-init=@/opt/lib/routehub/zapret2/lua/{name}")
                })
                .map(|name| {
                    format!(
                        "--lua-init=@{}",
                        self.helper_dir.join("zapret2/lua").join(name).display()
                    )
                })
                .unwrap_or_else(|| argument.to_owned());
            if !shared.contains(&provisioned) {
                shared.push(provisioned);
            }
        }
        shared.push(format!("--hostlist-domains={domains}"));
        shared.extend(recipe.into_iter().map(str::to_owned));
        Ok(shared)
    }

    fn args(&self, selection: &Selected, trial: Option<(&str, &str)>) -> Result<Vec<String>> {
        let active = [
            (
                selection.youtube,
                "youtube",
                selection.youtube_strategy.as_str(),
                YOUTUBE_DOMAINS,
            ),
            (
                selection.discord,
                "discord",
                selection.discord_strategy.as_str(),
                DISCORD_DOMAINS,
            ),
        ];
        let mut shared = Vec::new();
        let mut profiles = Vec::new();
        let mut active: Vec<_> = active
            .into_iter()
            .filter(|(enabled, _, _, _)| *enabled)
            .collect();
        if active.iter().any(|(_, _, id, _)| *id == "custom") {
            ensure!(
                active.iter().all(|(_, _, id, _)| *id == "custom") && trial.is_none(),
                "локальная конфигурация несовместима с отдельными вариантами"
            );
            ensure!(
                self.has_strategy("youtube", "custom"),
                "локальная конфигурация Zapret недоступна"
            );
            return Ok(Vec::new());
        }
        if let Some((service, id)) = trial {
            active.push((
                true,
                service,
                id,
                if service == "youtube" {
                    YOUTUBE_DOMAINS
                } else {
                    DISCORD_DOMAINS
                },
            ));
        }
        let trial_index = active.len().saturating_sub(1);
        for (index, (_, service, id, domains)) in active.into_iter().enumerate() {
            let data = self.strategy(service, id)?;
            let (init, recipe) = parse_managed(&data)?;
            for argument in init {
                let provisioned = ["zapret-lib.lua", "zapret-antidpi.lua"]
                    .iter()
                    .find(|name| {
                        argument == format!("--lua-init=@/opt/lib/routehub/zapret2/lua/{name}")
                    })
                    .map(|name| {
                        format!(
                            "--lua-init=@{}",
                            self.helper_dir.join("zapret2/lua").join(name).display()
                        )
                    })
                    .unwrap_or_else(|| argument.to_owned());
                if !shared.contains(&provisioned) {
                    shared.push(provisioned);
                }
            }
            if !profiles.is_empty() {
                profiles.push("--new".to_owned());
            }
            profiles.push(format!("--hostlist-domains={domains}"));
            if trial.is_some() {
                let value = if index == trial_index { TRIAL_BIT } else { 0 };
                profiles.push(format!("--filter-mark={value:#x}/{TRIAL_BIT:#x}"));
            }
            profiles.extend(recipe.into_iter().map(str::to_owned));
        }
        shared.extend(profiles);
        Ok(shared)
    }
}

fn queue_sample(queue: u16) -> Option<(u32, u32)> {
    let mut text = String::new();
    std::fs::File::open("/proc/net/netfilter/nfnetlink_queue")
        .ok()?
        .take(64 << 10)
        .read_to_string(&mut text)
        .ok()?;
    text.lines().find_map(|line| {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() != 9 || fields[0].parse::<u16>().ok()? != queue {
            return None;
        }
        let peer = fields[1].parse::<u32>().ok()?;
        (peer != 0).then_some((peer, fields[7].parse().ok()?))
    })
}

fn queue_seq_at(proc_dir: &Path, queue: u16) -> Option<u64> {
    let mut text = String::new();
    std::fs::File::open(proc_dir.join("net/netfilter/nfnetlink_queue"))
        .ok()?
        .take(64 << 10)
        .read_to_string(&mut text)
        .ok()?;
    text.lines().find_map(|line| {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 8 || fields[0].parse::<u16>().ok()? != queue {
            return None;
        }
        let peer = fields[1].parse::<u32>().ok()?;
        (peer != 0).then(|| fields[7].parse::<u64>().ok()).flatten()
    })
}

fn detect_queue_mode(proc_dir: &Path) -> String {
    match std::fs::read_to_string(proc_dir.join("sys/net/netfilter/nf_conntrack_acct")) {
        Ok(val) if val.trim() == "1" => "connbytes".to_owned(),
        _ => "userspace".to_owned(),
    }
}

fn resolve_iptables_tool(tool: &str, custom_path: Option<&std::ffi::OsStr>) -> PathBuf {
    if let Some(paths) = custom_path {
        for dir in std::env::split_paths(paths) {
            let candidate = dir.join(tool);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    PathBuf::from(tool)
}

async fn run_iptables_args(
    program: &Path,
    custom_path: Option<&std::ffi::OsStr>,
    args: &[&str],
) -> std::io::Result<std::process::Output> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    if let Some(path) = custom_path {
        cmd.env("PATH", path);
    }
    cmd.output().await
}

async fn read_iptables_chain(tool: &str, custom_path: Option<&std::ffi::OsStr>) -> Option<String> {
    const BASE_ARGS: [&str; 7] = ["-t", "mangle", "-n", "-v", "-x", "--line-numbers", "-L"];
    let program = resolve_iptables_tool(tool, custom_path);
    let wait_args = [
        "-w",
        "1",
        BASE_ARGS[0],
        BASE_ARGS[1],
        BASE_ARGS[2],
        BASE_ARGS[3],
        BASE_ARGS[4],
        BASE_ARGS[5],
        BASE_ARGS[6],
        "RH_ZAPRET_OUT",
    ];
    match run_iptables_args(&program, custom_path, &wait_args).await {
        Ok(output) if output.status.success() => {
            return String::from_utf8(output.stdout).ok();
        }
        Ok(output) if output.status.code() == Some(4) => return None,
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return None,
    }
    let no_wait_args = [
        BASE_ARGS[0],
        BASE_ARGS[1],
        BASE_ARGS[2],
        BASE_ARGS[3],
        BASE_ARGS[4],
        BASE_ARGS[5],
        BASE_ARGS[6],
        "RH_ZAPRET_OUT",
    ];
    let output = run_iptables_args(&program, custom_path, &no_wait_args)
        .await
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8(output.stdout).ok())
        .flatten()
}

pub fn parse_iptables_counters(output: &str) -> (u64, u64, u64) {
    let mut packets = 0u64;
    let mut bytes = 0u64;
    let mut diag_packets = 0u64;
    for line in output.lines() {
        let mut fields = line.split_whitespace();
        let (Some(num_str), Some(pkts_str), Some(bytes_str), Some(target)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if target != "NFQUEUE" {
            continue;
        }
        let (Ok(_num), Ok(pkts), Ok(rule_bytes)) = (
            num_str.parse::<u64>(),
            pkts_str.parse::<u64>(),
            bytes_str.parse::<u64>(),
        ) else {
            continue;
        };
        if fields.any(|token| token == "0x100000/0x100000") {
            diag_packets = diag_packets.saturating_add(pkts);
        } else {
            packets = packets.saturating_add(pkts);
            bytes = bytes.saturating_add(rule_bytes);
        }
    }
    (packets, bytes, diag_packets)
}

pub fn parse_counters_kv(text: &str, udp_reachable: bool) -> Option<ZapretCounters> {
    let mut packets = None;
    let mut bytes = None;
    let mut queue_seq = None;
    let mut diag_packets = None;
    let mut mode = None;
    for token in text.split_whitespace() {
        let (key, value) = token.split_once('=')?;
        match key {
            "packets" => packets = Some(value.parse::<u64>().ok()?),
            "bytes" => bytes = Some(value.parse::<u64>().ok()?),
            "queue_seq" => queue_seq = Some(value.parse::<u64>().ok()?),
            "diag_packets" => diag_packets = Some(value.parse::<u64>().ok()?),
            "mode" => {
                if !matches!(value, "" | "connbytes" | "userspace") {
                    return None;
                }
                mode = Some(value.to_owned());
            }
            _ => {}
        }
    }
    Some(ZapretCounters::from_raw(
        packets?,
        bytes?,
        queue_seq?,
        diag_packets?,
        mode?,
        udp_reachable,
    ))
}

#[derive(Debug)]
enum ProbeError {
    NoMark,
    #[cfg(target_os = "linux")]
    Connection,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const fn probe_socket_mark(extra: u32) -> u32 {
    if extra != 0 {
        TEST_BIT | extra
    } else {
        0x51000 | TEST_BIT
    }
}

#[cfg(target_os = "linux")]
async fn marked_https(service: &str, extra: u32) -> Result<u16, ProbeError> {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        os::fd::AsRawFd,
        sync::Arc,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpSocket, lookup_host},
    };
    use tokio_rustls::{
        TlsConnector,
        rustls::{ClientConfig, RootCertStore, crypto::ring, pki_types::ServerName},
    };

    let (host, path) = match service {
        "youtube" => ("www.youtube.com", "/robots.txt"),
        "discord" => ("discord.com", "/api/v10/gateway"),
        _ => return Err(ProbeError::Connection),
    };
    let failed = |_: std::io::Error| ProbeError::Connection;
    let destination = lookup_host((host, 443))
        .await
        .map_err(failed)?
        .find(|addr| match addr {
            SocketAddr::V4(addr) => routehub_subscriptions::is_public_ipv4(*addr.ip()),
            SocketAddr::V6(_) => false,
        })
        .ok_or(ProbeError::Connection)?;
    let socket = TcpSocket::new_v4().map_err(failed)?;
    let mark = probe_socket_mark(extra);
    // SAFETY: mark is a live u32 and the fd belongs to the unconnected IPv4 socket.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mark as *const u32).cast(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(ProbeError::NoMark);
    }
    socket
        .bind((Ipv4Addr::UNSPECIFIED, 0).into())
        .map_err(failed)?;
    let stream = socket.connect(destination).await.map_err(failed)?;
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| ProbeError::Connection)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerName::try_from(host).map_err(|_| ProbeError::Connection)?;
    let mut tls = TlsConnector::from(Arc::new(config))
        .connect(server, stream)
        .await
        .map_err(failed)?;
    tls.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: RouteHub\r\nConnection: close\r\n\r\n").as_bytes())
        .await.map_err(failed)?;
    let mut line = [0u8; 512];
    let mut offset = 0;
    while offset < line.len() {
        let n = tls.read(&mut line[offset..]).await.map_err(failed)?;
        if n == 0 {
            break;
        }
        offset += n;
        if let Some(end) = line[..offset].iter().position(|byte| *byte == b'\n') {
            let text = std::str::from_utf8(&line[..end]).map_err(|_| ProbeError::Connection)?;
            let mut fields = text.split_whitespace();
            if !matches!(fields.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
                return Err(ProbeError::Connection);
            }
            return fields
                .next()
                .and_then(|word| word.parse().ok())
                .ok_or(ProbeError::Connection);
        }
    }
    Err(ProbeError::Connection)
}

#[cfg(not(target_os = "linux"))]
async fn marked_https(_: &str, _: u32) -> Result<u16, ProbeError> {
    Err(ProbeError::NoMark)
}

fn parse_managed(data: &str) -> Result<(Vec<&str>, Vec<&str>)> {
    let mut shared = Vec::new();
    let mut profile = Vec::new();
    let mut has_strategy = false;
    for line in data
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        ensure!(
            line.len() <= 1024 && !line.contains(['\0', '\r']),
            "некорректная строка стратегии Zapret"
        );
        let (name, value) = line
            .split_once('=')
            .context("укажите значение аргумента Zapret")?;
        ensure!(!value.is_empty(), "укажите значение аргумента Zapret");
        match name {
            "--lua-init" | "--blob" => shared.push(line),
            "--filter-l3" | "--filter-tcp" | "--filter-udp" | "--filter-l7" | "--payload"
            | "--in-range" | "--out-range" | "--lua-desync" => {
                profile.push(line);
                has_strategy |= name == "--lua-desync";
            }
            _ => bail!("неподдерживаемый аргумент стратегии Zapret"),
        }
    }
    ensure!(has_strategy, "стратегия Zapret не содержит lua-desync");
    Ok((shared, profile))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn managed_policy_rejects_profile_overrides() {
        let (shared, profile) =
            parse_managed("--lua-init=@init\n--filter-tcp=443\n--lua-desync=fragment").unwrap();
        assert_eq!(shared, ["--lua-init=@init"]);
        assert_eq!(profile, ["--filter-tcp=443", "--lua-desync=fragment"]);
        assert!(
            parse_managed("--hostlist-domains=unrelated.example\n--lua-desync=fragment").is_err()
        );
    }

    #[test]
    fn parses_iptables_counters_excluding_diagnostic_rule_1() {
        let sample = "\
Chain RH_ZAPRET_OUT (1 references)
num   pkts bytes target     prot opt in     out     source               destination
1        4   240 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:443 mark match 0x100000/0x100000 mark match ! 0x40000000/0x40000000 connbytes 1:15 mode packets dir original NFQUEUE num 314
2       15  2100 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:80 mark match ! 0x40000000/0x40000000 connbytes 1:15 mode packets dir original NFQUEUE num 314 bypass
3       27  8900 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:443 mark match ! 0x40000000/0x40000000 connbytes 1:15 mode packets dir original NFQUEUE num 314 bypass
4        8  1024 NFQUEUE    udp  --  *      *       0.0.0.0/0            0.0.0.0/0            udp dpt:443 mark match ! 0x40000000/0x40000000 connbytes 1:15 mode packets dir original NFQUEUE num 314 bypass
";
        let (packets, bytes, diag_packets) = parse_iptables_counters(sample);
        assert_eq!(diag_packets, 4);
        assert_eq!(packets, 50);
        assert_eq!(bytes, 12024);

        let counters =
            ZapretCounters::from_raw(packets, bytes, 54, diag_packets, "connbytes".into(), true);
        assert!(counters.packets_seen);
        assert!(counters.udp_reachable);
        assert_eq!(counters.mode, "connbytes");

        // Diagnostic-only traffic (rules 2+ == 0 and queue_seq == diag_packets) must not mark packets_seen.
        let diag_only = ZapretCounters::from_raw(0, 0, 4, 4, "userspace".into(), false);
        assert!(!diag_only.packets_seen);
        assert!(!diag_only.udp_reachable);

        // Divergent queue_seq > diag_packets with packets == 0 must NOT mark packets_seen.
        let queue_only = ZapretCounters::from_raw(0, 0, 6, 4, "userspace".into(), false);
        assert!(!queue_only.packets_seen);
    }

    #[test]
    fn classifies_diagnostic_rule_by_mark_regardless_of_line_number() {
        let without_diag_first = "\
Chain RH_ZAPRET_OUT (1 references)
num   pkts bytes target     prot opt in     out     source               destination
1       15  2100 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:80 mark match ! 0x40000000/0x40000000 connbytes 1:15 mode packets dir original NFQUEUE num 314 bypass
2        4   240 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:443 mark match 0x100000/0x100000 mark match ! 0x40000000/0x40000000 connbytes 1:15 mode packets dir original NFQUEUE num 314
3        8  1024 NFQUEUE    udp  --  *      *       0.0.0.0/0            0.0.0.0/0            udp dpt:443 mark match ! 0x40000000/0x40000000 connbytes 1:15 mode packets dir original NFQUEUE num 314 bypass
";
        let (packets, bytes, diag_packets) = parse_iptables_counters(without_diag_first);
        assert_eq!(packets, 23);
        assert_eq!(bytes, 3124);
        assert_eq!(diag_packets, 4);
    }

    #[test]
    fn parses_counters_kv_and_validates_modes() {
        let parsed = parse_counters_kv(
            "packets=12 bytes=3456 queue_seq=15 diag_packets=3 mode=connbytes\n",
            true,
        )
        .unwrap();
        assert_eq!(parsed.packets, 12);
        assert_eq!(parsed.bytes, 3456);
        assert_eq!(parsed.queue_seq, 15);
        assert_eq!(parsed.diag_packets, 3);
        assert!(parsed.packets_seen);
        assert_eq!(parsed.mode, "connbytes");
        assert!(parsed.udp_reachable);

        let inactive = parse_counters_kv(
            "packets=0 bytes=0 queue_seq=0 diag_packets=0 mode=\n",
            false,
        )
        .unwrap();
        assert!(!inactive.packets_seen);
        assert_eq!(inactive.mode, "");
        assert!(!inactive.udp_reachable);

        assert!(
            parse_counters_kv(
                "packets=0 bytes=0 queue_seq=0 diag_packets=0 mode=bad",
                false
            )
            .is_none()
        );
        assert!(parse_counters_kv("Usage: routehub-zapret", false).is_none());
    }

    #[test]
    fn expanded_domains_are_unique_and_used_in_nfqws2_args() {
        let expected_youtube = [
            "youtube.com",
            "youtu.be",
            "youtube-nocookie.com",
            "googlevideo.com",
            "ytimg.com",
            "youtubei.googleapis.com",
            "yt3.ggpht.com",
            "ggpht.com",
            "wide-youtube.l.google.com",
            "youtube.googleapis.com",
            "withyoutube.com",
            "jnn-pa.googleapis.com",
        ];
        let expected_discord = [
            "discord.com",
            "discordapp.com",
            "discordapp.net",
            "discord.gg",
            "discord.media",
            "discord.co",
            "discord.dev",
            "discord.gift",
            "discord.gifts",
            "discordcdn.com",
            "dis.gd",
            "discord-attachments-uploads-prd.storage.googleapis.com",
            "hammerandchisel.ssl.zendesk.com",
        ];

        let yt_list: Vec<&str> = YOUTUBE_DOMAINS.split(',').collect();
        let dc_list: Vec<&str> = DISCORD_DOMAINS.split(',').collect();
        assert_eq!(
            yt_list.iter().copied().collect::<HashSet<_>>().len(),
            yt_list.len()
        );
        assert_eq!(
            dc_list.iter().copied().collect::<HashSet<_>>().len(),
            dc_list.len()
        );
        for d in expected_youtube {
            assert!(yt_list.contains(&d), "missing YouTube domain {d}");
        }
        for d in expected_discord {
            assert!(dc_list.contains(&d), "missing Discord domain {d}");
        }

        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let helper_dir = dir.path().join("helpers");
        let strategies = data_dir.join("zapret-strategies");
        std::fs::create_dir_all(&strategies).unwrap();
        for service in ["youtube", "discord"] {
            let p = strategies.join(format!("{service}-variant-1.args"));
            std::fs::write(&p, "--filter-tcp=443\n--filter-l7=tls\n--payload=tls_client_hello\n--lua-desync=fake\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let zapret = Zapret::new(helper_dir, data_dir);
        let selected = Selected {
            youtube: true,
            discord: true,
            youtube_strategy: "variant-1".into(),
            discord_strategy: "variant-1".into(),
            ..Default::default()
        };
        let args = zapret.args(&selected, None).unwrap();
        assert!(args.contains(&format!("--hostlist-domains={YOUTUBE_DOMAINS}")));
        assert!(args.contains(&format!("--hostlist-domains={DISCORD_DOMAINS}")));
    }

    #[tokio::test]
    async fn counters_returns_none_when_helper_and_direct_iptables_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let helper_dir = dir.path().join("helpers");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&helper_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        // Old helper script without `counters` subcommand (exits 1).
        let helper = helper_dir.join("routehub-zapret");
        std::fs::write(&helper, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();

        let zapret = Zapret::new(helper_dir, data_dir);
        assert!(zapret.counters("tproxy").await.is_none());
        assert!(zapret.counters("redirect-tcp").await.is_none());
    }

    #[tokio::test]
    async fn counters_direct_falls_back_when_iptables_rejects_wait_seconds() {
        let dir = tempfile::tempdir().unwrap();
        let helper_dir = dir.path().join("helpers");
        let data_dir = dir.path().join("data");
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&helper_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();

        let iptables = bin_dir.join("iptables");
        std::fs::write(
            &iptables,
            "#!/bin/sh\nif [ \"$1\" = \"-w\" ]; then exit 2; fi\nprintf '%s\\n' \\\n  'Chain RH_ZAPRET_OUT (1 references)' \\\n  'num   pkts bytes target     prot opt in     out     source               destination' \\\n  '1       11  2200 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:443' \\\n  '2        3   180 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            mark match 0x100000/0x100000'\n",
        )
        .unwrap();
        std::fs::set_permissions(&iptables, std::fs::Permissions::from_mode(0o755)).unwrap();

        let zapret = Zapret::new(helper_dir, data_dir);
        let counters = zapret
            .counters_direct_with_path(true, Some(bin_dir.as_os_str()))
            .await
            .unwrap();
        assert_eq!(counters.packets, 11);
        assert_eq!(counters.bytes, 2200);
        assert_eq!(counters.diag_packets, 3);
        assert!(counters.packets_seen);
        assert!(counters.udp_reachable);
    }

    #[tokio::test]
    async fn auto_uses_parallel_trial_without_stopping_active_queue() {
        let dir = tempfile::tempdir().unwrap();
        let helper_dir = dir.path().join("helpers");
        let data_dir = dir.path().join("data");
        let strategies = data_dir.join("zapret-strategies");
        let calls_log = dir.path().join("calls.log");
        std::fs::create_dir_all(&helper_dir).unwrap();
        std::fs::create_dir_all(&strategies).unwrap();

        let p = strategies.join("youtube-variant-1.args");
        std::fs::write(
            &p,
            "--filter-tcp=443\n--filter-l7=tls\n--payload=tls_client_hello\n--lua-desync=fake\n",
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();

        let helper = helper_dir.join("routehub-zapret");
        std::fs::write(
            &helper,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$1\" >> '{}'\ncase \"$1\" in\n  trial-diagnostic) printf 'running queue=315 packets=0\\n' ;;\n  trial-check|trial-start|trial-stop) exit 0 ;;\n  *) exit 1 ;;\nesac\n",
                calls_log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();

        let zapret = Zapret::new(helper_dir, data_dir);
        let selected = Selected {
            youtube: true,
            youtube_strategy: "variant-1".into(),
            ..Default::default()
        };
        let (outcomes, _best) = zapret.auto(&selected, "youtube").await.unwrap();
        assert_eq!(outcomes.len(), 3);
        assert!(outcomes.iter().all(|o| o["zeroInterruption"] == true));

        let log = std::fs::read_to_string(&calls_log).unwrap();
        let cmds: Vec<&str> = log.lines().collect();
        assert!(cmds.contains(&"trial-check"));
        assert!(cmds.contains(&"trial-start"));
        assert!(cmds.contains(&"trial-stop"));
        // Active queue 314 MUST NEVER be stopped or restarted during auto-tune!
        assert!(!cmds.contains(&"stop"));
        assert!(!cmds.contains(&"start"));
    }

    #[test]
    fn trial_probe_mark_never_carries_active_zapret_outbound_mark() {
        let active_mark = probe_socket_mark(0);
        assert_eq!(active_mark, 0x51000 | TEST_BIT);
        assert_eq!(active_mark & 0xff000, 0x51000);

        let trial_mark = probe_socket_mark(TRIAL_BIT);
        assert_eq!(trial_mark, TEST_BIT | TRIAL_BIT);
        assert_eq!(trial_mark, 0x0210_0000);
        assert_eq!(
            trial_mark & 0xff000,
            0,
            "trial packets must not match active RH_ZAPRET_OUT outbound mark 0x51000/0xff000"
        );
    }
}
