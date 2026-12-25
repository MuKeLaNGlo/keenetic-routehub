use std::{
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Mutex,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use serde_json::{Value, json};
use tempfile::NamedTempFile;
use tokio::{process::Command, time::timeout};

use crate::{
    runtime::Selected,
    zapret_strategies::{
        self, CustomStrategyMeta, ParsedManagedStrategy, SERVICES, ZapretBundleMeta,
        ZapretProbeScore, ZapretProcessMetrics, ZapretStrategyInfo,
    },
};

const TRIAL_BIT: u32 = 0x0200_0000;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const TEST_BIT: u32 = 0x0010_0000;
const AUTO_TUNE_BUDGET: Duration = Duration::from_secs(75);
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const STAGE1_TIMEOUT: Duration = Duration::from_secs(4);
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const STAGE2_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const STAGE3_TIMEOUT: Duration = Duration::from_millis(2500);
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const BODY_PROBE_TARGET_BYTES: usize = 32 * 1024;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const BODY_STALL_THRESHOLD_BYTES: u64 = 8 * 1024;
const MAX_ZAPRET_LOG_BYTES: usize = 32 * 1024;

const STRATEGIES: [&str; 4] = ["custom", "variant-1", "variant-2", "variant-3"];

pub const YOUTUBE_DOMAINS: &str = "youtube.com,youtu.be,youtube-nocookie.com,googlevideo.com,ytimg.com,youtubei.googleapis.com,yt3.ggpht.com,ggpht.com,wide-youtube.l.google.com,youtube.googleapis.com,withyoutube.com,jnn-pa.googleapis.com";
pub const DISCORD_DOMAINS: &str = "discord.com,discordapp.com,discordapp.net,discord.gg,discord.media,discord.co,discord.dev,discord.gift,discord.gifts,discordcdn.com,dis.gd,discord-attachments-uploads-prd.storage.googleapis.com,hammerandchisel.ssl.zendesk.com,discordstatus.com,discordsays.com,discordsez.com,discord.design,discordactivities.com";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZapretCounters {
    pub packets: u64,
    pub bytes: u64,
    pub queue_seq: u64,
    pub diag_packets: u64,
    pub packets_seen: bool,
    pub mode: String,
    pub udp_reachable: bool,
    pub reply_hook_active: bool,
    pub tcp_packets: u64,
    pub tcp_bytes: u64,
    pub udp_packets: u64,
    pub udp_bytes: u64,
}

impl ZapretCounters {
    #[cfg(test)]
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
            reply_hook_active: false,
            tcp_packets: packets,
            tcp_bytes: bytes,
            udp_packets: 0,
            udp_bytes: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_detailed(
        packets: u64,
        bytes: u64,
        queue_seq: u64,
        diag_packets: u64,
        mode: String,
        udp_reachable: bool,
        reply_hook_active: bool,
        tcp_packets: u64,
        tcp_bytes: u64,
        udp_packets: u64,
        udp_bytes: u64,
    ) -> Self {
        Self {
            packets,
            bytes,
            queue_seq,
            diag_packets,
            packets_seen: packets > 0,
            mode,
            udp_reachable,
            reply_hook_active,
            tcp_packets,
            tcp_bytes,
            udp_packets,
            udp_bytes,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveTrial {
    pub queue: u16,
    pub strategy: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ZapretLogsResponse {
    pub lines: Vec<String>,
    pub truncated: bool,
    pub size_bytes: usize,
}

#[derive(Debug)]
pub enum AutoProbeError {
    Busy,
    BadRequest(String),
}

#[cfg(test)]
impl AutoProbeError {
    pub fn message(&self) -> String {
        match self {
            Self::Busy => "Дождитесь завершения текущей проверки Zapret".into(),
            Self::BadRequest(msg) => msg.clone(),
        }
    }
}

pub struct Zapret {
    helper_dir: PathBuf,
    data_dir: PathBuf,
    probe_slot: tokio::sync::Semaphore,
    active_trial: Mutex<Option<ActiveTrial>>,
    strategy_io_lock: Mutex<()>,
}

impl Zapret {
    pub fn new(helper_dir: PathBuf, data_dir: PathBuf) -> Self {
        Self {
            helper_dir,
            data_dir,
            probe_slot: tokio::sync::Semaphore::new(1),
            active_trial: Mutex::new(None),
            strategy_io_lock: Mutex::new(()),
        }
    }

    #[allow(dead_code)]
    pub fn strategy_known(id: &str) -> bool {
        STRATEGIES.contains(&id)
    }

    pub fn is_strategy_known(&self, id: &str) -> bool {
        if id == "custom" {
            return true;
        }
        if zapret_strategies::discover_builtin_ids(&self.data_dir)
            .iter()
            .any(|b| b == id)
        {
            return true;
        }
        zapret_strategies::load_custom_strategies(&self.data_dir)
            .iter()
            .any(|c| c.id == id)
    }

    pub fn has_strategy(&self, service: &str, id: &str) -> bool {
        self.strategy(service, id).is_ok_and(|data| {
            if id == "custom" {
                data.lines().any(|line| line.starts_with("--lua-desync="))
            } else {
                zapret_strategies::parse_managed_blocks(&data).is_ok()
            }
        })
    }

    pub fn strategies(&self) -> Vec<Value> {
        let mut out = Vec::new();
        if self.has_strategy("youtube", "custom") || self.has_strategy("discord", "custom") {
            let services: Vec<_> = SERVICES
                .into_iter()
                .filter(|service| self.has_strategy(service, "custom"))
                .collect();
            if !services.is_empty() {
                out.push(json!({
                    "id": "custom",
                    "label": "Локальная конфигурация",
                    "name": "Локальная конфигурация",
                    "services": services,
                    "builtIn": true,
                    "editable": false,
                    "protos": ["tcp"],
                    "requiresConnbytes": false,
                }));
            }
        }
        for info in self.list_strategy_infos() {
            out.push(json!({
                "id": info.id,
                "label": info.label,
                "name": info.name,
                "description": info.description,
                "services": info.services,
                "builtIn": info.builtin,
                "editable": info.editable,
                "protos": info.protos,
                "requiresConnbytes": info.requires_connbytes,
                "blocks": info.blocks,
            }));
        }
        out
    }

    pub fn list_strategy_infos(&self) -> Vec<ZapretStrategyInfo> {
        let mut out = Vec::new();
        for id in zapret_strategies::discover_builtin_ids(&self.data_dir) {
            let mut services = Vec::new();
            let mut sample_args = String::new();
            let mut block_count = 0usize;
            let mut has_tcp = false;
            let mut has_udp = false;
            let mut req_connbytes = false;
            for service in SERVICES {
                if let Ok(data) =
                    zapret_strategies::read_builtin_strategy_args(&self.data_dir, service, &id)
                    && let Ok(parsed) = zapret_strategies::parse_managed_blocks(&data)
                {
                    services.push(service.to_owned());
                    if parsed
                        .blocks
                        .iter()
                        .any(|b| b.args.iter().any(|a| a.starts_with("--filter-tcp=")))
                    {
                        has_tcp = true;
                    }
                    if parsed
                        .blocks
                        .iter()
                        .any(|b| b.args.iter().any(|a| a.starts_with("--filter-udp=")))
                    {
                        has_udp = true;
                    }
                    if zapret_strategies::requires_connbytes(&data) {
                        req_connbytes = true;
                    }
                    if sample_args.is_empty() {
                        block_count = parsed.blocks.len();
                        sample_args = data;
                    }
                }
            }
            if services.is_empty() {
                continue;
            }
            let mut protos = Vec::new();
            if has_tcp {
                protos.push("tcp".to_owned());
            }
            if has_udp {
                protos.push("udp".to_owned());
            }
            if protos.is_empty() {
                protos.push("tcp".to_owned());
            }
            let label = if let Some(number) = id.strip_prefix("variant-") {
                format!("Конфигурация {number}")
            } else {
                format!("Пресет {id}")
            };
            out.push(ZapretStrategyInfo {
                id,
                name: label.clone(),
                label,
                description: String::new(),
                services,
                builtin: true,
                editable: false,
                protos,
                requires_connbytes: req_connbytes,
                in_use_by: Vec::new(),
                blocks: block_count,
                args: sample_args,
            });
        }
        for custom in zapret_strategies::load_custom_strategies(&self.data_dir) {
            let Ok(data) = zapret_strategies::read_custom_strategy_args(&self.data_dir, &custom.id)
            else {
                continue;
            };
            let Ok(parsed) = zapret_strategies::parse_managed_blocks(&data) else {
                continue;
            };
            out.push(ZapretStrategyInfo {
                id: custom.id,
                label: custom.name.clone(),
                name: custom.name,
                description: custom.description,
                services: custom.services,
                builtin: false,
                editable: true,
                protos: zapret_strategies::derive_protos(&parsed),
                requires_connbytes: zapret_strategies::requires_connbytes(&data),
                in_use_by: Vec::new(),
                blocks: parsed.blocks.len(),
                args: data,
            });
        }
        out
    }

    pub fn bundle_meta(&self) -> ZapretBundleMeta {
        zapret_strategies::read_bundle_meta(&self.helper_dir, &self.data_dir)
    }

    pub fn process_metrics(&self) -> ZapretProcessMetrics {
        let pid = self.read_active_pid();
        let proc_dir = std::env::var_os("ROUTEHUB_ZAPRET_PROC")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/proc"));
        zapret_strategies::read_process_metrics(pid, &proc_dir)
    }

    pub fn active_trial(&self) -> Option<ActiveTrial> {
        if let Some(live) = self
            .active_trial
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        {
            return Some(live);
        }
        let state_dir = zapret_run_dir();
        let text = std::fs::read_to_string(state_dir.join("trial-child")).ok()?;
        let fields: Vec<_> = text.split_whitespace().collect();
        if fields.len() >= 3
            && let Ok(pid) = fields[0].parse::<i32>()
            && pid > 1
            // SAFETY: kill(pid, 0) checks process liveness without sending a signal.
            && unsafe { libc::kill(pid, 0) } == 0
            && let Ok(queue) = fields[2].parse::<u16>()
        {
            return Some(ActiveTrial {
                queue,
                strategy: String::new(),
            });
        }
        None
    }

    fn set_active_trial(&self, trial: Option<ActiveTrial>) {
        *self
            .active_trial
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = trial;
    }

    pub async fn validate_custom_strategy(&self, args: &str) -> Result<usize> {
        let parsed = zapret_strategies::validate_custom_strategy_args(args, &self.helper_dir)?;
        zapret_strategies::dry_run_strategy(&self.helper_dir, &self.data_dir, &parsed).await?;
        Ok(parsed.blocks.len())
    }

    pub async fn create_custom_strategy(
        &self,
        id: Option<String>,
        name: String,
        description: Option<String>,
        services: Vec<String>,
        args: String,
    ) -> Result<ZapretStrategyInfo> {
        let requested_id = id
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let name = zapret_strategies::normalize_strategy_name(&name)?;
        let description =
            zapret_strategies::normalize_strategy_description(description.as_deref())?;
        let services = zapret_strategies::normalize_services(&services)?;
        let builtins = zapret_strategies::discover_builtin_ids(&self.data_dir);
        if let Some(ref explicit_id) = requested_id {
            ensure!(
                zapret_strategies::valid_custom_slug(explicit_id, &builtins),
                "недопустимый идентификатор стратегии {explicit_id:?}"
            );
        }
        let parsed = zapret_strategies::validate_custom_strategy_args(&args, &self.helper_dir)?;
        zapret_strategies::dry_run_strategy(&self.helper_dir, &self.data_dir, &parsed).await?;
        let _guard = self
            .strategy_io_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let final_id = match requested_id {
            Some(explicit) => explicit,
            None => {
                let existing_ids: Vec<String> =
                    zapret_strategies::load_custom_strategies(&self.data_dir)
                        .into_iter()
                        .map(|s| s.id)
                        .collect();
                zapret_strategies::generate_custom_slug(&name, &builtins, &existing_ids)
            }
        };
        zapret_strategies::create_custom_strategy_files(
            &self.data_dir,
            &self.helper_dir,
            CustomStrategyMeta {
                id: final_id,
                name,
                description,
                services,
            },
            &args,
        )
    }

    pub async fn update_custom_strategy(
        &self,
        id: &str,
        name: Option<String>,
        description: Option<String>,
        services: Option<Vec<String>>,
        args: String,
    ) -> Result<ZapretStrategyInfo> {
        let builtins = zapret_strategies::discover_builtin_ids(&self.data_dir);
        ensure!(
            zapret_strategies::valid_custom_slug(id, &builtins),
            "встроенные стратегии нельзя редактировать"
        );
        let name = name
            .as_deref()
            .map(zapret_strategies::normalize_strategy_name)
            .transpose()?;
        let description = description
            .as_deref()
            .map(|d| zapret_strategies::normalize_strategy_description(Some(d)))
            .transpose()?;
        let services = services
            .as_deref()
            .map(zapret_strategies::normalize_services)
            .transpose()?;
        let parsed = zapret_strategies::validate_custom_strategy_args(&args, &self.helper_dir)?;
        zapret_strategies::dry_run_strategy(&self.helper_dir, &self.data_dir, &parsed).await?;
        let _guard = self
            .strategy_io_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        zapret_strategies::update_custom_strategy_files(
            &self.data_dir,
            &self.helper_dir,
            id,
            name,
            description,
            services,
            &args,
        )
    }

    pub fn delete_custom_strategy(&self, id: &str) -> Result<bool> {
        let builtins = zapret_strategies::discover_builtin_ids(&self.data_dir);
        ensure!(
            zapret_strategies::valid_custom_slug(id, &builtins),
            "встроенные стратегии нельзя удалить"
        );
        let _guard = self
            .strategy_io_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        zapret_strategies::delete_custom_strategy_files(&self.data_dir, id)
    }

    pub fn read_logs(&self, max_lines: usize) -> ZapretLogsResponse {
        let path = zapret_run_dir().join("nfqws2.log");
        read_bounded_log(&path, max_lines.clamp(1, 500), MAX_ZAPRET_LOG_BYTES)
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
        timeout(Duration::from_secs(4), async {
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
        let (out4, out6, in4) = if ipv6 {
            tokio::join!(
                read_iptables_chain("iptables", "RH_ZAPRET_OUT", custom_path),
                read_iptables_chain("ip6tables", "RH_ZAPRET_OUT", custom_path),
                read_iptables_chain("iptables", "RH_ZAPRET_IN", custom_path),
            )
        } else {
            let (o4, i4) = tokio::join!(
                read_iptables_chain("iptables", "RH_ZAPRET_OUT", custom_path),
                read_iptables_chain("iptables", "RH_ZAPRET_IN", custom_path),
            );
            (o4, None, i4)
        };

        let mut packets = 0u64;
        let mut bytes = 0u64;
        let mut diag_packets = 0u64;
        let mut tcp_packets = 0u64;
        let mut tcp_bytes = 0u64;
        let mut udp_packets = 0u64;
        let mut udp_bytes = 0u64;
        let mut chain_present = false;

        if let Some(text) = out4 {
            chain_present = true;
            let (p, b, d, tp, tb, up, ub) = parse_iptables_counters_detailed(&text);
            packets = packets.saturating_add(p);
            bytes = bytes.saturating_add(b);
            diag_packets = d;
            tcp_packets = tcp_packets.saturating_add(tp);
            tcp_bytes = tcp_bytes.saturating_add(tb);
            udp_packets = udp_packets.saturating_add(up);
            udp_bytes = udp_bytes.saturating_add(ub);
        }
        if let Some(text) = out6 {
            chain_present = true;
            let (p, b, _, tp, tb, up, ub) = parse_iptables_counters_detailed(&text);
            packets = packets.saturating_add(p);
            bytes = bytes.saturating_add(b);
            tcp_packets = tcp_packets.saturating_add(tp);
            tcp_bytes = tcp_bytes.saturating_add(tb);
            udp_packets = udp_packets.saturating_add(up);
            udp_bytes = udp_bytes.saturating_add(ub);
        }

        if !chain_present {
            return None;
        }

        let proc_dir = std::env::var_os("ROUTEHUB_ZAPRET_PROC")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/proc"));
        let queue_seq = queue_seq_at(&proc_dir, queue).unwrap_or(0);
        let mode = state_mode.unwrap_or_else(|| detect_queue_mode(&proc_dir));
        let reply_hook_active = in4.is_some();

        Some(ZapretCounters::from_detailed(
            packets,
            bytes,
            queue_seq,
            diag_packets,
            mode,
            udp_reachable,
            reply_hook_active,
            tcp_packets,
            tcp_bytes,
            udp_packets,
            udp_bytes,
        ))
    }

    fn read_active_pid(&self) -> Option<u32> {
        let state_dir = zapret_run_dir();
        let state = std::fs::read_to_string(state_dir.join("child")).ok()?;
        let pid = state.split_whitespace().next()?.parse::<i32>().ok()?;
        if pid > 1
            // SAFETY: kill(pid, 0) checks process liveness without sending a signal.
            && unsafe { libc::kill(pid, 0) } == 0
        {
            Some(pid as u32)
        } else {
            None
        }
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

        let state_dir = zapret_run_dir();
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

    pub fn migrate_legacy_voice_ports(&self) -> bool {
        use std::os::unix::fs::PermissionsExt;
        const LEGACY: &str = "UDP_VOICE_PORTS=19294:19344,50000:50100";
        const UPDATED: &str = "UDP_VOICE_PORTS=19294:19344,50000:65535";
        let path = self.data_dir.join("zapret.conf");
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            return false;
        };
        if !meta.is_file() {
            return false;
        }
        let Ok(content) = std::fs::read_to_string(&path) else {
            return false;
        };
        let mut changed = false;
        let trailing_newline = content.ends_with('\n');
        let migrated_lines: Vec<&str> = content
            .lines()
            .map(|line| {
                if line.trim() == LEGACY {
                    changed = true;
                    UPDATED
                } else {
                    line
                }
            })
            .collect();
        if !changed {
            return false;
        }
        let mut next = migrated_lines.join("\n");
        if trailing_newline {
            next.push('\n');
        }
        let tmp = self
            .data_dir
            .join(format!("zapret.conf.migrate.{}", std::process::id()));
        if std::fs::write(&tmp, next.as_bytes()).is_ok() {
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
            if std::fs::rename(&tmp, &path).is_ok() {
                return true;
            }
            let _ = std::fs::remove_file(&tmp);
        }
        false
    }

    pub async fn reload(&self, before: &Selected, after: &Selected) -> Result<()> {
        if !after.zapret_active() {
            return if before.zapret_active() {
                self.run("stop", after, None).await
            } else {
                Ok(())
            };
        }
        self.run("check", after, None).await?;
        let _ = self.run("stop", before, None).await;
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
        self.set_active_trial(None);
        let output = timeout(Duration::from_secs(6), self.helper("trial-stop").output())
            .await
            .context("Zapret не ответил при очистке пробной очереди")??;
        ensure!(
            output.status.success(),
            "Не удалось очистить пробную очередь Zapret"
        );
        Ok(())
    }

    async fn run_trial_with_args(&self, action: &str, args: &[String]) -> Result<()> {
        let mut command = self.helper(action);
        let mut staged = NamedTempFile::new()?;
        for arg in args {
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

    pub async fn auto_probe(
        &self,
        service: &str,
        test_udp: bool,
    ) -> Result<(Vec<ZapretProbeScore>, Option<String>), AutoProbeError> {
        if !SERVICES.contains(&service) {
            return Err(AutoProbeError::BadRequest(
                "Укажите YouTube или Discord".into(),
            ));
        }
        let _permit = self
            .probe_slot
            .try_acquire()
            .map_err(|_| AutoProbeError::Busy)?;
        let (domains, host, stage1_path, stage2_path, test_stun) = match service {
            "youtube" => (
                YOUTUBE_DOMAINS,
                "www.youtube.com",
                "/robots.txt",
                "/",
                false,
            ),
            "discord" => (
                DISCORD_DOMAINS,
                "discord.com",
                "/api/v10/gateway",
                "/login",
                true,
            ),
            _ => unreachable!(),
        };
        let mut candidate_ids = zapret_strategies::discover_builtin_ids(&self.data_dir);
        for custom in zapret_strategies::load_custom_strategies(&self.data_dir) {
            if custom.services.iter().any(|s| s == service) && !candidate_ids.contains(&custom.id) {
                candidate_ids.push(custom.id);
            }
        }
        let (queue_base, _, _) = self.read_runtime_hint();
        let trial_queue = queue_base.saturating_add(1);
        let started = Instant::now();
        let mut results = Vec::with_capacity(candidate_ids.len());

        for id in candidate_ids {
            if started.elapsed() >= AUTO_TUNE_BUDGET {
                results.push(zapret_strategies::score_probe_result(
                    id,
                    "canceled".into(),
                    None,
                    None,
                    "skipped".into(),
                    None,
                    None,
                    "skipped".into(),
                    "Проверка завершилась по лимиту времени (75с) до запуска варианта.".into(),
                ));
                continue;
            }
            let Ok(data) = self.strategy(service, &id) else {
                results.push(zapret_strategies::score_probe_result(
                    id,
                    "unavailable".into(),
                    None,
                    None,
                    "skipped".into(),
                    None,
                    None,
                    "skipped".into(),
                    "Файл стратегии не установлен.".into(),
                ));
                continue;
            };
            let Ok(parsed) = zapret_strategies::parse_managed_blocks(&data) else {
                results.push(zapret_strategies::score_probe_result(
                    id,
                    "unavailable".into(),
                    None,
                    None,
                    "skipped".into(),
                    None,
                    None,
                    "skipped".into(),
                    "Некорректный формат файла стратегии.".into(),
                ));
                continue;
            };
            let score = self
                .probe_single_strategy(
                    &id,
                    &parsed,
                    domains,
                    host,
                    stage1_path,
                    stage2_path,
                    trial_queue,
                    test_udp,
                    test_stun,
                )
                .await;
            results.push(score);
        }

        let recommended = zapret_strategies::pick_recommended(&mut results);
        Ok((results, recommended))
    }

    pub async fn probe_domain(
        &self,
        raw_domain: &str,
        raw_path: Option<&str>,
        strategy_ids: Option<Vec<String>>,
        test_udp: bool,
    ) -> Result<(String, Vec<ZapretProbeScore>, Option<String>), AutoProbeError> {
        let domain = zapret_strategies::validate_probe_domain(raw_domain)
            .map_err(|e| AutoProbeError::BadRequest(e.to_string()))?;
        let path = zapret_strategies::validate_probe_path(raw_path)
            .map_err(|e| AutoProbeError::BadRequest(e.to_string()))?;

        // Critic H6: Resolve and enforce public IPv4 SSRF guard before acquiring trial queue.
        let resolved_ipv4 = resolve_public_ipv4(&domain)
            .await
            .map_err(AutoProbeError::BadRequest)?;

        let candidates: Vec<(String, ParsedManagedStrategy)> = if let Some(ids) = strategy_ids {
            if ids.is_empty() || ids.len() > 16 {
                return Err(AutoProbeError::BadRequest(
                    "Укажите от 1 до 16 стратегий для проверки".into(),
                ));
            }
            let mut list = Vec::with_capacity(ids.len());
            for id in ids {
                let parsed = self
                    .load_any_managed_strategy(&id)
                    .map_err(|e| AutoProbeError::BadRequest(format!("Стратегия {id}: {e}")))?;
                list.push((id, parsed));
            }
            list
        } else {
            let mut ids = zapret_strategies::discover_builtin_ids(&self.data_dir);
            for custom in zapret_strategies::load_custom_strategies(&self.data_dir) {
                if !ids.contains(&custom.id) {
                    ids.push(custom.id);
                }
            }
            let mut list = Vec::new();
            for id in ids {
                if let Ok(parsed) = self.load_any_managed_strategy(&id) {
                    list.push((id, parsed));
                }
            }
            list
        };

        let _permit = self
            .probe_slot
            .try_acquire()
            .map_err(|_| AutoProbeError::Busy)?;

        let (queue_base, _, _) = self.read_runtime_hint();
        let trial_queue = queue_base.saturating_add(1);
        let started = Instant::now();
        let mut results = Vec::with_capacity(candidates.len());

        for (id, parsed) in candidates {
            if started.elapsed() >= AUTO_TUNE_BUDGET {
                results.push(zapret_strategies::score_probe_result(
                    id,
                    "canceled".into(),
                    None,
                    None,
                    "skipped".into(),
                    None,
                    None,
                    "skipped".into(),
                    "Проверка завершилась по лимиту времени до запуска варианта.".into(),
                ));
                continue;
            }
            let _ = resolved_ipv4;
            let score = self
                .probe_single_strategy(
                    &id,
                    &parsed,
                    &domain,
                    &domain,
                    &path,
                    &path,
                    trial_queue,
                    test_udp,
                    false,
                )
                .await;
            results.push(score);
        }

        let recommended = zapret_strategies::pick_recommended(&mut results);
        Ok((domain, results, recommended))
    }

    #[allow(clippy::too_many_arguments)]
    async fn probe_single_strategy(
        &self,
        id: &str,
        parsed: &ParsedManagedStrategy,
        domains: &str,
        host: &str,
        stage1_path: &str,
        stage2_path: &str,
        trial_queue: u16,
        test_udp: bool,
        test_stun: bool,
    ) -> ZapretProbeScore {
        let mut shared = Vec::new();
        let mut profiles = Vec::new();
        zapret_strategies::emit_blocks_for_domains(
            parsed,
            domains,
            &self.helper_dir,
            None,
            &mut shared,
            &mut profiles,
        );
        shared.extend(profiles);
        let trial_args = shared;

        if let Err(err) = self.run_trial_with_args("trial-check", &trial_args).await {
            return zapret_strategies::score_probe_result(
                id.to_owned(),
                "unavailable".into(),
                None,
                None,
                "skipped".into(),
                None,
                None,
                "skipped".into(),
                err.to_string(),
            );
        }

        self.set_active_trial(Some(ActiveTrial {
            queue: trial_queue,
            strategy: id.to_owned(),
        }));

        let outcome = if self
            .run_trial_with_args("trial-start", &trial_args)
            .await
            .is_ok()
        {
            self.run_three_stage_probe(id, host, stage1_path, stage2_path, test_udp, test_stun)
                .await
        } else {
            zapret_strategies::score_probe_result(
                id.to_owned(),
                "unavailable".into(),
                None,
                None,
                "skipped".into(),
                None,
                None,
                "skipped".into(),
                "Не удалось открыть пробную очередь Zapret.".into(),
            )
        };

        let _ = self.cleanup_trial().await;
        outcome
    }

    async fn run_three_stage_probe(
        &self,
        id: &str,
        host: &str,
        stage1_path: &str,
        stage2_path: &str,
        test_udp: bool,
        test_stun: bool,
    ) -> ZapretProbeScore {
        // Stage 1: TLS 1.3 + HTTP status (4s timeout, SO_MARK = 0x02100000, queue 315 TCP counter)
        let Some(before_diag) = self.runtime_sample_detailed("trial-diagnostic").await else {
            return zapret_strategies::score_probe_result(
                id.to_owned(),
                "unavailable".into(),
                None,
                None,
                "skipped".into(),
                None,
                None,
                "skipped".into(),
                "Служба Zapret RouteHub не подтвердила готовность пробной очереди.".into(),
            );
        };
        let queue = before_diag.queue;
        let before_q = queue_sample(queue);
        let s1_start = Instant::now();
        let s1_res = timeout(
            STAGE1_TIMEOUT,
            marked_https_host(host, stage1_path, TRIAL_BIT),
        )
        .await;
        let latency_ms = s1_start.elapsed().as_millis() as u64;

        let http_status = match s1_res {
            Ok(Ok(code)) if (200..400).contains(&code) => code,
            Ok(Ok(code)) => {
                return zapret_strategies::score_probe_result(
                    id.to_owned(),
                    "failed".into(),
                    Some(code),
                    Some(latency_ms),
                    "skipped".into(),
                    None,
                    None,
                    "skipped".into(),
                    format!("Проверочный адрес вернул ошибочный статус HTTP {code}."),
                );
            }
            Ok(Err(ProbeError::NoMark)) => {
                return zapret_strategies::score_probe_result(
                    id.to_owned(),
                    "unavailable".into(),
                    None,
                    Some(latency_ms),
                    "skipped".into(),
                    None,
                    None,
                    "skipped".into(),
                    "Не удалось открыть соединение с меткой Zapret.".into(),
                );
            }
            _ => {
                return zapret_strategies::score_probe_result(
                    id.to_owned(),
                    "failed".into(),
                    None,
                    Some(latency_ms),
                    "skipped".into(),
                    None,
                    None,
                    "skipped".into(),
                    "HTTPS-проверка с меткой Zapret завершилась ошибкой или истекло время ожидания."
                        .into(),
                );
            }
        };

        let after_diag = self.runtime_sample_detailed("trial-diagnostic").await;
        let q_advanced = before_q
            .zip(queue_sample(queue))
            .is_some_and(|((p1, s1), (p2, s2))| p1 == p2 && s2 > s1);
        let tcp_advanced = after_diag
            .as_ref()
            .is_some_and(|d| d.queue == queue && d.tcp_packets > before_diag.tcp_packets);

        let stage1_status = if q_advanced && tcp_advanced {
            "verified"
        } else {
            "unverified"
        };

        // Short-circuit Stage 2 & Stage 3 if Stage 1 was not verified
        if stage1_status != "verified" {
            return zapret_strategies::score_probe_result(
                id.to_owned(),
                stage1_status.into(),
                Some(http_status),
                Some(latency_ms),
                "skipped".into(),
                None,
                None,
                "skipped".into(),
                "HTTPS с меткой RouteHub ответил, но обработка очередью Zapret не подтверждена."
                    .into(),
            );
        }

        // Stage 2: 32 KiB Body Download Probe (TSPU 16KB Stall Detector, 5s timeout)
        let s2_start = Instant::now();
        let (body16k_status, body_bytes) =
            marked_body_32k_probe(host, stage2_path, TRIAL_BIT, STAGE2_TIMEOUT).await;
        let body_download_ms = s2_start.elapsed().as_millis() as u64;

        // Stage 3: UDP QUIC (>=1200B padded Initial on UDP:443) + STUN (RFC 5389 on UDP:3478)
        let udp_status = if test_udp {
            let before_udp = self.runtime_sample_detailed("trial-diagnostic").await;
            let before_q_udp = queue_sample(queue);
            let udp_ok =
                marked_udp_quic_stun_probe(host, TRIAL_BIT, STAGE3_TIMEOUT, test_stun).await;
            let after_udp = self.runtime_sample_detailed("trial-diagnostic").await;
            let udp_counter_advanced =
                before_udp
                    .as_ref()
                    .zip(after_udp.as_ref())
                    .is_some_and(|(b, a)| {
                        a.udp_packets > b.udp_packets || a.tcp_packets > b.tcp_packets
                    })
                    || before_q_udp
                        .zip(queue_sample(queue))
                        .is_some_and(|((p1, s1), (p2, s2))| p1 == p2 && s2 > s1);
            if udp_ok && udp_counter_advanced {
                "ok"
            } else {
                "timeout"
            }
        } else {
            "skipped"
        };

        let message = match (body16k_status, udp_status) {
            ("ok", "ok") => {
                "TLS, загрузка >32 КиБ (без TSPU 16KB stall) и UDP QUIC/STUN подтверждены."
            }
            ("ok", _) => "TLS и загрузка >32 КиБ подтверждены без обрыва 16KB.",
            ("small", "ok") => "TLS и UDP подтверждены (страница <32 КиБ загружена полностью).",
            ("small", _) => "TLS подтверждён, ответ <32 КиБ загружен полностью.",
            ("stalled", _) => {
                "TLS прошёл, но загрузка тела зависла (возможна блокировка TSPU 16KB)."
            }
            _ => "TLS прошёл, но проверка загрузки тела завершилась ошибкой.",
        };

        zapret_strategies::score_probe_result(
            id.to_owned(),
            stage1_status.into(),
            Some(http_status),
            Some(latency_ms),
            body16k_status.into(),
            Some(body_bytes),
            Some(body_download_ms),
            udp_status.into(),
            message.into(),
        )
    }

    #[cfg(test)]
    pub async fn auto(
        &self,
        selected: &Selected,
        service: &str,
    ) -> Result<(Vec<Value>, Option<String>)> {
        ensure!(
            !(selected.youtube && selected.youtube_strategy == "custom"
                || selected.discord && selected.discord_strategy == "custom"),
            "для проверки отдельных конфигураций отключите общий локальный профиль Zapret"
        );
        let (scores, best) = self
            .auto_probe(service, true)
            .await
            .map_err(|e| anyhow::anyhow!("{}", e.message()))?;
        let values = scores
            .into_iter()
            .map(|s| serde_json::to_value(s).unwrap_or_default())
            .collect();
        Ok((values, best))
    }

    async fn runtime_sample_detailed(&self, action: &str) -> Option<DiagSample> {
        let output = timeout(Duration::from_secs(2), self.helper(action).output())
            .await
            .ok()?
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = std::str::from_utf8(&output.stdout).ok()?;
        parse_diagnostic_sample(text)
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
        let (host, path) = match service {
            "youtube" => ("www.youtube.com", "/robots.txt"),
            "discord" => ("discord.com", "/api/v10/gateway"),
            _ => {
                return json!({"service":service,"status":"failed","message":"Неизвестный сервис Zapret."});
            }
        };
        timeout(limit, async {
            let Some(before_diag) = self.runtime_sample_detailed(diagnostic_action).await else {
                return unavailable();
            };
            let queue = before_diag.queue;
            let packets = before_diag.tcp_packets;
            let before = queue_sample(queue);
            let started = Instant::now();
            let http = marked_https_host(host, path, extra_mark).await;
            let latency = started.elapsed().as_millis() as u64;
            let status = match http {
                Ok(status) if (200..300).contains(&status) => status,
                Ok(status) => {
                    return json!({"service":service,"status":"failed","latencyMs":latency,
                    "httpStatus":status,"message":"Проверочный адрес вернул ошибочный статус HTTP."});
                }
                Err(ProbeError::NoMark) => {
                    return json!({"service":service,"status":"unavailable","latencyMs":latency,
                    "message":"Не удалось открыть соединение с меткой Zapret."});
                }
                #[cfg(target_os = "linux")]
                Err(ProbeError::Connection) => {
                    return json!({"service":service,"status":"failed","latencyMs":latency,
                    "message":"HTTPS-проверка с меткой Zapret завершилась ошибкой или истекло время ожидания."});
                }
            };
            let after = self.runtime_sample_detailed(diagnostic_action).await;
            let counters = before
                .zip(queue_sample(queue))
                .is_some_and(|((pid, seq), (after_pid, after_seq))| {
                    pid == after_pid && after_seq > seq
                });
            if counters && after.is_some_and(|d| d.queue == queue && d.tcp_packets > packets) {
                json!({"service":service,"status":"verified","httpStatus":status,"latencyMs":latency,
                    "message":"Проверочный HTTPS-запрос прошёл через диагностическое правило и очередь Zapret RouteHub."})
            } else {
                json!({"service":service,"status":"unverified","httpStatus":status,"latencyMs":latency,
                    "message":"HTTPS с меткой RouteHub ответил. Обработка этого соединения движком Zapret не подтверждена."})
            }
        })
        .await
        .unwrap_or_else(|_| {
            json!({"service":service,"status":"failed",
            "message":"HTTPS-проверка с меткой Zapret завершилась ошибкой или истекло время ожидания."})
        })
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

    fn load_any_managed_strategy(&self, id: &str) -> Result<ParsedManagedStrategy> {
        if let Ok(data) = zapret_strategies::read_custom_strategy_args(&self.data_dir, id) {
            return zapret_strategies::parse_managed_blocks(&data);
        }
        for svc in SERVICES {
            if let Ok(data) = zapret_strategies::read_builtin_strategy_args(&self.data_dir, svc, id)
            {
                return zapret_strategies::parse_managed_blocks(&data);
            }
        }
        bail!("файл стратегии {id:?} не найден")
    }

    fn strategy(&self, service: &str, id: &str) -> Result<String> {
        ensure!(SERVICES.contains(&service), "неизвестный сервис Zapret");
        if id == "custom" {
            let path = self.data_dir.join("zapret.args");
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
            return Ok(data);
        }
        // Check custom strategy index first
        let customs = zapret_strategies::load_custom_strategies(&self.data_dir);
        if let Some(meta) = customs.iter().find(|c| c.id == id) {
            ensure!(
                meta.services.iter().any(|s| s == service),
                "стратегия {id:?} не предназначена для сервиса {service}"
            );
            return zapret_strategies::read_custom_strategy_args(&self.data_dir, id);
        }
        // Built-in preset file
        zapret_strategies::read_builtin_strategy_args(&self.data_dir, service, id)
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
            let parsed = zapret_strategies::parse_managed_blocks(&data)?;
            let trial_filter = trial.map(|_| {
                let value = if index == trial_index { TRIAL_BIT } else { 0 };
                (value, TRIAL_BIT)
            });
            zapret_strategies::emit_blocks_for_domains(
                &parsed,
                domains,
                &self.helper_dir,
                trial_filter,
                &mut shared,
                &mut profiles,
            );
        }
        shared.extend(profiles);
        Ok(shared)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DiagSample {
    queue: u16,
    tcp_packets: u64,
    udp_packets: u64,
}

fn parse_diagnostic_sample(text: &str) -> Option<DiagSample> {
    let mut fields = text.split_whitespace();
    if fields.next() != Some("running") {
        return None;
    }
    let mut queue = None;
    let mut packets = None;
    let mut tcp_packets = None;
    let mut udp_packets = 0u64;
    for token in fields {
        let (k, v) = token.split_once('=')?;
        match k {
            "queue" => queue = Some(v.parse::<u16>().ok()?),
            "packets" => packets = Some(v.parse::<u64>().ok()?),
            "tcp" | "tcp_packets" => tcp_packets = Some(v.parse::<u64>().ok()?),
            "udp" | "udp_packets" => udp_packets = v.parse::<u64>().ok()?,
            _ => {}
        }
    }
    Some(DiagSample {
        queue: queue?,
        tcp_packets: tcp_packets.or(packets)?,
        udp_packets,
    })
}

fn zapret_run_dir() -> PathBuf {
    std::env::var_os("ROUTEHUB_ZAPRET_RUN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/run/routehub-zapret"))
}

pub fn read_bounded_log(path: &Path, max_lines: usize, max_bytes: usize) -> ZapretLogsResponse {
    let Ok(mut file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return ZapretLogsResponse {
            lines: Vec::new(),
            truncated: false,
            size_bytes: 0,
        };
    };
    let Ok(meta) = file.metadata() else {
        return ZapretLogsResponse {
            lines: Vec::new(),
            truncated: false,
            size_bytes: 0,
        };
    };
    if !meta.is_file() {
        return ZapretLogsResponse {
            lines: Vec::new(),
            truncated: false,
            size_bytes: 0,
        };
    }
    let total_len = meta.len() as usize;
    let mut truncated = false;
    if total_len > max_bytes {
        truncated = true;
        let offset = (total_len - max_bytes) as u64;
        if file.seek(SeekFrom::Start(offset)).is_err() {
            return ZapretLogsResponse {
                lines: Vec::new(),
                truncated: true,
                size_bytes: total_len,
            };
        }
    }
    let mut buf = Vec::with_capacity(total_len.min(max_bytes));
    if file.take(max_bytes as u64).read_to_end(&mut buf).is_err() {
        return ZapretLogsResponse {
            lines: Vec::new(),
            truncated,
            size_bytes: total_len,
        };
    }
    let text = String::from_utf8_lossy(&buf);
    let mut all_lines: Vec<String> = text.lines().map(str::to_owned).collect();
    if truncated && !all_lines.is_empty() {
        // Drop partial first line after mid-file seek
        all_lines.remove(0);
    }
    if all_lines.len() > max_lines {
        truncated = true;
        let drop_count = all_lines.len() - max_lines;
        all_lines.drain(..drop_count);
    }
    ZapretLogsResponse {
        lines: all_lines,
        truncated,
        size_bytes: total_len,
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

async fn read_iptables_chain(
    tool: &str,
    chain: &str,
    custom_path: Option<&std::ffi::OsStr>,
) -> Option<String> {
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
        chain,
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
        chain,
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

pub fn parse_iptables_counters_detailed(output: &str) -> (u64, u64, u64, u64, u64, u64, u64) {
    let mut packets = 0u64;
    let mut bytes = 0u64;
    let mut diag_packets = 0u64;
    let mut tcp_packets = 0u64;
    let mut tcp_bytes = 0u64;
    let mut udp_packets = 0u64;
    let mut udp_bytes = 0u64;
    for line in output.lines() {
        let mut fields = line.split_whitespace();
        let (Some(num_str), Some(pkts_str), Some(bytes_str), Some(target), Some(proto)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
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
            match proto {
                "tcp" => {
                    tcp_packets = tcp_packets.saturating_add(pkts);
                    tcp_bytes = tcp_bytes.saturating_add(rule_bytes);
                }
                "udp" => {
                    udp_packets = udp_packets.saturating_add(pkts);
                    udp_bytes = udp_bytes.saturating_add(rule_bytes);
                }
                _ => {}
            }
        }
    }
    (
        packets,
        bytes,
        diag_packets,
        tcp_packets,
        tcp_bytes,
        udp_packets,
        udp_bytes,
    )
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn parse_iptables_counters(output: &str) -> (u64, u64, u64) {
    let (packets, bytes, diag_packets, ..) = parse_iptables_counters_detailed(output);
    (packets, bytes, diag_packets)
}

pub fn parse_counters_kv(text: &str, udp_reachable: bool) -> Option<ZapretCounters> {
    let mut packets = None;
    let mut bytes = None;
    let mut queue_seq = None;
    let mut diag_packets = None;
    let mut mode = None;
    let mut reply_hook = false;
    let mut tcp_packets = None;
    let mut tcp_bytes = None;
    let mut udp_packets = None;
    let mut udp_bytes = None;
    for token in text.split_whitespace() {
        let (key, value) = token.split_once('=')?;
        match key {
            "packets" => packets = Some(value.parse::<u64>().ok()?),
            "bytes" => bytes = Some(value.parse::<u64>().ok()?),
            "queue_seq" => queue_seq = Some(value.parse::<u64>().ok()?),
            "diag_packets" => diag_packets = Some(value.parse::<u64>().ok()?),
            "tcp_packets" => tcp_packets = Some(value.parse::<u64>().ok()?),
            "tcp_bytes" => tcp_bytes = Some(value.parse::<u64>().ok()?),
            "udp_packets" => udp_packets = Some(value.parse::<u64>().ok()?),
            "udp_bytes" => udp_bytes = Some(value.parse::<u64>().ok()?),
            "reply_hook" => reply_hook = matches!(value, "1" | "true" | "active"),
            "mode" => {
                if !matches!(value, "" | "connbytes" | "userspace") {
                    return None;
                }
                mode = Some(value.to_owned());
            }
            _ => {}
        }
    }
    let pkts = packets?;
    let bts = bytes?;
    Some(ZapretCounters::from_detailed(
        pkts,
        bts,
        queue_seq?,
        diag_packets?,
        mode?,
        udp_reachable,
        reply_hook,
        tcp_packets.unwrap_or(pkts),
        tcp_bytes.unwrap_or(bts),
        udp_packets.unwrap_or(0),
        udp_bytes.unwrap_or(0),
    ))
}

async fn resolve_public_ipv4(domain: &str) -> Result<std::net::Ipv4Addr, String> {
    use std::net::SocketAddr;
    let addrs = timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((domain, 443)),
    )
    .await
    .map_err(|_| format!("Таймаут DNS-разрешения домена {domain}"))?
    .map_err(|_| format!("Не удалось разрешить домен {domain}"))?;
    let mut saw_any = false;
    for addr in addrs {
        saw_any = true;
        if let SocketAddr::V4(v4) = addr
            && routehub_subscriptions::is_public_ipv4(*v4.ip())
        {
            return Ok(*v4.ip());
        }
    }
    if saw_any {
        Err(format!(
            "Домен {domain} разрешился в частный или зарезервированный IP-адрес (SSRF заблокирован)"
        ))
    } else {
        Err(format!(
            "Для домена {domain} не найдены публичные IPv4-адреса"
        ))
    }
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
async fn connect_marked_tls(
    host: &str,
    extra: u32,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, ProbeError> {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        os::fd::AsRawFd,
        sync::Arc,
    };
    use tokio::net::{TcpSocket, lookup_host};
    use tokio_rustls::{
        TlsConnector,
        rustls::{ClientConfig, RootCertStore, crypto::ring, pki_types::ServerName},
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
    let server = ServerName::try_from(host.to_owned()).map_err(|_| ProbeError::Connection)?;
    TlsConnector::from(Arc::new(config))
        .connect(server, stream)
        .await
        .map_err(failed)
}

#[cfg(target_os = "linux")]
async fn marked_https_host(host: &str, path: &str, extra: u32) -> Result<u16, ProbeError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let failed = |_: std::io::Error| ProbeError::Connection;
    let mut tls = connect_marked_tls(host, extra).await?;
    tls.write_all(
        format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: RouteHub\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .map_err(failed)?;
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
async fn marked_https_host(_: &str, _: &str, _: u32) -> Result<u16, ProbeError> {
    Err(ProbeError::NoMark)
}

#[cfg(target_os = "linux")]
async fn marked_body_32k_probe(
    host: &str,
    path: &str,
    extra: u32,
    limit: Duration,
) -> (&'static str, u64) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut body_bytes = 0u64;
    let res = timeout(limit, async {
        let mut tls = connect_marked_tls(host, extra).await.map_err(|_| ())?;
        tls.write_all(
            format!(
                "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: RouteHub\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .map_err(|_| ())?;
        let mut header_buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        let mut headers_done = false;
        while body_bytes < BODY_PROBE_TARGET_BYTES as u64 {
            let n = match tls.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => return Err(()),
            };
            if !headers_done {
                header_buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    headers_done = true;
                    let after = header_buf.len().saturating_sub(pos + 4);
                    body_bytes = body_bytes.saturating_add(after as u64);
                } else if header_buf.len() > 32 * 1024 {
                    return Err(());
                }
            } else {
                body_bytes = body_bytes.saturating_add(n as u64);
            }
        }
        Ok::<(), ()>(())
    })
    .await;

    match res {
        Ok(Ok(())) if body_bytes >= BODY_PROBE_TARGET_BYTES as u64 => ("ok", body_bytes),
        Ok(Ok(())) if body_bytes > 0 => ("small", body_bytes),
        Ok(Ok(())) => ("failed", 0),
        Err(_) | Ok(Err(())) if body_bytes >= BODY_STALL_THRESHOLD_BYTES => ("stalled", body_bytes),
        _ => ("failed", body_bytes),
    }
}

#[cfg(not(target_os = "linux"))]
async fn marked_body_32k_probe(_: &str, _: &str, _: u32, _: Duration) -> (&'static str, u64) {
    ("skipped", 0)
}

/// Build a RFC 9000 >=1200-byte padded QUIC v1 Initial datagram for Stage 3 UDP probing.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn build_quic_initial_packet() -> Vec<u8> {
    let mut pkt = vec![0u8; 1200];
    // Long header (0x80) | Fixed bit (0x40) | Initial type (0x00) = 0xc0
    pkt[0] = 0xc0;
    // Version: QUIC v1 = 0x00000001
    pkt[1..5].copy_from_slice(&1u32.to_be_bytes());
    // DCID len = 8
    pkt[5] = 8;
    let mut rand = [0u8; 16];
    let _ = getrandom::fill(&mut rand);
    pkt[6..14].copy_from_slice(&rand[..8]);
    // SCID len = 8
    pkt[14] = 8;
    pkt[15..23].copy_from_slice(&rand[8..16]);
    // Token length = 0, payload length (2-byte varint for 1174 = 0x4496)
    pkt[23] = 0;
    pkt[24] = 0x44;
    pkt[25] = 0x96;
    pkt
}

/// Build a 20-byte RFC 5389 STUN Binding Request.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn build_stun_binding_request() -> [u8; 20] {
    let mut req = [0u8; 20];
    // Message Type: Binding Request (0x0001)
    req[0] = 0x00;
    req[1] = 0x01;
    // Message Length: 0
    req[2] = 0x00;
    req[3] = 0x00;
    // Magic Cookie: 0x2112A442
    req[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
    // 12-byte Transaction ID
    let _ = getrandom::fill(&mut req[8..20]);
    req
}

#[cfg(target_os = "linux")]
async fn marked_udp_quic_stun_probe(
    host: &str,
    extra: u32,
    limit: Duration,
    test_stun: bool,
) -> bool {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        os::fd::AsRawFd,
    };
    use tokio::net::{UdpSocket, lookup_host};

    let Ok(addrs) = lookup_host((host, 443)).await else {
        return false;
    };
    let Some(target_ip) = addrs.into_iter().find_map(|a| match a {
        SocketAddr::V4(v4) if routehub_subscriptions::is_public_ipv4(*v4.ip()) => Some(*v4.ip()),
        _ => None,
    }) else {
        return false;
    };

    let mark = probe_socket_mark(extra);
    let quic_ok = timeout(limit, async {
        let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
        // SAFETY: mark is live u32, fd belongs to sock.
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark as *const u32).cast(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return None;
        }
        let pkt = build_quic_initial_packet();
        sock.send_to(&pkt, SocketAddr::from((target_ip, 443)))
            .await
            .ok()?;
        let mut buf = [0u8; 2048];
        let (n, _) = sock.recv_from(&mut buf).await.ok()?;
        (n > 0).then_some(())
    })
    .await
    .is_ok_and(|res| res.is_some());

    if !test_stun {
        return quic_ok;
    }

    let stun_ok = timeout(limit, async {
        let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
        // SAFETY: mark is live u32, fd belongs to sock.
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark as *const u32).cast(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return None;
        }
        let stun_target = lookup_host(("stun.l.google.com", 3478))
            .await
            .ok()
            .and_then(|iter| {
                iter.into_iter().find_map(|a| match a {
                    SocketAddr::V4(v4) if routehub_subscriptions::is_public_ipv4(*v4.ip()) => {
                        Some(SocketAddr::V4(v4))
                    }
                    _ => None,
                })
            })
            .unwrap_or_else(|| SocketAddr::from((target_ip, 3478)));
        let req = build_stun_binding_request();
        sock.send_to(&req, stun_target).await.ok()?;
        let mut buf = [0u8; 512];
        let (n, _) = sock.recv_from(&mut buf).await.ok()?;
        // RFC 5389 Binding Success Response = 0x0101 + magic cookie 0x2112A442
        (n >= 20 && buf[4..8] == 0x2112_A442u32.to_be_bytes()).then_some(())
    })
    .await
    .is_ok_and(|res| res.is_some());

    quic_ok || stun_ok
}

#[cfg(not(target_os = "linux"))]
async fn marked_udp_quic_stun_probe(_: &str, _: u32, _: Duration, _: bool) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn managed_policy_rejects_profile_overrides() {
        let parsed = zapret_strategies::parse_managed_blocks(
            "--lua-init=@init\n--filter-tcp=443\n--lua-desync=fragment",
        )
        .unwrap();
        assert_eq!(parsed.shared, ["--lua-init=@init"]);
        assert_eq!(
            parsed.blocks[0].args,
            ["--filter-tcp=443", "--lua-desync=fragment"]
        );
        assert!(
            zapret_strategies::parse_managed_blocks(
                "--hostlist-domains=unrelated.example\n--lua-desync=fragment"
            )
            .is_err()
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
        let (packets, bytes, diag_packets, tcp_pkts, tcp_bytes, udp_pkts, udp_bytes) =
            parse_iptables_counters_detailed(sample);
        assert_eq!(diag_packets, 4);
        assert_eq!(packets, 50);
        assert_eq!(bytes, 12024);
        assert_eq!(tcp_pkts, 42);
        assert_eq!(tcp_bytes, 11000);
        assert_eq!(udp_pkts, 8);
        assert_eq!(udp_bytes, 1024);

        let counters =
            ZapretCounters::from_raw(packets, bytes, 54, diag_packets, "connbytes".into(), true);
        assert!(counters.packets_seen);
        assert!(counters.udp_reachable);
        assert_eq!(counters.mode, "connbytes");

        let diag_only = ZapretCounters::from_raw(0, 0, 4, 4, "userspace".into(), false);
        assert!(!diag_only.packets_seen);
        assert!(!diag_only.udp_reachable);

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
            "packets=12 bytes=3456 queue_seq=15 diag_packets=3 tcp_packets=10 tcp_bytes=3000 udp_packets=2 udp_bytes=456 reply_hook=1 mode=connbytes\n",
            true,
        )
        .unwrap();
        assert_eq!(parsed.packets, 12);
        assert_eq!(parsed.bytes, 3456);
        assert_eq!(parsed.queue_seq, 15);
        assert_eq!(parsed.diag_packets, 3);
        assert_eq!(parsed.tcp_packets, 10);
        assert_eq!(parsed.tcp_bytes, 3000);
        assert_eq!(parsed.udp_packets, 2);
        assert_eq!(parsed.udp_bytes, 456);
        assert!(parsed.reply_hook_active);
        assert!(parsed.packets_seen);
        assert_eq!(parsed.mode, "connbytes");
        assert!(parsed.udp_reachable);

        let inactive = parse_counters_kv(
            "packets=0 bytes=0 queue_seq=0 diag_packets=0 tcp_packets=0 tcp_bytes=0 udp_packets=0 udp_bytes=0 reply_hook=0 mode=\n",
            false,
        )
        .unwrap();
        assert!(!inactive.packets_seen);
        assert_eq!(inactive.mode, "");
        assert!(!inactive.udp_reachable);
        assert!(!inactive.reply_hook_active);
        assert_eq!(inactive.tcp_packets, 0);
        assert_eq!(inactive.udp_packets, 0);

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
            "discordstatus.com",
            "discordsays.com",
            "discordsez.com",
            "discord.design",
            "discordactivities.com",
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

    #[test]
    fn quic_initial_and_stun_packets_match_rfc_wire_format() {
        let quic = build_quic_initial_packet();
        assert!(quic.len() >= 1200);
        assert_eq!(quic[0], 0xc0);
        assert_eq!(&quic[1..5], &1u32.to_be_bytes());

        let stun = build_stun_binding_request();
        assert_eq!(stun.len(), 20);
        assert_eq!(&stun[0..2], &[0x00, 0x01]);
        assert_eq!(&stun[4..8], &0x2112_A442u32.to_be_bytes());
    }

    #[test]
    fn read_bounded_log_enforces_32kib_cap_and_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let log_file = dir.path().join("nfqws2.log");
        let mut content = String::new();
        for i in 0..2000 {
            content.push_str(&format!("line {i:04}: nfqws2 desync event payload\n"));
        }
        std::fs::write(&log_file, &content).unwrap();

        let res = read_bounded_log(&log_file, 10, MAX_ZAPRET_LOG_BYTES);
        assert!(res.truncated);
        assert_eq!(res.lines.len(), 10);
        assert!(res.lines.last().unwrap().contains("line 1999"));
        assert_eq!(res.size_bytes, content.len());

        // Symlink MUST be rejected (O_NOFOLLOW)
        let link = dir.path().join("symlink.log");
        std::os::unix::fs::symlink(&log_file, &link).unwrap();
        let link_res = read_bounded_log(&link, 10, MAX_ZAPRET_LOG_BYTES);
        assert!(link_res.lines.is_empty());
        assert_eq!(link_res.size_bytes, 0);
    }

    #[tokio::test]
    async fn routehub_zapret_prefers_bundled_bin_nfqws2_over_stale_flat_binary() {
        let dir = tempfile::tempdir().unwrap();
        let helper_dir = dir.path().join("helpers");
        let data_dir = dir.path().join("etc");
        let bin_dir = helper_dir.join("zapret2/bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();

        let src_helper =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../module/zapret/routehub-zapret");
        let dst_helper = helper_dir.join("routehub-zapret");
        std::fs::copy(&src_helper, &dst_helper).unwrap();
        std::fs::set_permissions(&dst_helper, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Stale legacy flat v1.0.8 binary alongside upgraded bundled v1.0.9 binary.
        let legacy_flat = helper_dir.join("zapret2/nfqws2");
        std::fs::write(
            &legacy_flat,
            "#!/bin/sh\nprintf 'github version v1.0.8 (old) lua_compat_ver 6\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&legacy_flat, std::fs::Permissions::from_mode(0o755)).unwrap();

        let bundled = bin_dir.join("nfqws2");
        std::fs::write(
            &bundled,
            "#!/bin/sh\nprintf 'github version v1.0.9 (new) lua_compat_ver 6\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&bundled, std::fs::Permissions::from_mode(0o755)).unwrap();

        let zapret = Zapret::new(helper_dir.clone(), data_dir.clone());

        // Legacy flat path in zapret.conf must upgrade transparently to bundled zapret2/bin/nfqws2.
        for conf_nfqws in [
            legacy_flat.to_string_lossy().into_owned(),
            "/opt/lib/routehub/zapret2/nfqws2".into(),
            "/opt/lib/routehub/zapret2/bin/nfqws2".into(),
            "/opt/usr/bin/nfqws2".into(),
        ] {
            std::fs::write(
                data_dir.join("zapret.conf"),
                format!("ENABLED=1\nNFQWS={conf_nfqws}\n"),
            )
            .unwrap();
            assert_eq!(
                zapret.engine_version().await.as_deref(),
                Some("v1.0.9"),
                "expected bundled v1.0.9 for NFQWS={conf_nfqws}"
            );
        }

        // Explicit custom external override must still be respected.
        let custom_bin = dir.path().join("custom-nfqws2");
        std::fs::write(
            &custom_bin,
            "#!/bin/sh\nprintf 'github version v1.0.8 (custom) lua_compat_ver 6\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&custom_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(
            data_dir.join("zapret.conf"),
            format!("ENABLED=1\nNFQWS={}\n", custom_bin.display()),
        )
        .unwrap();
        assert_eq!(zapret.engine_version().await.as_deref(), Some("v1.0.8"));
    }
}
