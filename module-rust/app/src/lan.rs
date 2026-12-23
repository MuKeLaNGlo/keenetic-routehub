use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use tokio::{process::Command, time::timeout};

use crate::config::{ExtraLanSegment, Plan};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TproxyProbe {
    pub supported: bool,
    pub xt_tproxy: bool,
    pub xt_socket: bool,
    pub detail: String,
    pub checked_at: String,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HelperProbeOutput {
    supported: bool,
    xt_tproxy: bool,
    xt_socket: bool,
    detail: String,
}

pub async fn probe_tproxy(helper_dir: &Path) -> TproxyProbe {
    let checked_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = helper_dir;
        TproxyProbe {
            supported: false,
            xt_tproxy: false,
            xt_socket: false,
            detail: "Проверка модулей TPROXY доступна только на Linux".into(),
            checked_at,
        }
    }
    #[cfg(target_os = "linux")]
    {
        let helper = helper_dir.join("routehub-transparent");
        if let Ok(Ok(output)) = timeout(
            Duration::from_secs(3),
            Command::new(&helper)
                .arg("probe")
                .kill_on_drop(true)
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output(),
        )
        .await
            && output.status.success()
            && let Ok(parsed) = serde_json::from_slice::<HelperProbeOutput>(&output.stdout)
        {
            return TproxyProbe {
                supported: parsed.supported,
                xt_tproxy: parsed.xt_tproxy,
                xt_socket: parsed.xt_socket,
                detail: parsed.detail,
                checked_at,
            };
        }
        probe_tproxy_proc(&checked_at)
    }
}

#[cfg(target_os = "linux")]
fn probe_tproxy_proc(checked_at: &str) -> TproxyProbe {
    let xt_tproxy = std::fs::read_to_string("/proc/net/ip_tables_targets")
        .is_ok_and(|s| s.lines().any(|l| l.trim() == "TPROXY"));
    let xt_socket = std::fs::read_to_string("/proc/net/ip_tables_matches")
        .is_ok_and(|s| s.lines().any(|l| l.trim() == "socket"));
    let supported = xt_tproxy && xt_socket;
    let detail = if supported {
        "Модули ядра xt_TPROXY и xt_socket доступны"
    } else if !xt_tproxy && !xt_socket {
        "В ядре отсутствуют xt_TPROXY и xt_socket"
    } else if !xt_tproxy {
        "В ядре отсутствует цель xt_TPROXY"
    } else {
        "В ядре отсутствует модуль совпадений xt_socket"
    };
    TproxyProbe {
        supported,
        xt_tproxy,
        xt_socket,
        detail: detail.into(),
        checked_at: checked_at.to_owned(),
    }
}

fn format_extra_segments_env(segments: &[ExtraLanSegment]) -> String {
    segments
        .iter()
        .filter(|s| s.enabled)
        .map(|s| format!("{}:{}:{}", s.iface, s.cidr, s.router_ip))
        .collect::<Vec<_>>()
        .join(";")
}

pub struct Capture {
    helper: PathBuf,
    interface: String,
    source: String,
    listener: String,
    port: String,
    mode: Mode,
    extra_segments: Vec<ExtraLanSegment>,
}

#[derive(Clone, Copy)]
enum Mode {
    Redirect,
    Tproxy,
}

impl Capture {
    pub fn new(plan: &Plan, directory: &Path) -> Result<Self> {
        Self::build(plan, directory, true)
    }

    pub fn new_handoff(plan: &Plan, directory: &Path) -> Result<Self> {
        Self::build(plan, directory, false)
    }

    fn build(plan: &Plan, directory: &Path, check_port: bool) -> Result<Self> {
        ensure!(cfg!(target_os = "linux"), "Захват LAN доступен на Linux");
        let transparent = plan
            .transparent
            .as_ref()
            .context("флаг -allow-lan требует секцию transparent")?;
        let mode = if transparent.mode == "redirect-tcp" {
            Mode::Redirect
        } else {
            Mode::Tproxy
        };
        let helper = directory.join(match mode {
            Mode::Redirect => "routehub-redirect-tcp",
            Mode::Tproxy => "routehub-transparent",
        });
        let listener = plan.panel_host.clone();
        if check_port {
            let bind = match mode {
                Mode::Redirect => listener.as_str(),
                Mode::Tproxy => "127.0.0.1",
            };
            std::net::TcpListener::bind((bind, transparent.port))
                .context("порт захвата LAN занят")?;
        }
        Ok(Self {
            helper,
            mode,
            listener,
            interface: transparent.interface.clone(),
            source: transparent.source.clone(),
            port: transparent.port.to_string(),
            extra_segments: plan.extra_segments.clone(),
        })
    }

    pub async fn reconfigure_extra_segments(
        &mut self,
        segments: Vec<ExtraLanSegment>,
        engine_pid: Option<u32>,
    ) -> Result<()> {
        if self.extra_segments == segments {
            return Ok(());
        }
        let prev_segments = self.extra_segments.clone();
        self.extra_segments = segments;
        if matches!(self.mode, Mode::Redirect) {
            let _ = self.cleanup().await;
            let apply_result = async {
                self.prepare().await?;
                if let Some(pid) = engine_pid {
                    self.activate(pid).await?;
                }
                Ok::<(), anyhow::Error>(())
            }
            .await;
            if let Err(err) = apply_result {
                let _ = self.cleanup().await;
                self.extra_segments = prev_segments;
                let _ = self.prepare().await;
                if let Some(pid) = engine_pid {
                    let _ = self.activate(pid).await;
                }
                return Err(err);
            }
        }
        Ok(())
    }

    pub fn name(&self) -> &'static str {
        match self.mode {
            Mode::Redirect => "redirect-tcp",
            Mode::Tproxy => "tproxy",
        }
    }

    pub async fn prepare(&self) -> Result<()> {
        if matches!(self.mode, Mode::Redirect) {
            self.run(&[
                "prepare",
                &self.interface,
                &self.source,
                &self.listener,
                &self.port,
                &std::process::id().to_string(),
            ])
            .await?;
        }
        Ok(())
    }

    pub async fn activate(&self, engine_pid: u32) -> Result<()> {
        match self.mode {
            Mode::Redirect => self.run(&["activate", &engine_pid.to_string()]).await,
            Mode::Tproxy => {
                self.run(&[
                    "start",
                    &self.interface,
                    &self.source,
                    &self.port,
                    &std::process::id().to_string(),
                ])
                .await
            }
        }
    }

    pub async fn deactivate(&self) -> Result<()> {
        self.run(&[match self.mode {
            Mode::Redirect => "deactivate",
            Mode::Tproxy => "stop",
        }])
        .await
    }

    pub async fn refresh(&self) -> Result<()> {
        self.run(&["refresh"]).await
    }

    pub async fn cleanup(&self) -> Result<()> {
        self.run(&["stop"]).await
    }

    async fn run(&self, args: &[&str]) -> Result<()> {
        let extra_env = format_extra_segments_env(&self.extra_segments);
        let status = timeout(
            Duration::from_secs(6),
            Command::new(&self.helper)
                .args(args)
                .env("ROUTEHUB_EXTRA_SEGMENTS", &extra_env)
                .kill_on_drop(true)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status(),
        )
        .await
        .context("сетевой помощник не ответил")?
        .with_context(|| format!("не удалось запустить {}", self.name()))?;
        ensure!(
            status.success(),
            "сетевой помощник {}: команда {} завершилась со статусом {status}",
            self.name(),
            args[0]
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn capture_refresh_invokes_redirect_helper() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("invoked");
        let helper = dir.path().join("routehub-redirect-tcp");
        std::fs::write(
            &helper,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{}'\n",
                marker.display()
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&helper).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&helper, perms).unwrap();

        let capture = Capture {
            helper,
            interface: "br0".into(),
            source: "192.168.10.0/24".into(),
            listener: "192.168.10.1".into(),
            port: "18954".into(),
            mode: Mode::Redirect,
            extra_segments: Vec::new(),
        };
        capture.refresh().await.unwrap();
        assert_eq!(std::fs::read_to_string(&marker).unwrap().trim(), "refresh");
    }

    #[test]
    fn redirect_tcp_noquic_mock_iptables_lifecycle() {
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../module/tests/redirect_tcp_noquic.sh");
        assert!(script.is_file(), "missing test script {}", script.display());
        let output = std::process::Command::new("sh")
            .arg(&script)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "redirect_tcp_noquic.sh failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn routehub_transparent_probe_outputs_expected_json_for_present_and_missing_modules() {
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../module/redirect/routehub-transparent");
        assert!(script.is_file());
        let dir = tempfile::tempdir().unwrap();
        let proc_dir = dir.path().join("proc/net");
        let empty_mods = dir.path().join("mods");
        std::fs::create_dir_all(&proc_dir).unwrap();
        std::fs::create_dir_all(&empty_mods).unwrap();

        // Both present
        std::fs::write(proc_dir.join("ip_tables_targets"), "DNAT\nTPROXY\n").unwrap();
        std::fs::write(proc_dir.join("ip_tables_matches"), "conntrack\nsocket\n").unwrap();
        let out_ok = std::process::Command::new("sh")
            .arg(&script)
            .arg("probe")
            .env("ROUTEHUB_TPROXY_PROC", dir.path().join("proc"))
            .env("ROUTEHUB_TPROXY_MODULES", &empty_mods)
            .output()
            .unwrap();
        assert!(out_ok.status.success());
        let parsed: serde_json::Value = serde_json::from_slice(&out_ok.stdout).unwrap();
        assert_eq!(parsed["supported"], true);
        assert_eq!(parsed["xtTproxy"], true);
        assert_eq!(parsed["xtSocket"], true);

        // Missing TPROXY
        std::fs::write(proc_dir.join("ip_tables_targets"), "DNAT\n").unwrap();
        let out_missing = std::process::Command::new("sh")
            .arg(&script)
            .arg("probe")
            .env("ROUTEHUB_TPROXY_PROC", dir.path().join("proc"))
            .env("ROUTEHUB_TPROXY_MODULES", &empty_mods)
            .output()
            .unwrap();
        assert!(out_missing.status.success());
        let parsed2: serde_json::Value = serde_json::from_slice(&out_missing.stdout).unwrap();
        assert_eq!(parsed2["supported"], false);
        assert_eq!(parsed2["xtTproxy"], false);
        assert_eq!(parsed2["xtSocket"], true);
    }

    #[tokio::test]
    async fn reconfigure_extra_segments_rolls_back_and_restores_previous_capture_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("calls.log");
        let helper = dir.path().join("routehub-redirect-tcp");
        std::fs::write(
            &helper,
            format!(
                "#!/bin/sh\nprintf '%s|%s\\n' \"$1\" \"${{ROUTEHUB_EXTRA_SEGMENTS:-}}\" >> '{}'\nif [ \"$1\" = \"prepare\" ] && printf '%s' \"${{ROUTEHUB_EXTRA_SEGMENTS:-}}\" | grep -q 'br9'; then\n  exit 1\nfi\nexit 0\n",
                log.display()
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&helper).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&helper, perms).unwrap();

        let prev = vec![ExtraLanSegment {
            iface: "br2".into(),
            cidr: "192.168.2.0/24".into(),
            router_ip: "192.168.2.1".into(),
            enabled: true,
        }];
        let bad = vec![ExtraLanSegment {
            iface: "br9".into(),
            cidr: "192.168.9.0/24".into(),
            router_ip: "192.168.9.1".into(),
            enabled: true,
        }];
        let mut capture = Capture {
            helper,
            interface: "br0".into(),
            source: "192.168.10.0/24".into(),
            listener: "192.168.10.1".into(),
            port: "18954".into(),
            mode: Mode::Redirect,
            extra_segments: prev.clone(),
        };

        let err = capture
            .reconfigure_extra_segments(bad, Some(4242))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("prepare"));
        assert_eq!(capture.extra_segments, prev);

        let entries: Vec<String> = std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        // Expect: stop (new), prepare (br9 -> fails), stop (cleanup), prepare (br2), activate (br2)
        assert_eq!(
            entries.len(),
            5,
            "unexpected helper call trace: {entries:?}"
        );
        assert!(entries[1].starts_with("prepare|br9:"));
        assert_eq!(entries[3], "prepare|br2:192.168.2.0/24:192.168.2.1");
        assert_eq!(entries[4], "activate|br2:192.168.2.0/24:192.168.2.1");
    }
}
