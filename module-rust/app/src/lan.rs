use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use tokio::{process::Command, time::timeout};

use crate::config::Plan;

pub struct Capture {
    helper: PathBuf,
    interface: String,
    source: String,
    listener: String,
    port: String,
    mode: Mode,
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
        })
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
        let status = timeout(
            Duration::from_secs(6),
            Command::new(&self.helper)
                .args(args)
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
}
