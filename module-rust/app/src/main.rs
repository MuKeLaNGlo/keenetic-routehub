mod alerts;
mod auth;
mod backup;
mod config;
mod core_api;
mod core_store;
mod diagnostics_api;
mod dns;
mod exit_groups;
mod geo_cache;
mod hit_log;
mod imports_api;
mod lan;
mod lan_mode_api;
mod managed_awg;
mod runtime;
mod runtime_dir;
mod saved_checks;
mod server;
mod storage;
mod subscriptions_api;
mod telemetry;
mod topology;
mod transaction;
mod updater;
mod upstream_http;
mod vpn_health;
mod xray;
mod zapret;
mod zapret_api;
mod zapret_strategies;

use anyhow::{Context, Result, bail, ensure};
use config::Plan;
use runtime::{Selected, Settings};
use std::{
    collections::HashMap,
    fs::File,
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};

struct Args {
    command: String,
    config: PathBuf,
    xray: PathBuf,
    output: Option<PathBuf>,
    panel_key: Option<PathBuf>,
    allow_lan: bool,
    log_file: Option<PathBuf>,
    helper_dir: PathBuf,
    dns_listen: Option<std::net::SocketAddr>,
}

impl Args {
    fn parse() -> Result<Self> {
        let mut values = std::env::args().skip(1);
        let command = values
            .next()
            .filter(|command| {
                matches!(
                    command.as_str(),
                    "serve" | "check" | "compile" | "boot-enabled"
                )
            })
            .context("команда: routehub {serve|check|compile|boot-enabled} -config путь")?;
        let mut args = Self {
            command,
            config: "/opt/etc/routehub/config.json".into(),
            xray: "/opt/sbin/xray".into(),
            output: None,
            panel_key: None,
            allow_lan: false,
            log_file: None,
            helper_dir: "/opt/lib/routehub".into(),
            dns_listen: Some("127.0.0.1:18955".parse()?),
        };
        while let Some(raw) = values.next() {
            let (name, inline) = raw
                .trim_start_matches('-')
                .split_once('=')
                .map_or((raw.trim_start_matches('-'), None), |(name, value)| {
                    (name, Some(value.to_owned()))
                });
            let mut value = || {
                inline
                    .clone()
                    .or_else(|| values.next())
                    .with_context(|| format!("для -{name} укажите значение"))
            };
            match name {
                "config" => args.config = value()?.into(),
                "xray" => args.xray = value()?.into(),
                "output" => args.output = Some(value()?.into()),
                "panel-key-file" => args.panel_key = Some(value()?.into()),
                "log-file" => args.log_file = Some(value()?.into()),
                "allow-lan" => {
                    args.allow_lan = inline
                        .as_deref()
                        .map(str::parse::<bool>)
                        .transpose()?
                        .unwrap_or(true)
                }
                "helper-dir" => args.helper_dir = value()?.into(),
                "dns-listen" => {
                    let address = value()?;
                    args.dns_listen = if address.is_empty() {
                        None
                    } else {
                        Some(address.parse()?)
                    };
                }
                _ => bail!("flag provided but not defined: -{name}"),
            }
        }
        Ok(args)
    }
}

fn access_key(path: &Path) -> Result<String> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= 256 && meta.permissions().mode() & 0o077 == 0,
        "файл ключа должен быть приватным, например с правами 0600"
    );
    let mut value = String::new();
    file.take(257).read_to_string(&mut value)?;
    ensure!(
        value.trim().len() >= 24,
        "минимальная длина ключа панели — 24 символа"
    );
    Ok(value.trim().to_owned())
}

fn is_boot_enabled(config: &Path) -> Result<bool> {
    if config.with_file_name("autostart").is_file() {
        return Ok(true);
    }
    if Settings::load(config)?
        .is_some_and(|s| s.boot.vpn || s.boot.zapret_youtube || s.boot.zapret_discord)
    {
        return Ok(true);
    }
    let dns_path = config.with_file_name("dns.json");
    if dns_path.is_file()
        && crate::dns::Settings::from_file(&dns_path).is_ok_and(|settings| settings.lan)
    {
        return Ok(true);
    }
    Ok(false)
}

async fn run(args: Args, log: Option<Arc<storage::Log>>) -> Result<()> {
    if args.command == "boot-enabled" {
        if is_boot_enabled(&args.config)? {
            println!("enabled");
        }
        return Ok(());
    }
    let (plan, geo) = Plan::load(&args.config)?;
    ensure!(
        !args.allow_lan || plan.transparent.is_some(),
        "флаг -allow-lan требует секцию transparent"
    );
    if args.command == "serve" {
        if let Some(address) = args.dns_listen {
            ensure!(
                address.port() != 0
                    && (address.ip().is_loopback() || address.ip().to_string() == plan.panel_host),
                "dns-listen должен слушать loopback или частный адрес панели"
            );
        }
        let initial_key = args.panel_key.as_deref().map(access_key).transpose()?;
        return server::serve(server::ServerConfig {
            plan,
            geo,
            engine: args.xray,
            config: args.config,
            initial_key,
            allow_lan: args.allow_lan,
            helper_dir: args.helper_dir,
            dns_listen: args.dns_listen,
            log,
        })
        .await;
    }
    let settings = Settings::load(&args.config)?;
    let selected = Selected::boot(&plan, settings.as_ref());
    let effective = selected.apply(plan);
    let policy = effective.policy(args.allow_lan, None, &geo)?;
    if args.command == "compile" {
        let xray_config = xray::compile(&effective, args.allow_lan, &policy, &HashMap::new())?;
        return xray::write_new(
            &args
                .output
                .context("укажите -output для записи приватного конфига")?,
            &xray_config,
        );
    }
    let directory = crate::runtime_dir::create()?;
    let file = xray::compile_runtime(&effective, args.allow_lan, &policy, &HashMap::new(), &geo)?
        .write(directory.path(), &geo, None)?;
    xray::check(&args.xray, &file).await?;
    println!("Xray принял сгенерированный конфиг");
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    let args = match Args::parse() {
        Ok(args) => args,
        Err(err) => {
            eprintln!("{err}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let log = args
        .log_file
        .clone()
        .filter(|_| args.command == "serve")
        .map(|path| Arc::new(storage::Log::new(path)));
    if let Err(err) = run(args, log.clone()).await {
        if let Some(log) = log {
            let _ = log.append(&err.to_string());
        }
        eprintln!("{err}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn boot_enabled_checks_autostart_runtime_and_dns_lan() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.json");
        assert!(!is_boot_enabled(&config).unwrap());

        // dns.json with lan: true enables boot
        let dns_path = dir.path().join("dns.json");
        let dns_cfg = crate::dns::Settings {
            lan: true,
            ..crate::dns::Settings::fallback()
        };
        transaction::stage(&dns_path, &dns_cfg)
            .unwrap()
            .persist(&dns_path)
            .unwrap();
        assert!(is_boot_enabled(&config).unwrap());
        fs::remove_file(&dns_path).unwrap();
        assert!(!is_boot_enabled(&config).unwrap());

        // autostart file enables boot
        let autostart = dir.path().join("autostart");
        fs::write(&autostart, b"").unwrap();
        assert!(is_boot_enabled(&config).unwrap());
        fs::remove_file(&autostart).unwrap();

        // runtime.json with boot.vpn enables boot
        let rt_path = dir.path().join("runtime.json");
        let rt = Settings {
            boot: runtime::Boot {
                vpn: true,
                ..Default::default()
            },
            ..Default::default()
        };
        transaction::stage(&rt_path, &rt)
            .unwrap()
            .persist(&rt_path)
            .unwrap();
        assert!(is_boot_enabled(&config).unwrap());
    }

    #[test]
    fn s98_internal_parses_minified_and_pretty_json_without_copying_binary() {
        use std::process::Command;

        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../module/packaging/S98routehub-internal");
        assert!(script.is_file(), "S98routehub-internal must exist");

        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("opt/etc/routehub");
        fs::create_dir_all(&etc).unwrap();

        let check = || {
            Command::new("sh")
                .arg(&script)
                .arg("check")
                .env("ROUTEHUB_INTERNAL_ROOT", dir.path())
                .output()
                .unwrap()
        };

        // 1. Empty dir -> disabled
        assert!(!check().status.success());

        // 2. Minified runtime.json with string containing fake "vpn":true -> MUST NOT false-positive!
        fs::write(
            etc.join("runtime.json"),
            r#"{"boot":{"vpn":false,"profile":"\"vpn\":true","zapretYouTube":false,"zapretDiscord":false},"lastProfile":"{\"lan\":true}"}"#,
        )
        .unwrap();
        assert!(
            !check().status.success(),
            "fake json inside string values must not trigger boot"
        );

        // 3. Minified runtime.json with boot.vpn:true -> enabled
        fs::write(
            etc.join("runtime.json"),
            r#"{"boot":{"vpn":true,"profile":"p1"}}"#,
        )
        .unwrap();
        let out = check();
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "enabled");

        // 4. Pretty-printed runtime.json with boot.zapretDiscord: true -> enabled
        fs::write(
            etc.join("runtime.json"),
            "{\n  \"boot\": {\n    \"vpn\": false,\n    \"zapretYouTube\": false,\n    \"zapretDiscord\": true\n  }\n}\n",
        )
        .unwrap();
        assert!(check().status.success());

        // 5. Runtime disabled, dns.json has nested object with "lan":true inside rewrites -> MUST NOT trigger!
        fs::write(etc.join("runtime.json"), r#"{"boot":{"vpn":false}}"#).unwrap();
        fs::write(
            etc.join("dns.json"),
            r#"{"protocol":"doh","lan":false,"rewrites":[{"domain":"x.lan","lan":true}]}"#,
        )
        .unwrap();
        assert!(
            !check().status.success(),
            "nested lan:true must not trigger top-level dns.lan"
        );

        // 6. Pretty-printed dns.json with top-level "lan": true -> enabled!
        fs::write(
            etc.join("dns.json"),
            "{\n  \"protocol\": \"doh\",\n  \"lan\": true\n}\n",
        )
        .unwrap();
        assert!(check().status.success());

        // 7. Reset dns.json, verify autostart file enables boot even with no JSON files.
        fs::remove_file(etc.join("dns.json")).unwrap();
        fs::remove_file(etc.join("runtime.json")).unwrap();
        assert!(!check().status.success());
        fs::write(etc.join("autostart"), b"").unwrap();
        assert!(check().status.success());
    }

    #[test]
    fn watchdog_yields_to_locks_requires_3_failures_and_stops_on_sentinel_removal() {
        use std::process::Command;

        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../module/packaging/routehub-watchdog");
        assert!(script.is_file(), "routehub-watchdog must exist");

        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("watchdog.pid");
        let sentinel = dir.path().join("routehub.supervised");
        let daemon_pid = dir.path().join("routehub.pid");
        let update_lock = dir.path().join("update.lock");
        let init_lock = dir.path().join("init.lock");
        let marker = dir.path().join("restarts.log");
        let service = dir.path().join("fake-service.sh");

        fs::write(&sentinel, b"").unwrap();
        fs::write(&daemon_pid, b"999999\n").unwrap(); // non-existent daemon PID
        fs::write(
            &service,
            format!(
                "#!/bin/sh\necho \"$1\" >> \"{}\"\nrm -f \"{}\"\n",
                marker.display(),
                sentinel.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&service, fs::Permissions::from_mode(0o755)).unwrap();

        // While update_lock exists, watchdog MUST NOT restart even if daemon is dead.
        fs::create_dir(&update_lock).unwrap();
        let mut child = Command::new("sh")
            .arg(&script)
            .env("ROUTEHUB_WATCHDOG_PIDFILE", &pidfile)
            .env("ROUTEHUB_WATCHDOG_SENTINEL", &sentinel)
            .env("ROUTEHUB_DAEMON_PIDFILE", &daemon_pid)
            .env("ROUTEHUB_SERVICE_SCRIPT", &service)
            .env("ROUTEHUB_CONFIG", dir.path().join("missing.json"))
            .env("ROUTEHUB_UPDATE_LOCK", &update_lock)
            .env("ROUTEHUB_INIT_LOCK", &init_lock)
            .env("ROUTEHUB_WATCHDOG_INTERVAL", "0")
            .env("ROUTEHUB_WATCHDOG_FAIL_THRESHOLD", "3")
            .spawn()
            .unwrap();

        let start_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !pidfile.exists() && std::time::Instant::now() < start_deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        std::thread::sleep(std::time::Duration::from_millis(120));
        assert!(
            !marker.exists(),
            "watchdog must yield while update lock exists"
        );

        // Switch from update_lock to init_lock: must STILL yield!
        fs::create_dir(&init_lock).unwrap();
        fs::remove_dir(&update_lock).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(120));
        assert!(
            !marker.exists(),
            "watchdog must yield while init lock exists"
        );

        // Remove init_lock: after 3 consecutive failures it invokes fake-service.sh (which removes sentinel and exits loop).
        fs::remove_dir(&init_lock).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while !marker.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let _ = child.kill();
        let _ = child.wait();
        let log = fs::read_to_string(&marker).expect("watchdog must trigger restart after unlock");
        assert!(log.contains("restart"), "expected restart call, got: {log}");
    }
}
