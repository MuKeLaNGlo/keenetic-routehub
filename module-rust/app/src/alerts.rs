use std::{
    collections::HashMap,
    fs::OpenOptions,
    io::Read,
    net::IpAddr,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::StatusCode,
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::mpsc;
use url::{Host, Url};

use crate::{
    server::{App, ServerError},
    subscriptions_api::read_input,
    transaction,
    upstream_http::{ClientOptions, send_with_fallback},
    vpn_health::{Health, SocksFallback},
};

const ALERTS_FILE: &str = "alerts.json";
const MAX_ALERTS_BYTES: u64 = 16 << 10;
const CHANNEL_CAPACITY: usize = 32;
pub const COOLDOWN_SECS: u64 = 300;
const MIN_COOLDOWN_SECS: u64 = 60;
const MAX_COOLDOWN_SECS: u64 = 3600;
const COOLDOWN_SECS_DISK_LOW_MIN: u64 = 1800;
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);

fn default_true() -> bool {
    true
}

fn default_cooldown_sec() -> u64 {
    COOLDOWN_SECS
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AlertKind {
    VpnDown,
    VpnRecovered,
    Failover,
    XrayCrash,
    ConntrackHigh,
    TempHigh,
    UpdateAvailable,
    DiskLow,
    GeoUpdateFailed,
}

impl AlertKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VpnDown => "vpnDown",
            Self::VpnRecovered => "vpnRecovered",
            Self::Failover => "failover",
            Self::XrayCrash => "xrayCrash",
            Self::ConntrackHigh => "conntrackHigh",
            Self::TempHigh => "tempHigh",
            Self::UpdateAvailable => "updateAvailable",
            Self::DiskLow => "diskLow",
            Self::GeoUpdateFailed => "geoUpdateFailed",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct TelegramConfig {
    pub enabled: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub bot_token: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub chat_id: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct WebhookConfig {
    pub enabled: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub secret: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AlertEvents {
    #[serde(default = "default_true")]
    pub vpn_down: bool,
    #[serde(default = "default_true")]
    pub vpn_recovered: bool,
    #[serde(default = "default_true")]
    pub failover: bool,
    #[serde(default = "default_true")]
    pub xray_crash: bool,
    #[serde(default = "default_true")]
    pub conntrack_high: bool,
    #[serde(default = "default_true")]
    pub temp_high: bool,
    #[serde(default = "default_true")]
    pub update_available: bool,
    #[serde(default = "default_true")]
    pub disk_low: bool,
    #[serde(default = "default_true")]
    pub geo_update_failed: bool,
}

impl Default for AlertEvents {
    fn default() -> Self {
        Self {
            vpn_down: true,
            vpn_recovered: true,
            failover: true,
            xray_crash: true,
            conntrack_high: true,
            temp_high: true,
            update_available: true,
            disk_low: true,
            geo_update_failed: true,
        }
    }
}

impl AlertEvents {
    pub fn allows(&self, kind: AlertKind) -> bool {
        match kind {
            AlertKind::VpnDown => self.vpn_down,
            AlertKind::VpnRecovered => self.vpn_recovered,
            AlertKind::Failover => self.failover,
            AlertKind::XrayCrash => self.xray_crash,
            AlertKind::ConntrackHigh => self.conntrack_high,
            AlertKind::TempHigh => self.temp_high,
            AlertKind::UpdateAvailable => self.update_available,
            AlertKind::DiskLow => self.disk_low,
            AlertKind::GeoUpdateFailed => self.geo_update_failed,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AlertsConfig {
    pub enabled: bool,
    pub telegram: TelegramConfig,
    pub webhook: WebhookConfig,
    pub events: AlertEvents,
    #[serde(default = "default_cooldown_sec")]
    pub cooldown_sec: u64,
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            telegram: TelegramConfig::default(),
            webhook: WebhookConfig::default(),
            events: AlertEvents::default(),
            cooldown_sec: COOLDOWN_SECS,
        }
    }
}

fn is_public_webhook_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw.trim()).map_err(|_| anyhow::anyhow!("некорректный URL вебхука"))?;
    ensure!(
        url.scheme() == "https",
        "вебхук должен использовать протокол HTTPS"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "URL вебхука не должен содержать учётные данные"
    );
    match url.host() {
        Some(Host::Domain(domain)) => {
            let lower = domain.to_ascii_lowercase();
            ensure!(
                !lower.is_empty()
                    && lower != "localhost"
                    && !lower.ends_with(".localhost")
                    && !lower.ends_with(".local")
                    && lower.contains('.'),
                "URL вебхука должен указывать на публичный хост"
            );
        }
        Some(Host::Ipv4(ip)) => {
            ensure!(
                !ip.is_private()
                    && !ip.is_loopback()
                    && !ip.is_link_local()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !(ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1])),
                "URL вебхука не может указывать на локальный или частный IP"
            );
        }
        Some(Host::Ipv6(ip)) => {
            let canonical = IpAddr::V6(ip).to_canonical();
            ensure!(
                match canonical {
                    IpAddr::V4(v4) =>
                        !v4.is_private()
                            && !v4.is_loopback()
                            && !v4.is_link_local()
                            && !v4.is_unspecified()
                            && !v4.is_multicast()
                            && !(v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1])),
                    IpAddr::V6(v6) =>
                        !v6.is_loopback()
                            && !v6.is_unspecified()
                            && !v6.is_multicast()
                            && !v6.is_unique_local()
                            && !v6.is_unicast_link_local(),
                },
                "URL вебхука не может указывать на локальный или частный IP"
            );
        }
        None => anyhow::bail!("некорректный хост вебхука"),
    }
    Ok(url)
}

impl AlertsConfig {
    pub fn validate(&mut self) -> Result<()> {
        self.telegram.bot_token = self.telegram.bot_token.trim().to_owned();
        self.telegram.chat_id = self.telegram.chat_id.trim().to_owned();
        self.webhook.url = self.webhook.url.trim().to_owned();
        self.webhook.secret = self.webhook.secret.trim().to_owned();

        ensure!(
            self.telegram.bot_token.len() <= 256
                && !self
                    .telegram
                    .bot_token
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace()),
            "некорректный токен Telegram-бота"
        );
        ensure!(
            self.telegram.chat_id.len() <= 64
                && !self
                    .telegram
                    .chat_id
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace()),
            "некорректный Telegram Chat ID"
        );
        ensure!(
            self.webhook.secret.len() <= 256 && !self.webhook.secret.chars().any(char::is_control),
            "некорректный секрет вебхука"
        );

        if self.telegram.enabled {
            ensure!(
                !self.telegram.bot_token.is_empty() && !self.telegram.chat_id.is_empty(),
                "для Telegram укажите токен бота и Chat ID"
            );
        }
        if self.webhook.enabled || !self.webhook.url.is_empty() {
            let parsed = is_public_webhook_url(&self.webhook.url)?;
            self.webhook.url = parsed.to_string();
        }
        ensure!(
            (MIN_COOLDOWN_SECS..=MAX_COOLDOWN_SECS).contains(&self.cooldown_sec),
            "пауза между повторными уведомлениями должна быть от {MIN_COOLDOWN_SECS} до {MAX_COOLDOWN_SECS} с"
        );
        Ok(())
    }
}

/// Mask a secret keeping at most 4 leading and 4 trailing characters.
pub fn mask_secret(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 8 {
        return "****".into();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}…{suffix}")
}

/// Redact Telegram `bot<TOKEN>` segments and any exact secret substrings from error strings.
pub fn redact_secrets(input: &str, bot_token: &str, webhook_secret: &str) -> String {
    let mut out = input.to_owned();
    if !bot_token.is_empty() {
        out = out.replace(&format!("bot{bot_token}"), "bot<redacted>");
        out = out.replace(bot_token, "<redacted>");
    }
    if !webhook_secret.is_empty() {
        out = out.replace(webhook_secret, "<redacted>");
    }
    // Generic pattern redaction for any `bot<digits>:<token>` URL segment.
    let bytes = out.as_bytes();
    let mut result = String::with_capacity(out.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"bot") {
            let mut j = i + 3;
            let digits_start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > digits_start && j < bytes.len() && bytes[j] == b':' {
                j += 1;
                let tok_start = j;
                while j < bytes.len()
                    && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'-'))
                {
                    j += 1;
                }
                if j > tok_start {
                    result.push_str("bot<redacted>");
                    i = j;
                    continue;
                }
            }
        }
        let ch = out[i..].chars().next().unwrap();
        result.push(ch);
        i += ch.len_utf8();
    }
    result
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TelegramPublicView {
    pub enabled: bool,
    pub has_bot_token: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub bot_token_masked: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub chat_id: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookPublicView {
    pub enabled: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub url: String,
    pub has_secret: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub secret_masked: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LastDelivery {
    pub at: DateTime<Utc>,
    pub kind: AlertKind,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertsPublicView {
    pub enabled: bool,
    pub telegram: TelegramPublicView,
    pub webhook: WebhookPublicView,
    pub events: AlertEvents,
    pub cooldown_sec: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_delivery: Option<LastDelivery>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelTestResult {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertTestResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telegram: Option<ChannelTestResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook: Option<ChannelTestResult>,
}

#[derive(Clone, Debug)]
pub struct AlertEvent {
    pub kind: AlertKind,
    pub title: String,
    pub detail: String,
    pub at: DateTime<Utc>,
}

pub struct AlertDispatcher {
    path: PathBuf,
    config: RwLock<AlertsConfig>,
    cooldowns: Mutex<HashMap<AlertKind, Instant>>,
    last_delivery: RwLock<Option<LastDelivery>>,
    tx: mpsc::Sender<AlertEvent>,
}

impl AlertDispatcher {
    pub fn load(data_dir: &Path) -> (Arc<Self>, mpsc::Receiver<AlertEvent>) {
        let path = data_dir.join(ALERTS_FILE);
        let config = read_alerts_file(&path).unwrap_or_default();
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let dispatcher = Arc::new(Self {
            path,
            config: RwLock::new(config),
            cooldowns: Mutex::new(HashMap::new()),
            last_delivery: RwLock::new(None),
            tx,
        });
        (dispatcher, rx)
    }

    pub fn config(&self) -> AlertsConfig {
        self.config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn public_view(&self) -> AlertsPublicView {
        let cfg = self.config();
        let last_delivery = self
            .last_delivery
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        AlertsPublicView {
            enabled: cfg.enabled,
            telegram: TelegramPublicView {
                enabled: cfg.telegram.enabled,
                has_bot_token: !cfg.telegram.bot_token.is_empty(),
                bot_token_masked: mask_secret(&cfg.telegram.bot_token),
                chat_id: cfg.telegram.chat_id,
            },
            webhook: WebhookPublicView {
                enabled: cfg.webhook.enabled,
                url: cfg.webhook.url,
                has_secret: !cfg.webhook.secret.is_empty(),
                secret_masked: mask_secret(&cfg.webhook.secret),
            },
            events: cfg.events,
            cooldown_sec: cfg.cooldown_sec,
            last_delivery,
        }
    }

    pub fn save(&self, mut next: AlertsConfig) -> Result<()> {
        next.validate()?;
        let pending = transaction::stage(&self.path, &next)?;
        pending.persist(&self.path).map_err(|e| e.error)?;
        *self
            .config
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
        Ok(())
    }

    pub fn reload_from_disk(&self) {
        let next = read_alerts_file(&self.path).unwrap_or_default();
        *self
            .config
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
    }

    pub fn should_dispatch_at(&self, kind: AlertKind, now: Instant) -> bool {
        let cfg = self.config();
        if !cfg.enabled || (!cfg.telegram.enabled && !cfg.webhook.enabled) {
            return false;
        }
        if !cfg.events.allows(kind) {
            return false;
        }
        let mut cooldowns = self
            .cooldowns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let min_cooldown = if kind == AlertKind::DiskLow {
            COOLDOWN_SECS_DISK_LOW_MIN
        } else {
            0
        };
        let cooldown = Duration::from_secs(cfg.cooldown_sec.max(min_cooldown));
        if cooldowns
            .get(&kind)
            .is_some_and(|last| now.saturating_duration_since(*last) < cooldown)
        {
            return false;
        }
        cooldowns.insert(kind, now);
        true
    }

    pub fn notify(&self, kind: AlertKind, title: impl Into<String>, detail: impl Into<String>) {
        if !self.should_dispatch_at(kind, Instant::now()) {
            return;
        }
        let _ = self.tx.try_send(AlertEvent {
            kind,
            title: title.into(),
            detail: detail.into(),
            at: Utc::now(),
        });
    }

    pub async fn run(
        self: Arc<Self>,
        mut rx: mpsc::Receiver<AlertEvent>,
        health: Option<Arc<Health>>,
    ) {
        while let Some(event) = rx.recv().await {
            let cfg = self.config();
            if !cfg.enabled || (!cfg.telegram.enabled && !cfg.webhook.enabled) {
                continue;
            }
            let fallback = health.as_ref().and_then(|h| h.socks_fallback());
            let mut any_ok = false;
            let mut errors = Vec::new();
            if cfg.telegram.enabled {
                match deliver_telegram(&cfg.telegram, &event, fallback.as_ref()).await {
                    Ok(()) => any_ok = true,
                    Err(err) => errors.push(format!("Telegram: {err}")),
                }
            }
            if cfg.webhook.enabled {
                match deliver_webhook(&cfg.webhook, &event, fallback.as_ref()).await {
                    Ok(()) => any_ok = true,
                    Err(err) => errors.push(format!("Webhook: {err}")),
                }
            }
            let error = (!errors.is_empty()).then(|| errors.join("; "));
            *self
                .last_delivery
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(LastDelivery {
                at: Utc::now(),
                kind: event.kind,
                ok: any_ok && error.is_none(),
                error,
            });
        }
    }

    pub async fn send_test(
        &self,
        fallback: Option<&SocksFallback>,
    ) -> Result<AlertTestResponse, ServerError> {
        let cfg = self.config();
        if !cfg.telegram.enabled && !cfg.webhook.enabled {
            return Err(ServerError {
                status: StatusCode::UNPROCESSABLE_ENTITY,
                message: "Включите Telegram или Webhook перед проверкой уведомлений".into(),
            });
        }
        let event = AlertEvent {
            kind: AlertKind::VpnRecovered,
            title: "RouteHub · Тестовое уведомление".into(),
            detail: format!(
                "Проверка доставки уведомлений (RouteHub v{}).",
                env!("CARGO_PKG_VERSION")
            ),
            at: Utc::now(),
        };
        let telegram = if cfg.telegram.enabled {
            Some(
                match deliver_telegram(&cfg.telegram, &event, fallback).await {
                    Ok(()) => ChannelTestResult {
                        ok: true,
                        error: None,
                    },
                    Err(err) => ChannelTestResult {
                        ok: false,
                        error: Some(err),
                    },
                },
            )
        } else {
            None
        };
        let webhook = if cfg.webhook.enabled {
            Some(
                match deliver_webhook(&cfg.webhook, &event, fallback).await {
                    Ok(()) => ChannelTestResult {
                        ok: true,
                        error: None,
                    },
                    Err(err) => ChannelTestResult {
                        ok: false,
                        error: Some(err),
                    },
                },
            )
        } else {
            None
        };
        let ok = telegram.as_ref().is_none_or(|r| r.ok) && webhook.as_ref().is_none_or(|r| r.ok);
        Ok(AlertTestResponse {
            ok,
            telegram,
            webhook,
        })
    }
}

fn read_alerts_file(path: &Path) -> Result<AlertsConfig> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.permissions().mode() & 0o077 == 0 && meta.len() <= MAX_ALERTS_BYTES,
        "alerts.json должен быть приватным файлом не более 16 КиБ"
    );
    let mut cfg: AlertsConfig = serde_json::from_reader(file.take(MAX_ALERTS_BYTES + 1))?;
    cfg.validate()?;
    Ok(cfg)
}

fn http_options() -> ClientOptions {
    ClientOptions::new(DELIVERY_TIMEOUT, "RouteHub-Alerts", Policy::none)
}

async fn deliver_telegram(
    cfg: &TelegramConfig,
    event: &AlertEvent,
    fallback: Option<&SocksFallback>,
) -> Result<(), String> {
    let url_str = format!("https://api.telegram.org/bot{}/sendMessage", cfg.bot_token);
    let url =
        Url::parse(&url_str).map_err(|e| redact_secrets(&e.to_string(), &cfg.bot_token, ""))?;
    let text = if event.detail.is_empty() {
        format!("[RouteHub] {}", event.title)
    } else {
        format!("[RouteHub] {}\n{}", event.title, event.detail)
    };
    let payload = json!({
        "chat_id": cfg.chat_id,
        "text": text,
        "disable_web_page_preview": true,
    });
    let body = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let opts = http_options();
    let resp = send_with_fallback(&url, &opts, fallback, |client, u| {
        client
            .post(u.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.clone())
    })
    .await
    .map_err(|e| redact_secrets(&e.to_string(), &cfg.bot_token, ""))?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    Ok(())
}

async fn deliver_webhook(
    cfg: &WebhookConfig,
    event: &AlertEvent,
    fallback: Option<&SocksFallback>,
) -> Result<(), String> {
    let url = Url::parse(&cfg.url).map_err(|e| redact_secrets(&e.to_string(), "", &cfg.secret))?;
    let payload = json!({
        "source": "routehub",
        "version": env!("CARGO_PKG_VERSION"),
        "kind": event.kind.as_str(),
        "title": event.title,
        "detail": event.detail,
        "at": event.at.to_rfc3339(),
    });
    let body = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let opts = http_options();
    let secret = cfg.secret.clone();
    let resp = send_with_fallback(&url, &opts, fallback, |client, u| {
        let mut req = client
            .post(u.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.clone());
        if !secret.is_empty() {
            req = req.header("X-RouteHub-Secret", &secret);
        }
        req
    })
    .await
    .map_err(|e| redact_secrets(&e.to_string(), "", &cfg.secret))?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    Ok(())
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct TelegramUpdate {
    enabled: bool,
    bot_token: Option<String>,
    clear_bot_token: bool,
    chat_id: String,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct WebhookUpdate {
    enabled: bool,
    url: String,
    secret: Option<String>,
    clear_secret: bool,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct AlertsUpdateRequest {
    enabled: bool,
    telegram: TelegramUpdate,
    webhook: WebhookUpdate,
    events: AlertEvents,
    cooldown_sec: Option<u64>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct EmptyTestRequest {}

pub(crate) fn router() -> Router<Arc<App>> {
    Router::new()
        .route("/api/panel/alerts", get(get_alerts).put(put_alerts))
        .route("/api/panel/alerts/test", post(test_alerts))
}

async fn get_alerts(State(app): State<Arc<App>>) -> Json<AlertsPublicView> {
    Json(app.alerts.public_view())
}

async fn put_alerts(
    State(app): State<Arc<App>>,
    req: Request,
) -> Result<Json<AlertsPublicView>, ServerError> {
    let input: AlertsUpdateRequest = read_input(&app, req).await?;
    let current = app.alerts.config();
    let bot_token = if input.telegram.clear_bot_token {
        String::new()
    } else if let Some(token) = input.telegram.bot_token.filter(|v| !v.trim().is_empty()) {
        token
    } else {
        current.telegram.bot_token
    };
    let secret = if input.webhook.clear_secret {
        String::new()
    } else if let Some(s) = input.webhook.secret.filter(|v| !v.trim().is_empty()) {
        s
    } else {
        current.webhook.secret
    };
    let next = AlertsConfig {
        enabled: input.enabled,
        telegram: TelegramConfig {
            enabled: input.telegram.enabled,
            bot_token,
            chat_id: input.telegram.chat_id,
        },
        webhook: WebhookConfig {
            enabled: input.webhook.enabled,
            url: input.webhook.url,
            secret,
        },
        events: input.events,
        cooldown_sec: input.cooldown_sec.unwrap_or(current.cooldown_sec),
    };
    app.alerts.save(next).map_err(|err| ServerError {
        status: StatusCode::UNPROCESSABLE_ENTITY,
        message: err.to_string(),
    })?;
    Ok(Json(app.alerts.public_view()))
}

async fn test_alerts(
    State(app): State<Arc<App>>,
    req: Request,
) -> Result<Json<AlertTestResponse>, ServerError> {
    let _: EmptyTestRequest = read_input(&app, req).await?;
    let fallback = app.socks_fallback();
    let res = app.alerts.send_test(fallback.as_ref()).await?;
    Ok(Json(res))
}

pub fn alerts_path(data_dir: &Path) -> PathBuf {
    data_dir.join(ALERTS_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_bot_token_in_urls_and_error_strings() {
        let token = "123456789:AAH_secretToken-XYZ987";
        let secret = "super-webhook-secret";
        let raw = format!(
            "error sending request for url (https://api.telegram.org/bot{token}/sendMessage): timeout with {secret}"
        );
        let cleaned = redact_secrets(&raw, token, secret);
        assert!(!cleaned.contains(token), "raw token leaked: {cleaned}");
        assert!(
            !cleaned.contains(secret),
            "webhook secret leaked: {cleaned}"
        );
        assert!(
            cleaned.contains("bot<redacted>"),
            "missing redaction marker: {cleaned}"
        );

        // Pattern redaction also catches any bot<digits>:<token> even without knowing token!
        let generic = redact_secrets(
            "POST https://api.telegram.org/bot99887766:ABCdef_123-xyz/sendMessage failed",
            "",
            "",
        );
        assert!(!generic.contains("99887766"));
        assert!(!generic.contains("ABCdef_123-xyz"));
        assert!(generic.contains("bot<redacted>"));
    }

    #[test]
    fn per_kind_cooldown_blocks_duplicates_for_300s_and_allows_other_kinds() {
        let dir = tempfile::tempdir().unwrap();
        let (dispatcher, _rx) = AlertDispatcher::load(dir.path());
        dispatcher
            .save(AlertsConfig {
                enabled: true,
                telegram: TelegramConfig {
                    enabled: true,
                    bot_token: "12345:ABCDEF".into(),
                    chat_id: "999".into(),
                },
                webhook: WebhookConfig::default(),
                events: AlertEvents::default(),
                ..AlertsConfig::default()
            })
            .unwrap();

        let t0 = Instant::now();
        assert!(dispatcher.should_dispatch_at(AlertKind::VpnDown, t0));
        // Duplicate within 300s is suppressed.
        assert!(!dispatcher.should_dispatch_at(AlertKind::VpnDown, t0 + Duration::from_secs(299)));
        // Different kind is NOT suppressed.
        assert!(dispatcher.should_dispatch_at(AlertKind::Failover, t0 + Duration::from_secs(10)));
        // After 300s cooldown expires, VpnDown fires again.
        assert!(dispatcher.should_dispatch_at(AlertKind::VpnDown, t0 + Duration::from_secs(300)));

        // Custom cooldown_sec (60s) is respected and out-of-range values are rejected.
        let mut bad_low = dispatcher.config();
        bad_low.cooldown_sec = 59;
        assert!(dispatcher.save(bad_low).is_err());
        let mut bad_high = dispatcher.config();
        bad_high.cooldown_sec = 3601;
        assert!(dispatcher.save(bad_high).is_err());
        let mut custom = dispatcher.config();
        custom.cooldown_sec = 60;
        dispatcher.save(custom).unwrap();
        assert_eq!(dispatcher.public_view().cooldown_sec, 60);
        let t1 = t0 + Duration::from_secs(400);
        assert!(dispatcher.should_dispatch_at(AlertKind::XrayCrash, t1));
        assert!(!dispatcher.should_dispatch_at(AlertKind::XrayCrash, t1 + Duration::from_secs(59)));
        assert!(dispatcher.should_dispatch_at(AlertKind::XrayCrash, t1 + Duration::from_secs(60)));

        // File permissions must be 0600 and public view must mask token.
        let mode = std::fs::metadata(dir.path().join(ALERTS_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let view = dispatcher.public_view();
        assert!(view.telegram.has_bot_token);
        assert!(!view.telegram.bot_token_masked.contains("12345:ABCDEF"));
    }

    #[test]
    fn webhook_validation_rejects_http_and_private_ips() {
        for bad in [
            "http://example.com/hook",
            "https://127.0.0.1/hook",
            "https://192.168.1.1/hook",
            "https://10.0.0.1/hook",
            "https://100.64.0.1/hook",
            "https://[::ffff:100.64.0.1]/hook",
            "https://localhost/hook",
            "https://user:pass@example.com/hook",
        ] {
            let mut cfg = AlertsConfig {
                enabled: true,
                webhook: WebhookConfig {
                    enabled: true,
                    url: bad.into(),
                    secret: String::new(),
                },
                ..Default::default()
            };
            assert!(cfg.validate().is_err(), "url {bad} must be rejected");
        }
        let mut good = AlertsConfig {
            enabled: true,
            webhook: WebhookConfig {
                enabled: true,
                url: "https://hooks.example.com/routehub".into(),
                secret: "s3cr3t".into(),
            },
            ..Default::default()
        };
        good.validate().unwrap();
    }

    #[test]
    fn alerts_config_backward_compat_and_disk_low_min_cooldown() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(ALERTS_FILE);
        // Simulate an alerts.json from an older or newer version with missing new event keys AND unknown fields.
        let legacy_json = json!({
            "enabled": true,
            "futureField": 42,
            "telegram": {
                "enabled": true,
                "botToken": "12345:ABCDEF",
                "chatId": "999"
            },
            "events": {
                "vpnDown": true,
                "futureEvent": false
            },
            "cooldownSec": 60
        });
        std::fs::write(&path, serde_json::to_vec(&legacy_json).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let (dispatcher, _rx) = AlertDispatcher::load(dir.path());
        let cfg = dispatcher.config();
        assert!(cfg.enabled);
        assert!(cfg.events.disk_low);
        assert!(cfg.events.geo_update_failed);
        assert_eq!(cfg.cooldown_sec, 60);

        // DiskLow MUST enforce >= 1800s cooldown even when global cooldown_sec is 60s.
        let t0 = Instant::now();
        assert!(dispatcher.should_dispatch_at(AlertKind::DiskLow, t0));
        assert!(!dispatcher.should_dispatch_at(AlertKind::DiskLow, t0 + Duration::from_secs(1799)));
        assert!(dispatcher.should_dispatch_at(AlertKind::DiskLow, t0 + Duration::from_secs(1800)));

        // GeoUpdateFailed uses normal cooldown_sec (60s).
        assert!(dispatcher.should_dispatch_at(AlertKind::GeoUpdateFailed, t0));
        assert!(
            !dispatcher
                .should_dispatch_at(AlertKind::GeoUpdateFailed, t0 + Duration::from_secs(59))
        );
        assert!(
            dispatcher.should_dispatch_at(AlertKind::GeoUpdateFailed, t0 + Duration::from_secs(60))
        );
    }
}
