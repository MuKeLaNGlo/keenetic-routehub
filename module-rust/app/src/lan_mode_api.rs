use std::sync::Arc;

use axum::{
    Json, Router, body,
    extract::{Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::{
    auth::{Auth, error},
    lan::TproxyProbe,
    server::App,
};

pub(crate) const TRIAL_LOCK_MESSAGE: &str = "Подтвердите или отмените переключение режима LAN";
pub(crate) const DEFAULT_TRIAL_SECONDS: u64 = 60;
pub(crate) const MIN_TRIAL_SECONDS: u64 = 30;
pub(crate) const MAX_TRIAL_SECONDS: u64 = 120;

pub(crate) struct LanModeTrial {
    pub(crate) target_mode: String,
    pub(crate) previous_mode: String,
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) expires_at: DateTime<Utc>,
    pub(crate) deadline: Instant,
}

impl LanModeTrial {
    pub(crate) fn view(&self) -> LanModeTrialView {
        let remaining_sec = self
            .expires_at
            .signed_duration_since(Utc::now())
            .num_seconds()
            .max(0) as u64;
        LanModeTrialView {
            pending: true,
            target_mode: self.target_mode.clone(),
            previous_mode: self.previous_mode.clone(),
            started_at: self.started_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            expires_at: self.expires_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            remaining_sec,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanModeTrialView {
    pub pending: bool,
    pub target_mode: String,
    pub previous_mode: String,
    pub started_at: String,
    pub expires_at: String,
    pub remaining_sec: u64,
}

impl LanModeTrialView {
    pub(crate) fn with_fresh_remaining(mut self) -> Self {
        if let Ok(exp) = DateTime::parse_from_rfc3339(&self.expires_at) {
            self.remaining_sec = exp
                .with_timezone(&Utc)
                .signed_duration_since(Utc::now())
                .num_seconds()
                .max(0) as u64;
        }
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanModeState {
    pub capture_active: bool,
    pub mode: String,
    pub configured_mode: String,
    pub tproxy: TproxyProbe,
    pub trial: Option<LanModeTrialView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct LanModeSwitchRequest {
    pub(crate) mode: String,
    #[serde(default)]
    pub(crate) trial_seconds: Option<u64>,
    #[serde(default)]
    pub(crate) revision: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct EmptyBody {}

pub(crate) fn router() -> Router<Arc<App>> {
    Router::new()
        .route("/api/network/lan-mode", get(get_lan_mode).put(put_lan_mode))
        .route("/api/network/lan-mode/confirm", post(post_confirm_lan_mode))
        .route(
            "/api/network/lan-mode/rollback",
            post(post_rollback_lan_mode),
        )
}

async fn get_lan_mode(State(app): State<Arc<App>>) -> Response {
    Json(app.lan_mode_state(None).await).into_response()
}

async fn put_lan_mode(State(app): State<Arc<App>>, request: Request) -> Response {
    if !app.auth.can_edit()
        || !Auth::same_origin(request.headers())
        || !app.auth.authorized(request.headers())
    {
        return error(StatusCode::FORBIDDEN, "Доступ к управлению запрещён");
    }
    let media = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    if media.and_then(|v| v.split(';').next()).map(str::trim) != Some("application/json") {
        return error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Требуется application/json",
        );
    }
    let Ok(bytes) = body::to_bytes(request.into_body(), 2048).await else {
        return error(StatusCode::BAD_REQUEST, "Некорректный запрос управления");
    };
    let Ok(input) = serde_json::from_slice::<LanModeSwitchRequest>(&bytes) else {
        return error(StatusCode::BAD_REQUEST, "Некорректный запрос режима LAN");
    };
    if !matches!(input.mode.as_str(), "tproxy" | "redirect-tcp") {
        return error(
            StatusCode::BAD_REQUEST,
            "Укажите режим перехвата tproxy или redirect-tcp",
        );
    }
    match app.switch_lan_mode(input).await {
        Ok(state) => Json(state).into_response(),
        Err(err) => err.into_response(),
    }
}

async fn require_write_empty_post(app: &App, request: Request) -> Result<(), Box<Response>> {
    if !app.auth.can_edit()
        || !Auth::same_origin(request.headers())
        || !app.auth.authorized(request.headers())
    {
        return Err(Box::new(error(
            StatusCode::FORBIDDEN,
            "Доступ к управлению запрещён",
        )));
    }
    let Ok(bytes) = body::to_bytes(request.into_body(), 1024).await else {
        return Err(Box::new(error(
            StatusCode::BAD_REQUEST,
            "Некорректный запрос управления",
        )));
    };
    if !bytes.is_empty() && serde_json::from_slice::<EmptyBody>(&bytes).is_err() {
        return Err(Box::new(error(
            StatusCode::BAD_REQUEST,
            "Некорректный запрос управления",
        )));
    }
    Ok(())
}

async fn post_confirm_lan_mode(State(app): State<Arc<App>>, request: Request) -> Response {
    if let Err(resp) = require_write_empty_post(&app, request).await {
        return *resp;
    }
    match app.confirm_lan_mode().await {
        Ok(state) => Json(state).into_response(),
        Err(err) => err.into_response(),
    }
}

async fn post_rollback_lan_mode(State(app): State<Arc<App>>, request: Request) -> Response {
    if let Err(resp) = require_write_empty_post(&app, request).await {
        return *resp;
    }
    match app.rollback_lan_mode().await {
        Ok(state) => Json(state).into_response(),
        Err(err) => err.into_response(),
    }
}
