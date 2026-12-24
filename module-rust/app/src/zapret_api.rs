use std::sync::Arc;

use axum::{
    Json, Router, body,
    extract::{Path as RoutePath, Request, State},
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    auth::{Auth, error},
    server::App,
    zapret::AutoProbeError,
};

const MAX_STRATEGY_BODY: usize = 32 << 10;
const MAX_PROBE_BODY: usize = 4 << 10;

pub(crate) fn router() -> Router<Arc<App>> {
    Router::new()
        .route(
            "/api/zapret/strategies",
            get(list_strategies).post(create_strategy),
        )
        .route("/api/zapret/strategies/validate", post(validate_strategy))
        .route(
            "/api/zapret/strategies/{id}",
            put(update_strategy).delete(delete_strategy),
        )
        .route("/api/zapret/probe-domain", post(probe_domain))
        .route("/api/zapret/logs", get(get_logs))
}

async fn write_json<T: serde::de::DeserializeOwned>(
    app: &App,
    request: Request,
    limit: usize,
) -> Result<T, Box<Response>> {
    if !app.auth.can_edit()
        || !Auth::same_origin(request.headers())
        || !app.auth.authorized(request.headers())
    {
        return Err(Box::new(error(
            StatusCode::FORBIDDEN,
            "Доступ к управлению запрещён",
        )));
    }
    let media = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    if media.and_then(|v| v.split(';').next()).map(str::trim) != Some("application/json") {
        return Err(Box::new(error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Требуется application/json",
        )));
    }
    let Ok(bytes) = body::to_bytes(request.into_body(), limit).await else {
        return Err(Box::new(error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Превышен допустимый размер запроса",
        )));
    };
    serde_json::from_slice(&bytes).map_err(|_| {
        Box::new(error(
            StatusCode::BAD_REQUEST,
            "Некорректный JSON-запрос Zapret",
        ))
    })
}

async fn list_strategies(State(app): State<Arc<App>>) -> Response {
    let mut strategies = app.zapret.list_strategy_infos();
    let snapshot = app.snapshot();
    let zapret_rt = &snapshot.runtime["zapret"];
    for info in &mut strategies {
        let mut used = Vec::new();
        for svc in ["youtube", "discord"] {
            if zapret_rt[svc]["enabled"] == true
                && zapret_rt[svc]["strategy"].as_str() == Some(info.id.as_str())
            {
                used.push(svc.to_owned());
            }
        }
        info.in_use_by = used;
    }
    let bundle = app.zapret.bundle_meta();
    let mut payload = json!({
        "strategies": strategies,
        "blobCount": bundle.blob_count,
    });
    if let Some(v) = bundle.bundled_version {
        payload["bundledVersion"] = json!(v);
    }
    if let Some(v) = bundle.lua_bundle_version {
        payload["luaBundleVersion"] = json!(v);
    }
    Json(payload).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateStrategyRequest {
    #[serde(default)]
    id: Option<String>,
    name: String,
    #[serde(default)]
    description: Option<String>,
    services: Vec<String>,
    args: String,
    #[serde(default)]
    protos: Option<Vec<String>>,
    #[serde(default, rename = "requiresConnbytes")]
    requires_connbytes: Option<bool>,
}

async fn create_strategy(State(app): State<Arc<App>>, request: Request) -> Response {
    let input: CreateStrategyRequest = match write_json(&app, request, MAX_STRATEGY_BODY).await {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let _ = (&input.protos, input.requires_connbytes);
    match app
        .zapret
        .create_custom_strategy(
            input.id,
            input.name,
            input.description,
            input.services,
            input.args,
        )
        .await
    {
        Ok(info) => (StatusCode::CREATED, Json(info)).into_response(),
        Err(err) => error(StatusCode::BAD_REQUEST, &err.to_string()),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UpdateStrategyRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    services: Option<Vec<String>>,
    args: String,
    #[serde(default)]
    protos: Option<Vec<String>>,
    #[serde(default, rename = "requiresConnbytes")]
    requires_connbytes: Option<bool>,
}

async fn update_strategy(
    State(app): State<Arc<App>>,
    RoutePath(id): RoutePath<String>,
    request: Request,
) -> Response {
    let input: UpdateStrategyRequest = match write_json(&app, request, MAX_STRATEGY_BODY).await {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let _ = (&input.protos, input.requires_connbytes);
    match app
        .zapret
        .update_custom_strategy(
            &id,
            input.name,
            input.description,
            input.services,
            input.args,
        )
        .await
    {
        Ok(info) => Json(info).into_response(),
        Err(err) => {
            let msg = err.to_string();
            let status = if msg.contains("не найдена") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_REQUEST
            };
            error(status, &msg)
        }
    }
}

async fn delete_strategy(
    State(app): State<Arc<App>>,
    RoutePath(id): RoutePath<String>,
    request: Request,
) -> Response {
    if !app.auth.can_edit()
        || !Auth::same_origin(request.headers())
        || !app.auth.authorized(request.headers())
    {
        return error(StatusCode::FORBIDDEN, "Доступ к управлению запрещён");
    }
    let snapshot = app.snapshot();
    let zapret_rt = &snapshot.runtime["zapret"];
    let in_use = ["youtube", "discord"].iter().any(|svc| {
        zapret_rt[*svc]["enabled"] == true
            && zapret_rt[*svc]["strategy"].as_str() == Some(id.as_str())
    });
    if in_use {
        return error(
            StatusCode::CONFLICT,
            "Нельзя удалить стратегию, используемую активным сервисом Zapret",
        );
    }
    match app.zapret.delete_custom_strategy(&id) {
        Ok(true) => Json(json!({"ok": true, "deleted": true, "id": id})).into_response(),
        Ok(false) => error(
            StatusCode::NOT_FOUND,
            "Пользовательская стратегия не найдена",
        ),
        Err(err) => error(StatusCode::BAD_REQUEST, &err.to_string()),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ValidateStrategyRequest {
    args: String,
}

async fn validate_strategy(State(app): State<Arc<App>>, request: Request) -> Response {
    let input: ValidateStrategyRequest = match write_json(&app, request, MAX_STRATEGY_BODY).await {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    match app.zapret.validate_custom_strategy(&input.args).await {
        Ok(blocks) => Json(json!({
            "valid": true,
            "blocks": blocks,
        }))
        .into_response(),
        Err(err) => Json(json!({
            "valid": false,
            "blocks": 0,
            "error": err.to_string(),
        }))
        .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProbeDomainRequest {
    domain: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    strategy_ids: Option<Vec<String>>,
    #[serde(default, alias = "includeUdp")]
    test_udp: Option<bool>,
}

async fn probe_domain(State(app): State<Arc<App>>, request: Request) -> Response {
    let input: ProbeDomainRequest = match write_json(&app, request, MAX_PROBE_BODY).await {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    if !app.snapshot().plan.zapret {
        return error(
            StatusCode::CONFLICT,
            "Zapret не разрешён в конфигурации RouteHub",
        );
    }
    let test_udp = input
        .test_udp
        .unwrap_or_else(|| app.effective_lan_mode() == "tproxy");
    match app
        .zapret
        .probe_domain(
            &input.domain,
            input.path.as_deref(),
            input.strategy_ids,
            test_udp,
        )
        .await
    {
        Ok((domain, results, recommended_id)) => {
            let mut body = json!({
                "domain": domain,
                "results": results,
            });
            if let Some(rec) = recommended_id {
                body["recommendedId"] = json!(rec);
            }
            Json(body).into_response()
        }
        Err(AutoProbeError::Busy) => error(
            StatusCode::TOO_MANY_REQUESTS,
            "Дождитесь завершения текущей проверки Zapret",
        ),
        Err(AutoProbeError::BadRequest(msg)) => error(StatusCode::BAD_REQUEST, &msg),
    }
}

async fn get_logs(State(app): State<Arc<App>>, uri: Uri, request: Request) -> Response {
    if !app.auth.authorized(request.headers()) {
        return error(StatusCode::UNAUTHORIZED, "Войдите в панель");
    }
    let mut lines: usize = 100;
    if let Some(raw_query) = uri.query() {
        for (key, value) in url::form_urlencoded::parse(raw_query.as_bytes()) {
            if key == "lines" {
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    match trimmed.parse::<usize>() {
                        Ok(n) => lines = n.clamp(1, 500),
                        Err(_) => {
                            return error(StatusCode::BAD_REQUEST, "Некорректный параметр lines");
                        }
                    }
                }
            }
        }
    }
    let zapret = app.zapret.clone();
    let result = tokio::task::spawn_blocking(move || zapret.read_logs(lines))
        .await
        .unwrap_or_else(|_| crate::zapret::ZapretLogsResponse {
            lines: Vec::new(),
            truncated: false,
            size_bytes: 0,
        });
    Json(result).into_response()
}
