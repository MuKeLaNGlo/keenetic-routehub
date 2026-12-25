use std::{
    cmp::Ordering,
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, BufReader, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Component, Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::StatusCode,
    routing::{get, post},
};
use chrono::Utc;
use flate2::read::GzDecoder;
use reqwest::{Client, header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex, RwLock};
use url::Url;

use crate::{
    server::{App, ServerError},
    subscriptions_api::read_input,
};

const DEFAULT_REPO: &str = "MuKeLaNGlo/keenetic-routehub";
const DEFAULT_API_BASE: &str = "https://api.github.com";
const ARCH: &str = "aarch64-3.10";
const STATE_FILE: &str = "update-state.json";
const DEFAULT_LOCK_DIR: &str = "/tmp/routehub-update.lock";
const DEFAULT_STAGE_DIR_NAME: &str = "routehub-update-stage";
const MAX_STATE_BYTES: u64 = 256 << 10;
const MAX_MANIFEST_BYTES: usize = 256 << 10;
const MAX_SHA256SUMS_BYTES: usize = 64 << 10;
const MAX_RELEASES_JSON_BYTES: usize = 1 << 20;
const MAX_IPK_BYTES: u64 = 40 << 20;
const MAX_BINARY_BYTES: u64 = 64 << 20;
const MAX_EXTRACTED_TOTAL: u64 = 96 << 20;
const MAX_EXTRACTED_FILES: usize = 1024;
const SPACE_RESERVE_BYTES: u64 = 4 << 20;
const HISTORY_LIMIT: usize = 12;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const API_TIMEOUT: Duration = Duration::from_secs(15);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);
const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(10);
const STARTUP_CONFIRM_DELAY: Duration = Duration::from_secs(6);
const HANDOFF_IN_FLIGHT_WINDOW: Duration = Duration::from_secs(60);
const MAX_REDIRECTS: usize = 5;

#[derive(Clone, Copy, PartialEq, Eq)]
enum UrlScope {
    ReleaseMetadata,
    ReleaseAsset,
}

#[derive(Default)]
pub(crate) struct UpdaterState {
    op_lock: Arc<Mutex<()>>,
    live_state: RwLock<Option<UpdateState>>,
    in_flight_until: std::sync::Mutex<Option<Instant>>,
}

impl UpdaterState {
    pub(crate) fn try_lock(&self) -> Result<tokio::sync::OwnedMutexGuard<()>, ServerError> {
        self.op_lock
            .clone()
            .try_lock_owned()
            .map_err(|_| fail(StatusCode::CONFLICT, "Операция обновления уже выполняется"))
    }

    pub(crate) fn mark_in_flight(&self, duration: Duration) {
        *self
            .in_flight_until
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now() + duration);
    }

    pub(crate) fn is_in_flight(&self) -> bool {
        self.in_flight_until
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some_and(|until| Instant::now() < until)
    }

    pub(crate) fn is_busy(&self) -> bool {
        self.op_lock.try_lock().is_err() || self.is_in_flight() || helper_lock_active()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Stable,
    Prerelease,
}

impl Channel {
    fn default_for_version(version: &str) -> Self {
        if is_prerelease(version) {
            Self::Prerelease
        } else {
            Self::Stable
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstallMode {
    Entware,
    OfflineStorage,
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpdateState {
    Idle,
    Checking,
    Available,
    UpToDate,
    Downloading,
    Verifying,
    Applying,
    Restarting,
    VerifyingRestart,
    Succeeded,
    RolledBack,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OperationAction {
    Check,
    Apply,
    Rollback,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OperationStatus {
    Running,
    Succeeded,
    RolledBack,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HistoryResult {
    Ok,
    RolledBack,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AvailableUpdate {
    pub version: String,
    pub tag: String,
    pub channel: Channel,
    pub published_at: String,
    #[serde(default)]
    pub notes: String,
    pub filename: String,
    pub url: String,
    pub sha256: String,
    pub size: u64,
    #[serde(default)]
    pub binary_sha256: Option<String>,
    #[serde(default)]
    pub binary_size: Option<u64>,
    #[serde(default)]
    pub staged: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackInfo {
    pub available: bool,
    pub version: Option<String>,
    pub backed_up_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateOperation {
    pub id: String,
    pub action: OperationAction,
    pub from_version: String,
    pub to_version: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub status: OperationStatus,
    pub stage: String,
    pub message: String,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateHistoryEntry {
    pub at: String,
    pub action: OperationAction,
    pub from: String,
    pub to: String,
    pub result: HistoryResult,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceWarning {
    pub required_bytes: u64,
    pub available_bytes: u64,
    pub mount: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemUpdateStatus {
    pub current_version: String,
    pub arch: String,
    pub channel: Channel,
    pub install_mode: InstallMode,
    pub install_root: Option<String>,
    pub can_apply: bool,
    pub unsupported_reason: Option<String>,
    pub state: UpdateState,
    pub checked_at: Option<String>,
    pub available: Option<AvailableUpdate>,
    pub rollback: RollbackInfo,
    pub last_operation: Option<UpdateOperation>,
    pub error: Option<String>,
    #[serde(default)]
    pub history: Vec<UpdateHistoryEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_warning: Option<SpaceWarning>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemUpdateActionResponse {
    pub ok: bool,
    pub operation_id: String,
    pub from_version: String,
    pub to_version: String,
    pub status: SystemUpdateStatus,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct CheckRequest {
    channel: Option<Channel>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct ApplyRequest {
    target_version: Option<String>,
    channel: Option<Channel>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct RollbackRequest {}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReleaseManifest {
    schema_version: u32,
    version: String,
    tag: String,
    channel: Channel,
    #[serde(default)]
    published_at: String,
    #[serde(default)]
    min_upgrade_from: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    artifacts: Vec<ManifestArtifact>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManifestArtifact {
    arch: String,
    filename: String,
    url: String,
    sha256: String,
    size: u64,
    #[serde(default)]
    binary_sha256: Option<String>,
    #[serde(default)]
    binary_size: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    published_at: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RollbackManifest {
    version: String,
    #[serde(default)]
    backed_up_at: String,
}

#[derive(Clone, Debug)]
struct InstallLayout {
    mode: InstallMode,
    root: Option<PathBuf>,
    service_script: Option<PathBuf>,
    live_exe: Option<PathBuf>,
    unsupported_reason: Option<String>,
}

impl InstallLayout {
    fn can_apply(&self) -> bool {
        self.mode != InstallMode::Unsupported && self.root.is_some()
    }
}

#[derive(Clone, Debug)]
struct CheckConfig {
    api_base: Url,
    repo: String,
    has_custom_base: bool,
}

impl CheckConfig {
    fn from_env() -> Result<Self> {
        let repo = std::env::var("ROUTEHUB_UPDATE_REPO")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_REPO.to_owned());
        ensure!(
            validate_repo_slug(&repo),
            "некорректный репозиторий обновлений"
        );
        let (api_base, has_custom_base) = match std::env::var("ROUTEHUB_UPDATE_API_BASE") {
            Ok(raw) if !raw.trim().is_empty() => {
                let parsed = Url::parse(raw.trim()).context("некорректный URL API обновлений")?;
                ensure!(
                    matches!(parsed.scheme(), "https" | "http")
                        && parsed.host_str().is_some()
                        && parsed.username().is_empty()
                        && parsed.password().is_none(),
                    "некорректный URL API обновлений"
                );
                (parsed, true)
            }
            _ => (Url::parse(DEFAULT_API_BASE)?, false),
        };
        Ok(Self {
            api_base,
            repo,
            has_custom_base,
        })
    }
}

pub(crate) fn router() -> Router<Arc<App>> {
    Router::new()
        .route("/api/system/update", get(get_status))
        .route("/api/system/update/check", post(post_check))
        .route("/api/system/update/apply", post(post_apply))
        .route("/api/system/update/rollback", post(post_rollback))
}

async fn get_status(State(app): State<Arc<App>>) -> Json<SystemUpdateStatus> {
    Json(current_status(&app).await)
}

async fn post_check(
    State(app): State<Arc<App>>,
    req: Request,
) -> Result<Json<SystemUpdateStatus>, ServerError> {
    let input: CheckRequest = read_input(&app, req).await?;
    let _guard = app.updater.try_lock()?;
    if app.updater.is_in_flight() || helper_lock_active() {
        return Err(fail(
            StatusCode::CONFLICT,
            "Операция обновления уже выполняется",
        ));
    }

    let current_ver = current_version();
    let mut status = load_or_init_status(&app.data_dir, current_ver);
    let channel = input.channel.unwrap_or(status.channel);
    status.channel = channel;

    {
        let mut live = app.updater.live_state.write().await;
        *live = Some(UpdateState::Checking);
    }

    let op_id = new_operation_id()?;
    let started_at = now_rfc3339();
    let fallback = app.socks_fallback();
    let outcome = async {
        let cfg = CheckConfig::from_env()?;
        check_releases_with_config(&cfg, current_ver, channel, fallback.as_ref()).await
    }
    .await;

    let finished_at = now_rfc3339();
    match outcome {
        Ok(candidate) => {
            status.checked_at = Some(finished_at.clone());
            status.error = None;
            let (next_state, msg, to_ver) = match &candidate {
                Some(avail) => {
                    app.alerts.notify(
                        crate::alerts::AlertKind::UpdateAvailable,
                        format!("Доступно обновление RouteHub {}", avail.version),
                        format!("Текущая версия: {current_ver}."),
                    );
                    (
                        UpdateState::Available,
                        format!("Доступно обновление до {}", avail.version),
                        avail.version.clone(),
                    )
                }
                None => (
                    UpdateState::UpToDate,
                    format!("Установлена актуальная версия {current_ver}"),
                    current_ver.to_owned(),
                ),
            };
            status.state = next_state;
            status.available = candidate;
            status.last_operation = Some(UpdateOperation {
                id: op_id,
                action: OperationAction::Check,
                from_version: current_ver.to_owned(),
                to_version: to_ver,
                started_at,
                finished_at: Some(finished_at),
                status: OperationStatus::Succeeded,
                stage: "checked".into(),
                message: msg,
                error: None,
            });
        }
        Err(err) => {
            let reason = err.to_string();
            status.state = UpdateState::Failed;
            status.error = Some(reason.clone());
            status.last_operation = Some(UpdateOperation {
                id: op_id,
                action: OperationAction::Check,
                from_version: current_ver.to_owned(),
                to_version: current_ver.to_owned(),
                started_at,
                finished_at: Some(finished_at),
                status: OperationStatus::Failed,
                stage: "check".into(),
                message: "Не удалось проверить обновления".into(),
                error: Some(reason.clone()),
            });
            app.diagnostics.event(
                "update",
                "error",
                "RouteHub",
                "Проверка обновления RouteHub",
                reason,
            );
        }
    }

    {
        let mut live = app.updater.live_state.write().await;
        *live = None;
    }

    let _ = save_status(&app.data_dir, &status);
    Ok(Json(status))
}

async fn post_apply(
    State(app): State<Arc<App>>,
    req: Request,
) -> Result<(StatusCode, Json<SystemUpdateActionResponse>), ServerError> {
    let input: ApplyRequest = read_input(&app, req).await?;
    if app.has_pending_lan_trial() {
        return Err(fail(
            StatusCode::CONFLICT,
            crate::lan_mode_api::TRIAL_LOCK_MESSAGE,
        ));
    }
    let _guard = app.updater.try_lock()?;
    if app.updater.is_in_flight() || helper_lock_active() {
        return Err(fail(
            StatusCode::CONFLICT,
            "Операция обновления уже выполняется",
        ));
    }

    let current_ver = current_version();
    let layout = detect_install_root(&app.data_dir);
    if !layout.can_apply() {
        return Err(fail(
            StatusCode::UNPROCESSABLE_ENTITY,
            layout
                .unsupported_reason
                .unwrap_or_else(|| "Самообновление недоступно в текущем режиме".into()),
        ));
    }
    let install_root = layout.root.clone().ok_or_else(|| {
        fail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Не найден каталог установки",
        )
    })?;

    let mut status = load_or_init_status(&app.data_dir, current_ver);
    let avail = status.available.clone().ok_or_else(|| {
        fail(
            StatusCode::CONFLICT,
            "Сначала проверьте доступные обновления",
        )
    })?;
    if let Some(target) = &input.target_version
        && target != &avail.version
    {
        return Err(fail(
            StatusCode::CONFLICT,
            "Версия обновления изменилась. Выполните повторную проверку",
        ));
    }
    if input.channel == Some(Channel::Stable) && avail.channel == Channel::Prerelease {
        return Err(fail(
            StatusCode::CONFLICT,
            "Выбран стабильный канал, повторите проверку обновлений",
        ));
    }

    let op_id = new_operation_id()?;
    let started_at = now_rfc3339();
    let stage_dir = stage_root();
    let fallback = app.socks_fallback();

    let stage_result = async {
        {
            let mut live = app.updater.live_state.write().await;
            *live = Some(UpdateState::Downloading);
        }
        check_apply_space(&install_root, &stage_dir, &avail)?;

        let cfg = CheckConfig::from_env()?;
        let api_override = cfg.has_custom_base.then_some(&cfg.api_base);
        let download_url = validate_download_url_with_override(
            &avail.url,
            api_override,
            &cfg.repo,
            UrlScope::ReleaseAsset,
        )?;

        prepare_clean_dir(&stage_dir)?;
        let ipk_path = stage_dir.join("package.ipk");
        let rootfs_dir = stage_dir.join("rootfs");
        prepare_clean_dir(&rootfs_dir)?;

        let opts = build_http_options(DOWNLOAD_TIMEOUT, api_override.is_none());
        download_ipk_verified(
            &opts,
            fallback.as_ref(),
            &download_url,
            api_override,
            &cfg.repo,
            &ipk_path,
            avail.size,
            &avail.sha256,
        )
        .await?;

        {
            let mut live = app.updater.live_state.write().await;
            *live = Some(UpdateState::Verifying);
        }

        let ipk_for_unpack = ipk_path.clone();
        let rootfs_for_unpack = rootfs_dir.clone();
        let expected_bin_sha = avail.binary_sha256.clone();
        let expected_bin_size = avail.binary_size;

        let e_machine = tokio::task::spawn_blocking(move || -> Result<u16> {
            unpack_ipk_safely(&ipk_for_unpack, &rootfs_for_unpack)?;
            let bin_path = rootfs_for_unpack.join("opt/sbin/routehub");
            verify_staged_binary(&bin_path, expected_bin_size, expected_bin_sha.as_deref())
        })
        .await
        .context("ошибка задачи распаковки обновления")??;

        let staged_bin = rootfs_dir.join("opt/sbin/routehub");
        run_preflight(&staged_bin, e_machine, &app.config_path, &app.engine_path).await?;
        let _ = fs::remove_file(&ipk_path);

        let helper = resolve_update_helper("apply", &app.helper_dir, &install_root, &rootfs_dir)
            .context("не найден скрипт routehub-update-helper")?;
        Ok::<_, anyhow::Error>(helper)
    }
    .await;

    {
        let mut live = app.updater.live_state.write().await;
        *live = None;
    }

    let helper_path = match stage_result {
        Ok(helper) => helper,
        Err(err) => {
            let _ = fs::remove_dir_all(&stage_dir);
            let reason = err.to_string();
            let finished_at = now_rfc3339();
            status.state = UpdateState::Failed;
            status.error = Some(reason.clone());
            status.last_operation = Some(UpdateOperation {
                id: op_id,
                action: OperationAction::Apply,
                from_version: current_ver.to_owned(),
                to_version: avail.version.clone(),
                started_at,
                finished_at: Some(finished_at.clone()),
                status: OperationStatus::Failed,
                stage: "prepare".into(),
                message: format!("Не удалось подготовить обновление до {}", avail.version),
                error: Some(reason.clone()),
            });
            push_history(
                &mut status.history,
                UpdateHistoryEntry {
                    at: finished_at,
                    action: OperationAction::Apply,
                    from: current_ver.to_owned(),
                    to: avail.version,
                    result: HistoryResult::Failed,
                    detail: reason.clone(),
                },
            );
            let _ = save_status(&app.data_dir, &status);
            app.diagnostics.event(
                "update",
                "error",
                "RouteHub",
                "Подготовка обновления RouteHub",
                reason.clone(),
            );
            return Err(fail(StatusCode::UNPROCESSABLE_ENTITY, reason));
        }
    };

    if let Some(ref mut av) = status.available {
        av.staged = true;
    }
    status.state = UpdateState::Applying;
    status.error = None;
    status.last_operation = Some(UpdateOperation {
        id: op_id.clone(),
        action: OperationAction::Apply,
        from_version: current_ver.to_owned(),
        to_version: avail.version.clone(),
        started_at,
        finished_at: None,
        status: OperationStatus::Running,
        stage: "staged".into(),
        message: format!("Установка обновления до {}", avail.version),
        error: None,
    });
    save_status(&app.data_dir, &status)
        .map_err(|err| fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;

    let before_started_at = app
        .status
        .get("startedAt")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();

    if let Err(err) = spawn_detached_helper(
        &helper_path,
        "apply",
        &layout,
        &app.data_dir,
        Some(&stage_dir),
        &app.core_runtime_dir,
        &app.authority,
        current_ver,
        &avail.version,
        &before_started_at,
        &op_id,
    ) {
        let _ = fs::remove_dir_all(&stage_dir);
        let reason = err.to_string();
        let finished_at = now_rfc3339();
        status.state = UpdateState::Failed;
        status.error = Some(reason.clone());
        if let Some(ref mut op) = status.last_operation {
            op.finished_at = Some(finished_at.clone());
            op.status = OperationStatus::Failed;
            op.error = Some(reason.clone());
        }
        let _ = save_status(&app.data_dir, &status);
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, reason));
    }

    app.updater.mark_in_flight(HANDOFF_IN_FLIGHT_WINDOW);

    app.diagnostics.event(
        "update",
        "info",
        "RouteHub",
        "Установка обновления RouteHub",
        format!("Запущено обновление до версии {}", avail.version),
    );

    Ok((
        StatusCode::ACCEPTED,
        Json(SystemUpdateActionResponse {
            ok: true,
            operation_id: op_id,
            from_version: current_ver.to_owned(),
            to_version: avail.version,
            status,
        }),
    ))
}

async fn post_rollback(
    State(app): State<Arc<App>>,
    req: Request,
) -> Result<(StatusCode, Json<SystemUpdateActionResponse>), ServerError> {
    let _: RollbackRequest = read_input(&app, req).await?;
    if app.has_pending_lan_trial() {
        return Err(fail(
            StatusCode::CONFLICT,
            crate::lan_mode_api::TRIAL_LOCK_MESSAGE,
        ));
    }
    let _guard = app.updater.try_lock()?;
    if app.updater.is_in_flight() || helper_lock_active() {
        return Err(fail(
            StatusCode::CONFLICT,
            "Операция обновления уже выполняется",
        ));
    }

    let current_ver = current_version();
    let layout = detect_install_root(&app.data_dir);
    if !layout.can_apply() {
        return Err(fail(
            StatusCode::UNPROCESSABLE_ENTITY,
            layout
                .unsupported_reason
                .unwrap_or_else(|| "Откат недоступен в текущем режиме".into()),
        ));
    }
    let install_root = layout.root.clone().ok_or_else(|| {
        fail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Не найден каталог установки",
        )
    })?;

    let rollback = read_rollback_info(&install_root, current_ver);
    let target_ver = rollback
        .version
        .clone()
        .filter(|_| rollback.available)
        .ok_or_else(|| {
            fail(
                StatusCode::CONFLICT,
                "Резервная копия для отката недоступна",
            )
        })?;

    let helper_path =
        resolve_update_helper("rollback", &app.helper_dir, &install_root, &install_root)
            .map_err(|err| fail(StatusCode::UNPROCESSABLE_ENTITY, err.to_string()))?;

    let mut status = load_or_init_status(&app.data_dir, current_ver);
    let op_id = new_operation_id()?;
    let started_at = now_rfc3339();
    status.state = UpdateState::Applying;
    status.error = None;
    status.last_operation = Some(UpdateOperation {
        id: op_id.clone(),
        action: OperationAction::Rollback,
        from_version: current_ver.to_owned(),
        to_version: target_ver.clone(),
        started_at,
        finished_at: None,
        status: OperationStatus::Running,
        stage: "rollback".into(),
        message: format!("Откат на версию {target_ver}"),
        error: None,
    });
    save_status(&app.data_dir, &status)
        .map_err(|err| fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;

    let before_started_at = app
        .status
        .get("startedAt")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();

    if let Err(err) = spawn_detached_helper(
        &helper_path,
        "rollback",
        &layout,
        &app.data_dir,
        None,
        &app.core_runtime_dir,
        &app.authority,
        current_ver,
        &target_ver,
        &before_started_at,
        &op_id,
    ) {
        let reason = err.to_string();
        let finished_at = now_rfc3339();
        status.state = UpdateState::Failed;
        status.error = Some(reason.clone());
        if let Some(ref mut op) = status.last_operation {
            op.finished_at = Some(finished_at);
            op.status = OperationStatus::Failed;
            op.error = Some(reason.clone());
        }
        let _ = save_status(&app.data_dir, &status);
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, reason));
    }

    app.updater.mark_in_flight(HANDOFF_IN_FLIGHT_WINDOW);

    app.diagnostics.event(
        "update",
        "warn",
        "RouteHub",
        "Откат RouteHub",
        format!("Запущен откат с {current_ver} на {target_ver}"),
    );

    Ok((
        StatusCode::ACCEPTED,
        Json(SystemUpdateActionResponse {
            ok: true,
            operation_id: op_id,
            from_version: current_ver.to_owned(),
            to_version: target_ver,
            status,
        }),
    ))
}

pub(crate) async fn confirm_startup(app: Arc<App>) {
    tokio::time::sleep(STARTUP_CONFIRM_DELAY).await;
    // Wait briefly if the detached watchdog is actively finishing verification.
    for _ in 0..10 {
        if !helper_lock_active() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    let Ok(_guard) = app.updater.try_lock() else {
        return;
    };
    let current_ver = current_version();
    let Some(mut status) = read_state_file(&app.data_dir) else {
        return;
    };
    let in_progress = matches!(
        status.state,
        UpdateState::Applying | UpdateState::Restarting | UpdateState::VerifyingRestart
    );
    let matches_target = status.last_operation.as_ref().is_some_and(|op| {
        op.status == OperationStatus::Running
            && op.to_version == current_ver
            && matches!(
                op.action,
                OperationAction::Apply | OperationAction::Rollback
            )
    });
    if !in_progress || !matches_target {
        return;
    }

    let layout = detect_install_root(&app.data_dir);
    let finished_at = now_rfc3339();
    status.current_version = current_ver.to_owned();
    status.install_mode = layout.mode;
    status.install_root = layout.root.as_ref().map(|p| p.display().to_string());
    status.can_apply = layout.can_apply();
    status.unsupported_reason = layout.unsupported_reason;
    status.state = UpdateState::Succeeded;
    status.available = None;
    status.error = None;
    status.rollback = layout
        .root
        .as_deref()
        .map(|root| read_rollback_info(root, current_ver))
        .unwrap_or_default();

    let (action, from_ver) = if let Some(ref mut op) = status.last_operation {
        op.finished_at = Some(finished_at.clone());
        op.status = OperationStatus::Succeeded;
        op.stage = "verified".into();
        op.message = if op.action == OperationAction::Rollback {
            format!("Откат на {current_ver} подтверждён")
        } else {
            format!("Обновление до {current_ver} подтверждено")
        };
        op.error = None;
        (op.action, op.from_version.clone())
    } else {
        (OperationAction::Apply, String::new())
    };

    push_history(
        &mut status.history,
        UpdateHistoryEntry {
            at: finished_at,
            action,
            from: from_ver,
            to: current_ver.to_owned(),
            result: HistoryResult::Ok,
            detail: "Запуск новой версии подтверждён".into(),
        },
    );

    if save_status(&app.data_dir, &status).is_ok() {
        app.diagnostics.event(
            "update",
            "ok",
            "RouteHub",
            "Обновление RouteHub подтверждено",
            format!("Работает версия {current_ver}"),
        );
    }
}

async fn current_status(app: &App) -> SystemUpdateStatus {
    let mut status = load_or_init_status(&app.data_dir, current_version());
    if let Some(live) = *app.updater.live_state.read().await {
        status.state = live;
    } else if matches!(
        status.state,
        UpdateState::Checking | UpdateState::Downloading | UpdateState::Verifying
    ) && app.updater.op_lock.try_lock().is_ok()
    {
        status.state = if status.available.is_some() {
            UpdateState::Available
        } else {
            UpdateState::Idle
        };
    }
    status.space_warning =
        compute_space_warning(status.install_root.as_deref(), status.available.as_ref());
    status
}

fn compute_space_warning(
    install_root: Option<&str>,
    available: Option<&AvailableUpdate>,
) -> Option<SpaceWarning> {
    let avail = available?;
    let root = Path::new(install_root?);
    let can_hardlink = supports_same_fs_hardlink(root);
    let (required_install, required_stage) = required_space_bytes(avail, can_hardlink);
    if let Some(install_cap) = crate::storage::disk(root) {
        let live_bin = root.join("sbin/routehub");
        let reclaimable = crate::storage::reclaimable_rollback_bytes(root, &live_bin);
        let install_avail = install_cap.available.saturating_add(reclaimable);
        if install_avail < required_install {
            return Some(SpaceWarning {
                required_bytes: required_install,
                available_bytes: install_avail,
                mount: root.display().to_string(),
            });
        }
    }
    let stage_dir = stage_root();
    let stage_parent = stage_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(std::env::temp_dir);
    if let Some(tmp_cap) = crate::storage::disk(&stage_parent) {
        let reclaimable = crate::storage::dir_bytes_on_same_dev(&stage_dir, &stage_parent);
        let stage_avail = tmp_cap.available.saturating_add(reclaimable);
        if stage_avail < required_stage {
            return Some(SpaceWarning {
                required_bytes: required_stage,
                available_bytes: stage_avail,
                mount: stage_parent.display().to_string(),
            });
        }
    }
    None
}

fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn new_operation_id() -> Result<String, ServerError> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|_| {
        fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Не удалось создать идентификатор операции",
        )
    })?;
    Ok(format!("upd-{}", hex::encode(bytes)))
}

fn push_history(history: &mut Vec<UpdateHistoryEntry>, entry: UpdateHistoryEntry) {
    history.insert(0, entry);
    history.truncate(HISTORY_LIMIT);
}

fn stage_root() -> PathBuf {
    std::env::var_os("ROUTEHUB_UPDATE_STAGE_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join(DEFAULT_STAGE_DIR_NAME))
}

pub(crate) fn stage_root_dir() -> PathBuf {
    stage_root()
}

pub(crate) fn lock_root_dir() -> PathBuf {
    std::env::var_os("ROUTEHUB_UPDATE_LOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_LOCK_DIR))
}

pub(crate) fn detect_install_root_path(data_dir: &Path) -> Option<PathBuf> {
    detect_install_root(data_dir).root
}

pub(crate) fn rollback_available(data_dir: &Path) -> bool {
    let layout = detect_install_root(data_dir);
    layout
        .root
        .as_deref()
        .is_some_and(|root| read_rollback_info(root, current_version()).available)
}

pub(crate) fn sync_state_after_rollback_discard(data_dir: &Path) -> Result<()> {
    let Some(mut status) = read_state_file(data_dir) else {
        return Ok(());
    };
    status.rollback = RollbackInfo::default();
    save_status(data_dir, &status)
}

#[cfg(target_os = "linux")]
fn is_process_alive(pid: u32) -> bool {
    let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
        return false;
    };
    !status
        .lines()
        .any(|line| line.starts_with("State:") && line.contains('Z'))
}

#[cfg(not(target_os = "linux"))]
fn is_process_alive(pid: u32) -> bool {
    // SAFETY: kill(pid, 0) checks process existence without sending a signal.
    if unsafe { libc::kill(pid as i32, 0) } == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn cleanup_stale_lock(lock: &Path) {
    let _ = fs::remove_file(lock.join("pid"));
    let _ = fs::remove_dir(lock);
}

pub(crate) fn helper_lock_active() -> bool {
    let lock = lock_root_dir();
    helper_lock_active_at(&lock)
}

fn helper_lock_active_at(lock: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(lock) else {
        return false;
    };
    if !meta.is_dir() {
        let _ = fs::remove_file(lock);
        return false;
    }
    let pid_path = lock.join("pid");
    if let Ok(raw_pid) = fs::read_to_string(&pid_path)
        && let Ok(pid) = raw_pid.trim().parse::<u32>()
        && pid > 1
    {
        if is_process_alive(pid) {
            return true;
        }
        cleanup_stale_lock(lock);
        return false;
    }
    // Brief grace window for a newly spawned helper writing $LOCK_DIR/pid.
    let fresh = meta
        .modified()
        .ok()
        .and_then(|mtime| mtime.elapsed().ok())
        .is_some_and(|age| age < Duration::from_secs(5));
    if fresh {
        return true;
    }
    cleanup_stale_lock(lock);
    false
}

fn load_or_init_status(data_dir: &Path, current_ver: &str) -> SystemUpdateStatus {
    let layout = detect_install_root(data_dir);
    let rollback = layout
        .root
        .as_deref()
        .map(|root| read_rollback_info(root, current_ver))
        .unwrap_or_default();

    let mut status = read_state_file(data_dir).unwrap_or_else(|| SystemUpdateStatus {
        current_version: current_ver.to_owned(),
        arch: ARCH.to_owned(),
        channel: Channel::default_for_version(current_ver),
        install_mode: layout.mode,
        install_root: layout.root.as_ref().map(|p| p.display().to_string()),
        can_apply: layout.can_apply(),
        unsupported_reason: layout.unsupported_reason.clone(),
        state: UpdateState::Idle,
        checked_at: None,
        available: None,
        rollback: rollback.clone(),
        last_operation: None,
        error: None,
        history: Vec::new(),
        space_warning: None,
    });

    status.current_version = current_ver.to_owned();
    status.arch = ARCH.to_owned();
    status.install_mode = layout.mode;
    status.install_root = layout.root.as_ref().map(|p| p.display().to_string());
    status.can_apply = layout.can_apply();
    status.unsupported_reason = layout.unsupported_reason;
    status.rollback = rollback;
    if status.history.len() > HISTORY_LIMIT {
        status.history.truncate(HISTORY_LIMIT);
    }
    if let Some(ref avail) = status.available
        && !version_gt(&avail.version, current_ver)
    {
        status.available = None;
        if status.state == UpdateState::Available {
            status.state = UpdateState::UpToDate;
        }
    }
    status
}

fn read_state_file(data_dir: &Path) -> Option<SystemUpdateStatus> {
    let path = data_dir.join(STATE_FILE);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 || meta.len() > MAX_STATE_BYTES {
        return None;
    }
    serde_json::from_reader(file.take(MAX_STATE_BYTES + 1)).ok()
}

fn save_status(data_dir: &Path, status: &SystemUpdateStatus) -> Result<()> {
    fs::create_dir_all(data_dir)?;
    let path = data_dir.join(STATE_FILE);
    let mut bytes = serde_json::to_vec_pretty(status)?;
    bytes.push(b'\n');
    let tmp = data_dir.join(format!(".{STATE_FILE}.tmp.{}", std::process::id()));
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

fn read_rollback_info(install_root: &Path, current_ver: &str) -> RollbackInfo {
    let backup_dir = install_root.join(".rollback-prev");
    let manifest_path = backup_dir.join("manifest.json");
    let binary_path = backup_dir.join("sbin/routehub");
    let Ok(bin_meta) = fs::symlink_metadata(&binary_path) else {
        return RollbackInfo::default();
    };
    if !bin_meta.is_file() || bin_meta.permissions().mode() & 0o111 == 0 {
        return RollbackInfo::default();
    }
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&manifest_path)
    else {
        return RollbackInfo::default();
    };
    let Ok(meta) = file.metadata() else {
        return RollbackInfo::default();
    };
    if !meta.is_file() || meta.len() > 64 * 1024 {
        return RollbackInfo::default();
    }
    let Ok(manifest) = serde_json::from_reader::<_, RollbackManifest>(file.take(64 * 1024 + 1))
    else {
        return RollbackInfo::default();
    };
    if manifest.version.is_empty() || manifest.version == current_ver {
        return RollbackInfo::default();
    }
    RollbackInfo {
        available: true,
        version: Some(manifest.version),
        backed_up_at: (!manifest.backed_up_at.is_empty()).then_some(manifest.backed_up_at),
    }
}

fn clean_current_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    if let Some(raw) = exe.to_str()
        && let Some(stripped) = raw.strip_suffix(" (deleted)")
    {
        return Some(PathBuf::from(stripped));
    }
    Some(exe)
}

fn detect_install_root(data_dir: &Path) -> InstallLayout {
    if let Ok(raw) = std::env::var("ROUTEHUB_INSTALL_ROOT")
        && !raw.trim().is_empty()
    {
        let root = PathBuf::from(raw.trim());
        if root.is_dir() {
            let mode = match std::env::var("ROUTEHUB_INSTALL_MODE").as_deref() {
                Ok("offline-storage") => InstallMode::OfflineStorage,
                _ => InstallMode::Entware,
            };
            let service_script = std::env::var_os("ROUTEHUB_SERVICE_SCRIPT")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    if mode == InstallMode::OfflineStorage {
                        root.parent().unwrap_or(&root).join("service.sh")
                    } else {
                        root.join("etc/init.d/S98routehub")
                    }
                });
            let live_exe = std::env::var_os("ROUTEHUB_LIVE_EXE")
                .map(PathBuf::from)
                .or_else(|| {
                    if mode == InstallMode::OfflineStorage {
                        clean_current_exe()
                    } else {
                        Some(root.join("sbin/routehub"))
                    }
                });
            return InstallLayout {
                mode,
                root: Some(root),
                service_script: Some(service_script),
                live_exe,
                unsupported_reason: None,
            };
        }
    }

    let storage_root = Path::new("/storage/routehub/opt");
    let storage_service = Path::new("/storage/routehub/service.sh");
    let current_exe = clean_current_exe();
    let exe_is_internal = current_exe.as_ref().is_some_and(|p| {
        p.starts_with("/tmp/routehub-live") || p.starts_with("/storage/routehub/opt")
    });
    if data_dir.starts_with(storage_root) && storage_service.is_file()
        || (exe_is_internal && storage_service.is_file() && storage_root.is_dir())
    {
        return InstallLayout {
            mode: InstallMode::OfflineStorage,
            root: Some(storage_root.to_path_buf()),
            service_script: Some(storage_service.to_path_buf()),
            live_exe: Some(
                current_exe.unwrap_or_else(|| PathBuf::from("/tmp/routehub-live/routehub")),
            ),
            unsupported_reason: None,
        };
    }

    let entware_service = Path::new("/opt/etc/init.d/S98routehub");
    if data_dir.starts_with("/opt/etc/routehub") && entware_service.is_file() {
        return InstallLayout {
            mode: InstallMode::Entware,
            root: Some(PathBuf::from("/opt")),
            service_script: Some(entware_service.to_path_buf()),
            live_exe: Some(PathBuf::from("/opt/sbin/routehub")),
            unsupported_reason: None,
        };
    }

    InstallLayout {
        mode: InstallMode::Unsupported,
        root: None,
        service_script: None,
        live_exe: None,
        unsupported_reason: Some(
            "Самообновление поддерживается только для установок Entware (/opt) и внутренней памяти (/storage/routehub/opt)".into(),
        ),
    }
}

fn validate_repo_slug(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !name.is_empty()
        && !name.contains('/')
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[cfg(test)]
pub(crate) fn validate_download_url(raw: &str) -> Result<Url> {
    validate_download_url_with_override(raw, None, DEFAULT_REPO, UrlScope::ReleaseAsset)
}

fn validate_download_url_with_override(
    raw: &str,
    api_override: Option<&Url>,
    repo: &str,
    scope: UrlScope,
) -> Result<Url> {
    let url = Url::parse(raw).context("некорректный URL загрузки обновления")?;
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "URL обновления не должен содержать учётные данные"
    );
    let host = url.host_str().context("URL обновления без хоста")?;
    if let Some(base) = api_override
        && Some(url.scheme()) == Some(base.scheme())
        && url.host_str() == base.host_str()
        && url.port_or_known_default() == base.port_or_known_default()
    {
        return Ok(url);
    }
    ensure!(
        url.scheme() == "https",
        "загрузка обновлений разрешена только по HTTPS"
    );
    ensure!(url.port().is_none(), "недопустимый порт в URL обновления");
    if host.eq_ignore_ascii_case("github.com") {
        ensure!(
            scope == UrlScope::ReleaseAsset,
            "недопустимый хост метаданных обновления: {host}"
        );
        let prefix = format!("/{repo}/releases/download/");
        ensure!(
            url.path().starts_with(&prefix),
            "разрешены только релизы репозитория ({prefix})"
        );
        return Ok(url);
    }
    if host.eq_ignore_ascii_case("objects.githubusercontent.com")
        || host.eq_ignore_ascii_case("release-assets.githubusercontent.com")
    {
        ensure!(
            scope == UrlScope::ReleaseAsset,
            "недопустимый хост метаданных обновления: {host}"
        );
        return Ok(url);
    }
    if host.eq_ignore_ascii_case("api.github.com") {
        ensure!(
            scope == UrlScope::ReleaseMetadata,
            "api.github.com разрешён только для метаданных релизов"
        );
        let prefix = format!("/repos/{repo}/releases");
        ensure!(
            url.path().starts_with(&prefix),
            "недопустимый путь API GitHub для обновлений"
        );
        return Ok(url);
    }
    bail!("недопустимый хост загрузки обновления: {host}")
}

fn build_http_options(timeout: Duration, https_only: bool) -> crate::upstream_http::ClientOptions {
    let ua = format!("RouteHub/{}", current_version());
    crate::upstream_http::ClientOptions::new(timeout, ua, reqwest::redirect::Policy::none)
        .with_https_only(https_only)
        .with_connect_timeout(CONNECT_TIMEOUT.min(crate::upstream_http::DIRECT_CONNECT_TIMEOUT))
}

#[allow(dead_code)]
fn build_http_client(timeout: Duration) -> Result<Client> {
    let ua = format!("RouteHub/{}", current_version());
    Client::builder()
        .no_proxy()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(ua)
        .build()
        .context("не удалось создать HTTP-клиент обновлений")
}

async fn get_following_allowlist(
    opts: &crate::upstream_http::ClientOptions,
    fallback: Option<&crate::vpn_health::SocksFallback>,
    initial: &Url,
    api_override: Option<&Url>,
    repo: &str,
    scope: UrlScope,
    accept: Option<&str>,
) -> Result<reqwest::Response> {
    let mut current =
        validate_download_url_with_override(initial.as_str(), api_override, repo, scope)?;
    for _ in 0..=MAX_REDIRECTS {
        let resp = crate::upstream_http::send_with_fallback(&current, opts, fallback, |c, u| {
            let mut req = c.get(u.clone());
            if let Some(accept) = accept {
                req = req.header(header::ACCEPT, accept);
            }
            req
        })
        .await
        .with_context(|| format!("ошибка запроса {}", current.host_str().unwrap_or("")))?;
        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .context("пустой заголовок перенаправления при загрузке обновления")?;
            let resolved = current
                .join(loc)
                .context("некорректный URL перенаправления")?;
            current =
                validate_download_url_with_override(resolved.as_str(), api_override, repo, scope)?;
            continue;
        }
        ensure!(
            resp.status().is_success(),
            "сервер обновлений вернул HTTP {}",
            resp.status().as_u16()
        );
        return Ok(resp);
    }
    bail!("превышено число перенаправлений при загрузке обновления")
}

#[allow(clippy::too_many_arguments)]
async fn fetch_bounded_bytes(
    opts: &crate::upstream_http::ClientOptions,
    fallback: Option<&crate::vpn_health::SocksFallback>,
    url: &Url,
    api_override: Option<&Url>,
    repo: &str,
    scope: UrlScope,
    accept: Option<&str>,
    limit: usize,
) -> Result<Vec<u8>> {
    let mut resp =
        get_following_allowlist(opts, fallback, url, api_override, repo, scope, accept).await?;
    if let Some(len) = resp.content_length() {
        ensure!(
            len <= limit as u64,
            "размер ответа обновления превышает допустимый предел"
        );
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        ensure!(
            out.len().saturating_add(chunk.len()) <= limit,
            "размер ответа обновления превышает допустимый предел"
        );
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

enum CandidateResolution {
    Eligible(AvailableUpdate),
    BlockedByMinUpgrade(String),
    Skip,
}

async fn check_releases_with_config(
    cfg: &CheckConfig,
    current_ver: &str,
    channel: Channel,
    fallback: Option<&crate::vpn_health::SocksFallback>,
) -> Result<Option<AvailableUpdate>> {
    let api_override = cfg.has_custom_base.then_some(&cfg.api_base);
    let opts = build_http_options(API_TIMEOUT, api_override.is_none());
    let releases_url = cfg
        .api_base
        .join(&format!("repos/{}/releases?per_page=10", cfg.repo))?;
    let body = fetch_bounded_bytes(
        &opts,
        fallback,
        &releases_url,
        api_override,
        &cfg.repo,
        UrlScope::ReleaseMetadata,
        Some("application/vnd.github+json"),
        MAX_RELEASES_JSON_BYTES,
    )
    .await
    .context("не удалось получить список релизов GitHub")?;

    let releases: Vec<GithubRelease> =
        serde_json::from_slice(&body).context("некорректный ответ GitHub Releases API")?;

    let mut matching: Vec<(SemVer, GithubRelease)> = releases
        .into_iter()
        .filter(|rel| !rel.draft)
        .filter(|rel| match channel {
            Channel::Stable => !rel.prerelease && !is_prerelease(&rel.tag_name),
            Channel::Prerelease => true,
        })
        .filter_map(|rel| parse_semver(&rel.tag_name).map(|ver| (ver, rel)))
        .collect();

    matching.sort_by(|(a, _), (b, _)| b.cmp(a));

    let current_semver = parse_semver(current_ver);
    let mut blocked_reason: Option<String> = None;

    for (tag_ver, rel) in matching {
        if let Some(ref cur) = current_semver
            && tag_ver <= *cur
        {
            break;
        }
        match resolve_release_candidate(
            &opts,
            fallback,
            api_override,
            &cfg.repo,
            &rel,
            &tag_ver,
            current_ver,
        )
        .await?
        {
            CandidateResolution::Eligible(candidate) => {
                if version_gt(&candidate.version, current_ver) {
                    return Ok(Some(candidate));
                }
                break;
            }
            CandidateResolution::BlockedByMinUpgrade(reason) => {
                if blocked_reason.is_none() {
                    blocked_reason = Some(reason);
                }
            }
            CandidateResolution::Skip => {}
        }
    }

    if let Some(reason) = blocked_reason {
        bail!("{reason}");
    }
    Ok(None)
}

async fn resolve_release_candidate(
    opts: &crate::upstream_http::ClientOptions,
    fallback: Option<&crate::vpn_health::SocksFallback>,
    api_override: Option<&Url>,
    repo: &str,
    rel: &GithubRelease,
    tag_ver: &SemVer,
    current_ver: &str,
) -> Result<CandidateResolution> {
    if let Some(manifest_asset) = rel
        .assets
        .iter()
        .find(|a| a.name == "release-manifest.json")
    {
        let manifest_url = validate_download_url_with_override(
            &manifest_asset.browser_download_url,
            api_override,
            repo,
            UrlScope::ReleaseAsset,
        )?;
        let bytes = fetch_bounded_bytes(
            opts,
            fallback,
            &manifest_url,
            api_override,
            repo,
            UrlScope::ReleaseAsset,
            None,
            MAX_MANIFEST_BYTES,
        )
        .await
        .context("не удалось загрузить release-manifest.json")?;
        let manifest: ReleaseManifest =
            serde_json::from_slice(&bytes).context("некорректный формат release-manifest.json")?;
        ensure!(
            manifest.schema_version == 1,
            "неподдерживаемая версия схемы release-manifest.json"
        );
        let manifest_ver = parse_semver(&manifest.version)
            .context("некорректная версия в release-manifest.json")?;
        let manifest_tag_ver =
            parse_semver(&manifest.tag).context("некорректный тег в release-manifest.json")?;
        ensure!(
            manifest_ver == *tag_ver && manifest_tag_ver == *tag_ver,
            "версия в release-manifest.json не совпадает с тегом релиза"
        );
        if let Some(min_from) = manifest.min_upgrade_from.as_deref()
            && version_gt(min_from, current_ver)
        {
            return Ok(CandidateResolution::BlockedByMinUpgrade(format!(
                "Требуется предварительное обновление до версии {min_from}"
            )));
        }
        let Some(artifact) = manifest.artifacts.into_iter().find(|a| a.arch == ARCH) else {
            return Ok(CandidateResolution::Skip);
        };
        validate_download_url_with_override(
            &artifact.url,
            api_override,
            repo,
            UrlScope::ReleaseAsset,
        )?;
        ensure!(
            is_valid_sha256_hex(&artifact.sha256)
                && artifact.size > 0
                && artifact.size <= MAX_IPK_BYTES,
            "некорректные метаданные пакета в release-manifest.json"
        );
        if let Some(bin_sha) = artifact.binary_sha256.as_deref() {
            ensure!(
                is_valid_sha256_hex(bin_sha),
                "некорректный SHA-256 бинарного файла в release-manifest.json"
            );
        }
        if let Some(bin_size) = artifact.binary_size {
            ensure!(
                bin_size > 64 && bin_size <= MAX_BINARY_BYTES,
                "некорректный размер бинарного файла в release-manifest.json"
            );
        }
        let published_at = if !manifest.published_at.is_empty() {
            manifest.published_at
        } else {
            rel.published_at.clone()
        };
        let notes = manifest
            .notes
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                rel.body
                    .as_deref()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_default();
        return Ok(CandidateResolution::Eligible(AvailableUpdate {
            version: manifest.version,
            tag: manifest.tag,
            channel: manifest.channel,
            published_at,
            notes,
            filename: artifact.filename,
            url: artifact.url,
            sha256: artifact.sha256.to_ascii_lowercase(),
            size: artifact.size,
            binary_sha256: artifact.binary_sha256.map(|s| s.to_ascii_lowercase()),
            binary_size: artifact.binary_size,
            staged: false,
        }));
    }

    // Fallback: pair *.ipk (matching arch) with SHA256SUMS asset.
    let ipk_asset = rel
        .assets
        .iter()
        .find(|a| a.name.ends_with(&format!("{ARCH}.ipk")));
    let sums_asset = rel.assets.iter().find(|a| a.name == "SHA256SUMS");
    let (Some(ipk), Some(sums)) = (ipk_asset, sums_asset) else {
        return Ok(CandidateResolution::Skip);
    };
    validate_download_url_with_override(
        &ipk.browser_download_url,
        api_override,
        repo,
        UrlScope::ReleaseAsset,
    )?;
    let sums_url = validate_download_url_with_override(
        &sums.browser_download_url,
        api_override,
        repo,
        UrlScope::ReleaseAsset,
    )?;
    let sums_bytes = fetch_bounded_bytes(
        opts,
        fallback,
        &sums_url,
        api_override,
        repo,
        UrlScope::ReleaseAsset,
        None,
        MAX_SHA256SUMS_BYTES,
    )
    .await
    .context("не удалось загрузить SHA256SUMS")?;
    let sums_text =
        std::str::from_utf8(&sums_bytes).context("некорректная кодировка SHA256SUMS")?;
    let sha256 = parse_sha256sums_for(sums_text, &ipk.name)
        .context("в SHA256SUMS не найдена контрольная сумма пакета")?;
    ensure!(
        ipk.size > 0 && ipk.size <= MAX_IPK_BYTES,
        "некорректный размер IPK-пакета"
    );

    let version_str = rel
        .tag_name
        .strip_prefix('v')
        .unwrap_or(&rel.tag_name)
        .to_owned();
    let ch = if rel.prerelease || is_prerelease(&version_str) {
        Channel::Prerelease
    } else {
        Channel::Stable
    };

    Ok(CandidateResolution::Eligible(AvailableUpdate {
        version: version_str,
        tag: rel.tag_name.clone(),
        channel: ch,
        published_at: rel.published_at.clone(),
        notes: rel.body.clone().unwrap_or_default(),
        filename: ipk.name.clone(),
        url: ipk.browser_download_url.clone(),
        sha256,
        size: ipk.size,
        binary_sha256: None,
        binary_size: None,
        staged: false,
    }))
}

fn parse_sha256sums_for(text: &str, filename: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let digest = parts.next()?;
        let rest = parts.next()?.trim_start().trim_start_matches('*');
        let base = Path::new(rest).file_name()?.to_str()?;
        if (rest == filename || base == filename) && is_valid_sha256_hex(digest) {
            return Some(digest.to_ascii_lowercase());
        }
    }
    None
}

fn supports_same_fs_hardlink(dir: &Path) -> bool {
    let Ok(probe) = tempfile::Builder::new()
        .prefix(".routehub-hl-probe-")
        .tempfile_in(dir)
    else {
        return false;
    };
    let link_path = dir.join(format!(".routehub-hl-link-{}", std::process::id()));
    let _ = fs::remove_file(&link_path);
    let ok = fs::hard_link(probe.path(), &link_path).is_ok();
    let _ = fs::remove_file(&link_path);
    ok
}

fn required_space_bytes(avail: &AvailableUpdate, can_hardlink: bool) -> (u64, u64) {
    let bin_size = avail
        .binary_size
        .unwrap_or_else(|| avail.size.saturating_mul(3));
    let required_install = if can_hardlink {
        bin_size.saturating_add(SPACE_RESERVE_BYTES)
    } else {
        bin_size
            .saturating_mul(2)
            .saturating_add(SPACE_RESERVE_BYTES)
    };
    let required_stage = avail
        .size
        .saturating_add(bin_size)
        .saturating_add(SPACE_RESERVE_BYTES);
    (required_install, required_stage)
}

fn check_apply_space(install_root: &Path, stage_dir: &Path, avail: &AvailableUpdate) -> Result<()> {
    let can_hardlink = supports_same_fs_hardlink(install_root);
    let (required_install, required_stage) = required_space_bytes(avail, can_hardlink);

    let install_cap = crate::storage::disk(install_root)
        .context("не удалось проверить свободное место в корне установки")?;
    let live_bin = install_root.join("sbin/routehub");
    let reclaimable_rollback = crate::storage::reclaimable_rollback_bytes(install_root, &live_bin);
    let install_avail = install_cap.available.saturating_add(reclaimable_rollback);
    ensure!(
        install_avail >= required_install,
        "недостаточно свободного места для обновления (требуется {} МиБ, доступно {} МиБ)",
        required_install.div_ceil(1 << 20),
        install_avail / (1 << 20),
    );
    let stage_parent = stage_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(std::env::temp_dir);
    if let Some(tmp_cap) = crate::storage::disk(&stage_parent) {
        let reclaimable_stage = crate::storage::dir_bytes_on_same_dev(stage_dir, &stage_parent);
        let stage_avail = tmp_cap.available.saturating_add(reclaimable_stage);
        ensure!(
            stage_avail >= required_stage,
            "недостаточно свободного места в /tmp для обновления (требуется {} МиБ, доступно {} МиБ)",
            required_stage.div_ceil(1 << 20),
            stage_avail / (1 << 20),
        );
    }
    Ok(())
}

fn prepare_clean_dir(dir: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            fs::remove_file(dir)?;
        } else {
            fs::remove_dir_all(dir)?;
        }
    }
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700).recursive(true);
    builder.create(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn download_ipk_verified(
    opts: &crate::upstream_http::ClientOptions,
    fallback: Option<&crate::vpn_health::SocksFallback>,
    url: &Url,
    api_override: Option<&Url>,
    repo: &str,
    dest: &Path,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<()> {
    ensure!(
        expected_size > 0 && expected_size <= MAX_IPK_BYTES,
        "недопустимый размер пакета обновления"
    );
    let mut resp = get_following_allowlist(
        opts,
        fallback,
        url,
        api_override,
        repo,
        UrlScope::ReleaseAsset,
        None,
    )
    .await?;
    if let Some(len) = resp.content_length() {
        ensure!(
            len == expected_size,
            "размер загружаемого пакета ({len}) не совпадает с манифестом ({expected_size})"
        );
    }

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dest)
        .context("не удалось создать временный файл пакета")?;
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;

    while let Some(chunk) = resp.chunk().await? {
        written = written.saturating_add(chunk.len() as u64);
        ensure!(
            written <= expected_size && written <= MAX_IPK_BYTES,
            "размер загруженного пакета превышает заявленный"
        );
        hasher.update(&chunk);
        file.write_all(&chunk)?;
    }
    file.sync_all()?;

    ensure!(
        written == expected_size,
        "размер загруженного пакета ({written}) не совпадает с ожидаемым ({expected_size})"
    );
    let actual_digest: [u8; 32] = hasher.finalize().into();
    verify_sha256_bytes(&actual_digest, expected_sha256)
        .context("контрольная сумма SHA-256 пакета обновления не совпадает")?;
    Ok(())
}

pub(crate) fn verify_sha256_bytes(actual: &[u8; 32], expected_hex: &str) -> Result<()> {
    ensure!(
        is_valid_sha256_hex(expected_hex),
        "некорректный формат SHA-256"
    );
    let expected = hex::decode(expected_hex).context("некорректный hex SHA-256")?;
    ensure!(
        bool::from(actual.ct_eq(expected.as_slice())),
        "несовпадение SHA-256"
    );
    Ok(())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Unpack `.ipk` (supports both `.tar.gz` from `build_ipk.py` and standard `ar` outer container)
/// and extract `data.tar.gz` safely into `rootfs`.
pub(crate) fn unpack_ipk_safely(ipk_path: &Path, rootfs: &Path) -> Result<()> {
    let mut file = File::open(ipk_path).context("не удалось открыть IPK-архив")?;
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)
        .context("слишком короткий файл IPK")?;
    drop(file);

    let file = File::open(ipk_path)?;
    if &magic == b"!<arch>\n" {
        return unpack_ar_ipk(BufReader::new(file), rootfs);
    }
    ensure!(
        magic[0] == 0x1f && magic[1] == 0x8b,
        "неподдерживаемый формат IPK-архива"
    );
    unpack_targz_ipk(BufReader::new(file), rootfs)
}

fn unpack_ar_ipk<R: Read>(mut reader: R, rootfs: &Path) -> Result<()> {
    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic)?;
    ensure!(&magic == b"!<arch>\n", "некорректный заголовок ar");
    let mut header = [0u8; 60];
    while read_exact_or_eof(&mut reader, &mut header)? {
        ensure!(&header[58..60] == b"`\n", "некорректный заголовок члена ar");
        let name = std::str::from_utf8(&header[..16])
            .unwrap_or_default()
            .trim_end_matches([' ', '/']);
        let size: u64 = std::str::from_utf8(&header[48..58])
            .unwrap_or_default()
            .trim()
            .parse()
            .context("некорректный размер члена ar")?;
        ensure!(size <= MAX_IPK_BYTES, "член ar превышает допустимый размер");
        if name == "data.tar.gz" {
            let gz = GzDecoder::new(reader.by_ref().take(size));
            return unpack_data_tar(gz, rootfs);
        }
        let skip = size + (size % 2);
        io::copy(&mut reader.by_ref().take(skip), &mut io::sink())?;
    }
    bail!("в IPK-архиве отсутствует data.tar.gz")
}

fn unpack_targz_ipk<R: Read>(reader: R, rootfs: &Path) -> Result<()> {
    let mut outer = TarReader::new(GzDecoder::new(reader));
    while let Some(entry) = outer.next_entry()? {
        let norm = entry.name.trim_start_matches("./");
        if matches!(entry.kind, b'0' | b'\0') && norm == "data.tar.gz" {
            ensure!(
                entry.size <= MAX_IPK_BYTES,
                "data.tar.gz превышает допустимый размер"
            );
            let gz = GzDecoder::new(outer.take_entry(entry.size));
            return unpack_data_tar(gz, rootfs);
        }
        outer.skip_entry(entry.size)?;
    }
    bail!("в IPK-архиве отсутствует data.tar.gz")
}

fn unpack_data_tar<R: Read>(reader: R, rootfs: &Path) -> Result<()> {
    let mut tar = TarReader::new(reader);
    let mut total_bytes: u64 = 0;
    let mut file_count: usize = 0;
    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();

    while let Some(entry) = tar.next_entry()? {
        file_count += 1;
        ensure!(
            file_count <= MAX_EXTRACTED_FILES,
            "архив обновления содержит слишком много элементов"
        );

        match entry.kind {
            b'5' => {
                if let Some(rel) = sanitize_tar_rel_path(&entry.name, true)? {
                    if !is_preserved_user_path(&rel) {
                        ensure_dir_tree(rootfs, &rel, &mut seen_dirs)?;
                    }
                }
                tar.skip_entry(entry.size)?;
            }
            b'0' | b'\0' => {
                let Some(rel) = sanitize_tar_rel_path(&entry.name, false)? else {
                    bail!("недопустимый пустой путь файла в data.tar.gz");
                };
                if is_preserved_user_path(&rel) {
                    tar.skip_entry(entry.size)?;
                    continue;
                }
                total_bytes = total_bytes.saturating_add(entry.size);
                ensure!(
                    total_bytes <= MAX_EXTRACTED_TOTAL,
                    "распакованный объём обновления превышает допустимый предел"
                );
                if let Some(parent) = rel.parent()
                    && !parent.as_os_str().is_empty()
                {
                    ensure_dir_tree(rootfs, parent, &mut seen_dirs)?;
                }
                let target = rootfs.join(&rel);
                let mode = sanitize_extracted_mode(&rel, entry.mode);
                let mut out = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(mode)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&target)
                    .with_context(|| format!("не удалось распаковать {}", rel.display()))?;
                let copied = io::copy(&mut tar.take_entry(entry.size), &mut out)?;
                ensure!(copied == entry.size, "неполная запись файла из data.tar.gz");
                tar.skip_padding(entry.size)?;
                fs::set_permissions(&target, fs::Permissions::from_mode(mode))?;
            }
            kind => {
                bail!("запрещённый тип записи tar ({kind}) в архиве обновления");
            }
        }
    }
    Ok(())
}

fn sanitize_tar_rel_path(raw: &str, is_dir: bool) -> Result<Option<PathBuf>> {
    ensure!(!raw.contains('\0'), "путь tar содержит NUL-байт");
    ensure!(!raw.contains('\\'), "путь tar содержит обратный слэш");
    let trimmed = raw.trim_start_matches("./").trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Ok(if is_dir { None } else { Some(PathBuf::new()) });
    }
    ensure!(
        !trimmed.starts_with('/'),
        "абсолютный путь запрещён в архиве обновления: {raw}"
    );
    let mut rel = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(part) => rel.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("небезопасный путь в архиве обновления: {raw}");
            }
        }
    }
    let first = rel.components().next().and_then(|c| match c {
        Component::Normal(s) => s.to_str(),
        _ => None,
    });
    ensure!(
        first == Some("opt"),
        "неожиданный путь вне opt/ в архиве обновления: {raw}"
    );
    Ok(Some(rel))
}

fn is_preserved_user_path(rel: &Path) -> bool {
    let s = rel.to_string_lossy();
    if !s.starts_with("opt/etc/routehub/") && s != "opt/etc/routehub" {
        return false;
    }
    if s == "opt/etc/routehub" || s == "opt/etc/routehub/zapret-strategies" {
        return false;
    }
    !s.starts_with("opt/etc/routehub/zapret-strategies/")
}

fn sanitize_extracted_mode(rel: &Path, raw_mode: u32) -> u32 {
    let s = rel.to_string_lossy();
    if s.starts_with("opt/etc/routehub/zapret-strategies/") {
        0o600
    } else if s.starts_with("opt/lib/routehub/zapret2/")
        && !s.starts_with("opt/lib/routehub/zapret2/bin/")
    {
        0o644
    } else if s.starts_with("opt/sbin/")
        || s.starts_with("opt/lib/routehub/")
        || s.starts_with("opt/etc/init.d/")
        || s.starts_with("opt/etc/ndm/")
        || (raw_mode & 0o111 != 0)
    {
        0o755
    } else {
        0o644
    }
}

fn ensure_dir_tree(rootfs: &Path, rel: &Path, seen: &mut HashSet<PathBuf>) -> Result<()> {
    let mut current = rootfs.to_path_buf();
    for comp in rel.components() {
        current.push(comp);
        if seen.contains(&current) {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                ensure!(
                    meta.is_dir(),
                    "конфликт пути при распаковке (не каталог): {}",
                    current.display()
                );
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o755);
                builder.create(&current)?;
            }
            Err(err) => return Err(err.into()),
        }
        seen.insert(current.clone());
    }
    Ok(())
}

struct TarEntry {
    name: String,
    mode: u32,
    size: u64,
    kind: u8,
}

struct TarReader<R> {
    inner: R,
}

impl<R: Read> TarReader<R> {
    fn new(inner: R) -> Self {
        Self { inner }
    }

    fn take_entry(&mut self, size: u64) -> io::Take<&mut R> {
        self.inner.by_ref().take(size)
    }

    fn skip_entry(&mut self, size: u64) -> Result<()> {
        let total = size + tar_padding(size);
        let skipped = io::copy(&mut self.inner.by_ref().take(total), &mut io::sink())?;
        ensure!(skipped == total, "неожиданный конец tar-потока");
        Ok(())
    }

    fn skip_padding(&mut self, size: u64) -> Result<()> {
        let pad = tar_padding(size);
        if pad > 0 {
            let mut buf = [0u8; 512];
            self.inner.read_exact(&mut buf[..pad as usize])?;
        }
        Ok(())
    }

    fn next_entry(&mut self) -> Result<Option<TarEntry>> {
        let mut long_name: Option<String> = None;
        let mut pax_path: Option<String> = None;

        loop {
            let mut hdr = [0u8; 512];
            if !read_exact_or_eof(&mut self.inner, &mut hdr)? {
                return Ok(None);
            }
            if hdr.iter().all(|&b| b == 0) {
                return Ok(None);
            }
            verify_tar_checksum(&hdr)?;

            let mode = parse_tar_octal(&hdr[100..108])? as u32;
            let size = parse_tar_size(&hdr[124..136])?;
            let kind = hdr[156];

            if kind == b'L' {
                ensure!(size <= 4096, "слишком длинное имя файла в tar");
                let mut buf = vec![0u8; size as usize];
                self.inner.read_exact(&mut buf)?;
                self.skip_padding(size)?;
                let text = std::str::from_utf8(&buf)
                    .context("некорректная UTF-8 в длинном имени tar")?
                    .trim_end_matches('\0')
                    .to_owned();
                long_name = Some(text);
                continue;
            }
            if kind == b'x' {
                ensure!(size <= 16384, "слишком большой PAX-заголовок в tar");
                let mut buf = vec![0u8; size as usize];
                self.inner.read_exact(&mut buf)?;
                self.skip_padding(size)?;
                if let Some(p) = parse_pax_path(&buf) {
                    pax_path = Some(p);
                }
                continue;
            }
            if kind == b'g' {
                ensure!(size <= 16384, "слишком большой PAX-заголовок в tar");
                self.skip_entry(size)?;
                continue;
            }

            let raw_name = cstr_field(&hdr[..100]);
            let prefix = if &hdr[257..263] == b"ustar\0" {
                cstr_field(&hdr[345..500])
            } else {
                String::new()
            };
            let name = if let Some(long) = long_name.take() {
                long
            } else if let Some(pax) = pax_path.take() {
                pax
            } else if !prefix.is_empty() {
                format!("{prefix}/{raw_name}")
            } else {
                raw_name
            };

            return Ok(Some(TarEntry {
                name,
                mode,
                size,
                kind,
            }));
        }
    }
}

fn tar_padding(size: u64) -> u64 {
    (512 - (size % 512)) % 512
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<bool> {
    let mut offset = 0;
    while offset < buf.len() {
        let n = reader.read(&mut buf[offset..])?;
        if n == 0 {
            if offset == 0 {
                return Ok(false);
            }
            bail!("усечённый заголовок архива");
        }
        offset += n;
    }
    Ok(true)
}

fn cstr_field(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn parse_tar_octal(bytes: &[u8]) -> Result<u64> {
    let s = std::str::from_utf8(bytes)
        .unwrap_or_default()
        .trim_matches(|c: char| c == '\0' || c == ' ');
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).context("некорректное восьмеричное поле tar")
}

fn parse_tar_size(bytes: &[u8]) -> Result<u64> {
    if bytes[0] & 0x80 != 0 {
        let mut val: u64 = u64::from(bytes[0] & 0x7f);
        for &b in &bytes[1..] {
            val = val.checked_shl(8).context("переполнение размера tar")? | u64::from(b);
        }
        return Ok(val);
    }
    parse_tar_octal(bytes)
}

fn verify_tar_checksum(hdr: &[u8; 512]) -> Result<()> {
    let expected = parse_tar_octal(&hdr[148..156])?;
    let mut unsigned_sum: u64 = 0;
    let mut signed_sum: i64 = 0;
    for (idx, &b) in hdr.iter().enumerate() {
        let eff = if (148..156).contains(&idx) { b' ' } else { b };
        unsigned_sum += u64::from(eff);
        signed_sum += i64::from(eff as i8);
    }
    ensure!(
        expected == unsigned_sum || (signed_sum >= 0 && expected == signed_sum as u64),
        "повреждена контрольная сумма заголовка tar"
    );
    Ok(())
}

fn parse_pax_path(buf: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(buf).ok()?;
    for line in text.lines() {
        if let Some((_, rest)) = line.split_once(' ')
            && let Some(val) = rest.strip_prefix("path=")
        {
            return Some(val.to_owned());
        }
    }
    None
}

pub(crate) fn verify_staged_binary(
    bin_path: &Path,
    expected_size: Option<u64>,
    expected_sha256: Option<&str>,
) -> Result<u16> {
    let meta = fs::symlink_metadata(bin_path)
        .context("в пакете обновления отсутствует opt/sbin/routehub")?;
    ensure!(
        meta.is_file(),
        "opt/sbin/routehub в пакете не является обычным файлом"
    );
    let size = meta.len();
    ensure!(
        (64..=MAX_BINARY_BYTES).contains(&size),
        "недопустимый размер исполняемого файла routehub ({size})"
    );
    if let Some(exp) = expected_size {
        ensure!(
            size == exp,
            "размер бинарного файла routehub ({size}) не совпадает с манифестом ({exp})"
        );
    }

    let mut file = File::open(bin_path)?;
    let mut header = [0u8; 64];
    file.read_exact(&mut header)
        .context("не удалось прочитать ELF-заголовок routehub")?;
    let e_machine = check_elf_header(&header)?;

    let mut hasher = Sha256::new();
    hasher.update(&header);
    let mut buf = [0u8; 64 << 10];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    if let Some(exp_sha) = expected_sha256 {
        let digest: [u8; 32] = hasher.finalize().into();
        verify_sha256_bytes(&digest, exp_sha)
            .context("контрольная сумма бинарного файла routehub не совпадает")?;
    }

    fs::set_permissions(bin_path, fs::Permissions::from_mode(0o755))?;
    Ok(e_machine)
}

fn check_elf_header(header: &[u8; 64]) -> Result<u16> {
    let e_type = u16::from_le_bytes([header[16], header[17]]);
    let e_machine = u16::from_le_bytes([header[18], header[19]]);
    let e_version = u32::from_le_bytes([header[20], header[21], header[22], header[23]]);
    let e_ehsize = u16::from_le_bytes([header[52], header[53]]);
    let allow_x86_64 = cfg!(target_arch = "x86_64")
        && std::env::var_os("ROUTEHUB_UPDATE_ALLOW_HOST_ELF").is_some();
    let machine_ok = e_machine == 183 || (allow_x86_64 && e_machine == 62);
    ensure!(
        &header[..7] == b"\x7fELF\x02\x01\x01"
            && matches!(e_type, 2 | 3)
            && machine_ok
            && e_version == 1
            && e_ehsize == 64,
        "бинарный файл routehub не соответствует Linux ARM64 ELF64"
    );
    Ok(e_machine)
}

fn can_execute_elf_on_host(e_machine: u16) -> bool {
    if std::env::var_os("ROUTEHUB_UPDATE_PREFLIGHT_FORCE").is_some() {
        return true;
    }
    if !cfg!(target_os = "linux") {
        return false;
    }
    (cfg!(target_arch = "aarch64") && e_machine == 183)
        || (cfg!(target_arch = "x86_64") && e_machine == 62)
}

async fn run_preflight(
    staged_bin: &Path,
    e_machine: u16,
    config_path: &Path,
    xray_path: &Path,
) -> Result<()> {
    if !can_execute_elf_on_host(e_machine) {
        return Ok(());
    }
    execute_preflight(staged_bin, config_path, xray_path).await
}

async fn execute_preflight(staged_bin: &Path, config_path: &Path, xray_path: &Path) -> Result<()> {
    let tmp_dir = std::env::temp_dir();
    let _temp_exec: Option<tempfile::TempPath>;
    let exec_path = if staged_bin.starts_with(&tmp_dir) {
        _temp_exec = None;
        staged_bin.to_path_buf()
    } else {
        let mut temp = tempfile::Builder::new()
            .prefix("routehub-preflight-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempfile_in(&tmp_dir)
            .context("не удалось создать временный файл для проверки нового бинарника")?;
        {
            let mut src =
                File::open(staged_bin).context("не удалось открыть новый бинарник для проверки")?;
            io::copy(&mut src, temp.as_file_mut())
                .context("не удалось скопировать новый бинарник во временный каталог")?;
            temp.as_file().sync_all()?;
        }
        let temp_path = temp.into_temp_path();
        fs::set_permissions(&temp_path, fs::Permissions::from_mode(0o700))?;
        let path = temp_path.to_path_buf();
        _temp_exec = Some(temp_path);
        path
    };

    let mut cmd = tokio::process::Command::new(&exec_path);
    if xray_path.exists() {
        cmd.arg("check")
            .arg("-config")
            .arg(config_path)
            .arg("-xray")
            .arg(xray_path);
    } else {
        cmd.arg("boot-enabled").arg("-config").arg(config_path);
    }
    cmd.kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let output = tokio::time::timeout(PREFLIGHT_TIMEOUT, async {
        let mut child = cmd
            .spawn()
            .context("не удалось запустить проверку нового бинарника")?;
        let mut stderr = child.stderr.take();
        let status = child.wait().await?;
        let mut err_buf = Vec::new();
        if let Some(ref mut se) = stderr {
            let _ = se.take(4096).read_to_end(&mut err_buf).await;
        }
        Ok::<_, anyhow::Error>((status, err_buf))
    })
    .await
    .map_err(|_| anyhow::anyhow!("превышено время проверки нового бинарника routehub (10с)"))??;

    if !output.0.success() {
        let detail = String::from_utf8_lossy(&output.1).trim().to_owned();
        if detail.is_empty() {
            bail!("предварительная проверка новой версии завершилась ошибкой");
        }
        bail!("предварительная проверка новой версии не пройдена: {detail}");
    }
    Ok(())
}

fn resolve_update_helper(
    action: &str,
    helper_dir: &Path,
    install_root: &Path,
    stage_or_root: &Path,
) -> Result<PathBuf> {
    if let Some(override_path) = std::env::var_os("ROUTEHUB_UPDATE_HELPER") {
        let p = PathBuf::from(override_path);
        ensure!(
            p.is_file(),
            "не найден routehub-update-helper по переопределённому пути"
        );
        return Ok(p);
    }
    let staged = stage_or_root.join("opt/lib/routehub/routehub-update-helper");
    let installed_helper = helper_dir.join("routehub-update-helper");
    let root_helper = install_root.join("lib/routehub/routehub-update-helper");
    let candidates = if action == "apply" {
        [staged, installed_helper, root_helper]
    } else {
        [installed_helper, root_helper, staged]
    };
    for candidate in candidates {
        if fs::symlink_metadata(&candidate).is_ok_and(|m| m.is_file()) {
            return Ok(candidate);
        }
    }
    bail!("не найден routehub-update-helper")
}

#[allow(clippy::too_many_arguments)]
fn spawn_detached_helper(
    helper_path: &Path,
    action: &str,
    layout: &InstallLayout,
    data_dir: &Path,
    stage_dir: Option<&Path>,
    runtime_dir: &Path,
    authority: &str,
    from_version: &str,
    to_version: &str,
    before_started_at: &str,
    operation_id: &str,
) -> Result<()> {
    let install_root = layout
        .root
        .as_ref()
        .context("отсутствует корень установки")?;
    let install_mode = match layout.mode {
        InstallMode::Entware => "entware",
        InstallMode::OfflineStorage => "offline-storage",
        InstallMode::Unsupported => bail!("неподдерживаемый режим установки"),
    };
    let live_exe = layout
        .live_exe
        .clone()
        .unwrap_or_else(|| install_root.join("sbin/routehub"));
    let service_script = layout
        .service_script
        .clone()
        .unwrap_or_else(|| install_root.join("etc/init.d/S98routehub"));

    let mut cmd = std::process::Command::new("/bin/sh");
    cmd.arg(helper_path)
        .arg(action)
        .arg("--install-root")
        .arg(install_root)
        .arg("--install-mode")
        .arg(install_mode)
        .arg("--data-dir")
        .arg(data_dir);
    if let Some(stage) = stage_dir {
        cmd.arg("--stage-dir").arg(stage);
    }
    cmd.arg("--live-exe")
        .arg(live_exe)
        .arg("--runtime-dir")
        .arg(runtime_dir)
        .arg("--service-script")
        .arg(service_script)
        .arg("--pid")
        .arg(std::process::id().to_string())
        .arg("--authority")
        .arg(authority)
        .arg("--from-version")
        .arg(from_version)
        .arg("--to-version")
        .arg(to_version)
        .arg("--before-started-at")
        .arg(before_started_at)
        .arg("--operation-id")
        .arg(operation_id)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    // SAFETY: setsid and signal(SIGHUP, SIG_IGN) are async-signal-safe before exec.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            Ok(())
        });
    }

    cmd.spawn()
        .context("не удалось запустить фоновый процесс обновления")?;
    Ok(())
}

// --- SemVer 2.0.0 comparator ---

#[derive(Clone, Debug, PartialEq, Eq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<PreId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PreId {
    Num(u64),
    Alpha(String),
}

impl Ord for PreId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Num(a), Self::Num(b)) => a.cmp(b),
            (Self::Num(_), Self::Alpha(_)) => Ordering::Less,
            (Self::Alpha(_), Self::Num(_)) => Ordering::Greater,
            (Self::Alpha(a), Self::Alpha(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_semver(raw: &str) -> Option<SemVer> {
    let trimmed = raw.trim().strip_prefix(['v', 'V']).unwrap_or(raw.trim());
    let core_and_pre = trimmed.split('+').next()?;
    let (core, pre_str) = match core_and_pre.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (core_and_pre, None),
    };
    let mut parts = core.split('.');
    let major = parse_numeric_part(parts.next()?)?;
    let minor = parse_numeric_part(parts.next()?)?;
    let patch = parse_numeric_part(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    let mut pre = Vec::new();
    if let Some(p) = pre_str {
        if p.is_empty() {
            return None;
        }
        for seg in p.split('.') {
            if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return None;
            }
            if seg.bytes().all(|b| b.is_ascii_digit()) {
                pre.push(PreId::Num(parse_numeric_part(seg)?));
            } else {
                pre.push(PreId::Alpha(seg.to_owned()));
            }
        }
    }
    Some(SemVer {
        major,
        minor,
        patch,
        pre,
    })
}

fn parse_numeric_part(part: &str) -> Option<u64> {
    if part.is_empty()
        || !part.bytes().all(|b| b.is_ascii_digit())
        || (part.len() > 1 && part.starts_with('0'))
    {
        return None;
    }
    part.parse().ok()
}

pub(crate) fn is_prerelease(raw: &str) -> bool {
    parse_semver(raw).is_some_and(|v| !v.pre.is_empty())
}

pub(crate) fn version_gt(candidate: &str, current: &str) -> bool {
    parse_semver(candidate)
        .zip(parse_semver(current))
        .is_some_and(|(a, b)| a > b)
}

fn fail(status: StatusCode, message: impl Into<String>) -> ServerError {
    ServerError {
        status,
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use serde_json::json;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    fn build_tar_bytes(entries: &[(&str, u8, u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, kind, mode, data) in entries {
            let mut hdr = [0u8; 512];
            let name_bytes = name.as_bytes();
            let len = name_bytes.len().min(100);
            hdr[..len].copy_from_slice(&name_bytes[..len]);
            let mode_str = format!("{:07o}\0", mode);
            hdr[100..108].copy_from_slice(mode_str.as_bytes());
            hdr[108..116].copy_from_slice(b"0000000\0");
            hdr[116..124].copy_from_slice(b"0000000\0");
            let size_val = if *kind == b'5' { 0 } else { data.len() };
            let size_str = format!("{:011o}\0", size_val);
            hdr[124..136].copy_from_slice(size_str.as_bytes());
            hdr[136..148].copy_from_slice(b"00000000000\0");
            hdr[148..156].copy_from_slice(b"        ");
            hdr[156] = *kind;
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let sum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
            let sum_str = format!("{:06o}\0 ", sum);
            hdr[148..156].copy_from_slice(sum_str.as_bytes());
            out.extend_from_slice(&hdr);
            if *kind != b'5' && !data.is_empty() {
                out.extend_from_slice(data);
                let pad = tar_padding(data.len() as u64) as usize;
                out.resize(out.len() + pad, 0);
            }
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn make_ipk_bytes(data_entries: &[(&str, u8, u32, &[u8])]) -> Vec<u8> {
        let data_tar = build_tar_bytes(data_entries);
        let data_gz = gzip_bytes(&data_tar);
        let outer_tar = build_tar_bytes(&[
            ("./debian-binary", b'0', 0o644, b"2.0\n"),
            ("./data.tar.gz", b'0', 0o644, &data_gz),
        ]);
        gzip_bytes(&outer_tar)
    }

    fn fixture_arm64_elf() -> Vec<u8> {
        let mut elf = vec![0u8; 128];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&183u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf
    }

    #[test]
    fn semver_ordering_handles_prereleases_and_releases() {
        let chain = [
            "0.1.0-alpha.1",
            "0.1.0-alpha.2",
            "0.1.0-alpha.10",
            "0.1.0-beta.1",
            "0.1.0-rc.1",
            "0.1.0",
            "0.1.9",
            "0.2.0",
        ];
        for pair in chain.windows(2) {
            assert!(
                version_gt(pair[1], pair[0]),
                "expected {} > {}",
                pair[1],
                pair[0]
            );
            assert!(
                !version_gt(pair[0], pair[1]),
                "expected !({} > {})",
                pair[0],
                pair[1]
            );
        }
        assert!(!version_gt("v0.1.0-alpha.2", "0.1.0-alpha.2"));
        assert!(version_gt("v0.1.0", "0.1.0-alpha.9"));
        assert!(is_prerelease("0.1.0-alpha.2"));
        assert!(!is_prerelease("0.1.0"));
        assert!(parse_semver("0.1.0-alpha.2+build.5").is_some());
        assert!(parse_semver("01.0.0").is_none());
    }

    #[test]
    fn sha256_verification_passes_on_match_and_rejects_mismatch() {
        let payload = b"routehub-test-binary";
        let digest: [u8; 32] = Sha256::digest(payload).into();
        let hex_digest = hex::encode(digest);
        assert!(verify_sha256_bytes(&digest, &hex_digest).is_ok());

        let mut bad_hex = hex_digest.clone();
        bad_hex.replace_range(
            0..2,
            if bad_hex.starts_with("00") {
                "ff"
            } else {
                "00"
            },
        );
        assert!(verify_sha256_bytes(&digest, &bad_hex).is_err());
        assert!(verify_sha256_bytes(&digest, "not-hex").is_err());
    }

    #[test]
    fn url_allowlist_rejects_ssrf_http_and_credentials() {
        assert!(
            validate_download_url(
                "https://github.com/MuKeLaNGlo/keenetic-routehub/releases/download/v0.1.0-alpha.2/routehub-0.1.0-alpha.2-aarch64-3.10.ipk"
            )
            .is_ok()
        );
        assert!(
            validate_download_url(
                "https://objects.githubusercontent.com/github-production-release-asset/123"
            )
            .is_ok()
        );
        assert!(
            validate_download_url("https://release-assets.githubusercontent.com/asset/123").is_ok()
        );

        assert!(
            validate_download_url(
                "http://github.com/MuKeLaNGlo/keenetic-routehub/releases/download/v1/a.ipk"
            )
            .is_err()
        );
        assert!(validate_download_url("https://evil.example.com/a.ipk").is_err());
        assert!(validate_download_url("https://127.0.0.1/a.ipk").is_err());
        assert!(validate_download_url("https://user:pass@github.com/MuKeLaNGlo/keenetic-routehub/releases/download/v1/a.ipk").is_err());
        assert!(
            validate_download_url("https://github.com/MuKeLaNGlo/keenetic-routehub/raw/main/a.ipk")
                .is_err()
        );
        assert!(
            validate_download_url(
                "https://github.com:8443/MuKeLaNGlo/keenetic-routehub/releases/download/v1/a.ipk"
            )
            .is_err()
        );
        assert!(
            validate_download_url(
                "https://objects.githubusercontent.com:8443/github-production-release-asset/123"
            )
            .is_err()
        );
        assert!(
            validate_download_url("https://github.com/attacker/evil/releases/download/v1/a.ipk")
                .is_err()
        );
        assert!(
            validate_download_url(
                "https://github.com/MuKeLaNGlo/keenetic-routehub/releases/download/../../../attacker/evil/releases/download/v1/a.ipk"
            )
            .is_err()
        );
        assert!(
            validate_download_url(
                "https://api.github.com/repos/MuKeLaNGlo/keenetic-routehub/releases/assets/123"
            )
            .is_err()
        );
        assert!(
            validate_download_url_with_override(
                "https://api.github.com/repos/MuKeLaNGlo/keenetic-routehub/releases?per_page=10",
                None,
                DEFAULT_REPO,
                UrlScope::ReleaseMetadata,
            )
            .is_ok()
        );
        assert!(
            validate_download_url_with_override(
                "https://api.github.com/users/other/repos",
                None,
                DEFAULT_REPO,
                UrlScope::ReleaseMetadata,
            )
            .is_err()
        );
    }

    #[test]
    fn ipk_unpack_extracts_safe_files_skips_user_config_and_rejects_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let ipk = dir.path().join("pkg.ipk");
        let rootfs = dir.path().join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();

        let elf = fixture_arm64_elf();
        let elf_sha = hex::encode(Sha256::digest(&elf));
        let bytes = make_ipk_bytes(&[
            ("./opt", b'5', 0o755, b""),
            ("./opt/sbin", b'5', 0o755, b""),
            ("./opt/sbin/routehub", b'0', 0o755, &elf),
            (
                "./opt/etc/routehub/config.json",
                b'0',
                0o600,
                b"{\"user\":\"dont-touch\"}",
            ),
            (
                "./opt/etc/routehub/zapret-strategies/youtube-v1.args",
                b'0',
                0o600,
                b"--filter-tcp=443\n",
            ),
        ]);
        fs::write(&ipk, bytes).unwrap();
        unpack_ipk_safely(&ipk, &rootfs).unwrap();

        let extracted_bin = rootfs.join("opt/sbin/routehub");
        assert!(extracted_bin.is_file());
        assert!(!rootfs.join("opt/etc/routehub/config.json").exists());
        assert!(
            rootfs
                .join("opt/etc/routehub/zapret-strategies/youtube-v1.args")
                .is_file()
        );
        assert_eq!(
            verify_staged_binary(&extracted_bin, Some(elf.len() as u64), Some(&elf_sha)).unwrap(),
            183
        );

        // Path traversal must fail.
        let bad_dir = tempfile::tempdir().unwrap();
        let bad_ipk = bad_dir.path().join("evil.ipk");
        let bad_rootfs = bad_dir.path().join("rootfs");
        fs::create_dir_all(&bad_rootfs).unwrap();
        fs::write(
            &bad_ipk,
            make_ipk_bytes(&[("./opt/../../etc/passwd", b'0', 0o644, b"pwned")]),
        )
        .unwrap();
        assert!(unpack_ipk_safely(&bad_ipk, &bad_rootfs).is_err());

        // Symlinks must fail.
        let sym_ipk = bad_dir.path().join("sym.ipk");
        fs::write(
            &sym_ipk,
            make_ipk_bytes(&[("./opt/sbin/link", b'2', 0o777, b"/etc/passwd")]),
        )
        .unwrap();
        assert!(unpack_ipk_safely(&sym_ipk, &bad_rootfs).is_err());
    }

    #[tokio::test]
    async fn github_releases_check_uses_manifest_and_respects_channel() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let base_clone = base.clone();

        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");

                let body = if path.starts_with("/repos/") {
                    json!([
                        {
                            "tag_name": "v0.2.0-rc.1",
                            "draft": false,
                            "prerelease": true,
                            "published_at": "2026-12-14T12:00:00Z",
                            "body": "Pre-release notes",
                            "assets": [
                                {
                                    "name": "release-manifest.json",
                                    "browser_download_url": format!("{base_clone}/dl/v0.2.0-rc.1/release-manifest.json"),
                                    "size": 512
                                }
                            ]
                        },
                        {
                            "tag_name": "v0.1.5",
                            "draft": false,
                            "prerelease": false,
                            "published_at": "2026-12-13T12:00:00Z",
                            "body": "Stable notes",
                            "assets": [
                                {
                                    "name": "release-manifest.json",
                                    "browser_download_url": format!("{base_clone}/dl/v0.1.5/release-manifest.json"),
                                    "size": 512
                                }
                            ]
                        }
                    ])
                    .to_string()
                } else if path == "/dl/v0.2.0-rc.1/release-manifest.json" {
                    json!({
                        "schemaVersion": 1,
                        "version": "0.2.0-rc.1",
                        "tag": "v0.2.0-rc.1",
                        "channel": "prerelease",
                        "publishedAt": "2026-12-14T12:00:00Z",
                        "notes": "RC build",
                        "artifacts": [{
                            "arch": ARCH,
                            "filename": "routehub-0.2.0-rc.1-aarch64-3.10.ipk",
                            "url": format!("{base_clone}/dl/v0.2.0-rc.1/routehub-0.2.0-rc.1-aarch64-3.10.ipk"),
                            "sha256": "ab".repeat(32),
                            "size": 1024,
                            "binarySha256": "cd".repeat(32),
                            "binarySize": 2048
                        }]
                    })
                    .to_string()
                } else {
                    json!({
                        "schemaVersion": 1,
                        "version": "0.1.5",
                        "tag": "v0.1.5",
                        "channel": "stable",
                        "publishedAt": "2026-12-13T12:00:00Z",
                        "notes": "Stable build",
                        "artifacts": [{
                            "arch": ARCH,
                            "filename": "routehub-0.1.5-aarch64-3.10.ipk",
                            "url": format!("{base_clone}/dl/v0.1.5/routehub-0.1.5-aarch64-3.10.ipk"),
                            "sha256": "11".repeat(32),
                            "size": 1024,
                            "binarySha256": "22".repeat(32),
                            "binarySize": 2048
                        }]
                    })
                    .to_string()
                };

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let cfg = CheckConfig {
            api_base: Url::parse(&base).unwrap(),
            repo: DEFAULT_REPO.to_owned(),
            has_custom_base: true,
        };

        let pre = check_releases_with_config(&cfg, "0.1.0-alpha.2", Channel::Prerelease, None)
            .await
            .unwrap()
            .expect("prerelease candidate");
        assert_eq!(pre.version, "0.2.0-rc.1");
        assert_eq!(pre.channel, Channel::Prerelease);

        let stable = check_releases_with_config(&cfg, "0.1.0-alpha.2", Channel::Stable, None)
            .await
            .unwrap()
            .expect("stable candidate");
        assert_eq!(stable.version, "0.1.5");
        assert_eq!(stable.channel, Channel::Stable);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn helper_script_syntax_and_simulated_rollback_flow() {
        let helper = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../module/packaging/routehub-update-helper");
        assert!(helper.is_file(), "missing helper at {}", helper.display());

        let syntax = std::process::Command::new("sh")
            .arg("-n")
            .arg(&helper)
            .status()
            .unwrap();
        assert!(syntax.success(), "sh -n failed on routehub-update-helper");

        let temp = tempfile::tempdir().unwrap();
        let install_root = temp.path().join("opt");
        let data_dir = install_root.join("etc/routehub");
        let stage_dir = temp.path().join("routehub-update-stage");
        let lock_dir = temp.path().join("update.lock");
        let active_ver_file = temp.path().join("active_version");
        let service_script = install_root.join("etc/init.d/S98routehub");

        fs::create_dir_all(install_root.join("sbin")).unwrap();
        fs::create_dir_all(install_root.join("lib/routehub")).unwrap();
        fs::create_dir_all(install_root.join("etc/init.d")).unwrap();
        fs::create_dir_all(data_dir.join("zapret-strategies")).unwrap();
        fs::create_dir_all(stage_dir.join("rootfs/opt/sbin")).unwrap();
        fs::create_dir_all(stage_dir.join("rootfs/opt/etc/routehub/zapret-strategies")).unwrap();

        fs::write(install_root.join("sbin/routehub"), b"old-bin-v1").unwrap();
        fs::set_permissions(
            install_root.join("sbin/routehub"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::write(data_dir.join("config.json"), b"{\"keep\":true}").unwrap();
        fs::write(data_dir.join("zapret-strategies/youtube.args"), b"old-args").unwrap();
        fs::write(stage_dir.join("rootfs/opt/sbin/routehub"), b"bad-bin-v2").unwrap();
        fs::set_permissions(
            stage_dir.join("rootfs/opt/sbin/routehub"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::write(
            stage_dir.join("rootfs/opt/etc/routehub/config.json"),
            b"{\"overwritten\":true}",
        )
        .unwrap();
        fs::write(
            stage_dir.join("rootfs/opt/etc/routehub/zapret-strategies/youtube.args"),
            b"new-args",
        )
        .unwrap();
        fs::write(&active_ver_file, b"0.1.0-alpha.1").unwrap();

        // Mock service script: stop refuses (simulating hung daemon), start-once writes restored version.
        let mock_service = format!(
            "#!/bin/sh\ncase \"$1\" in\n  stop) exit 1 ;;\n  start-once)\n    if grep -q old-bin-v1 '{}'; then\n      printf '0.1.0-alpha.1' > '{}'\n    fi\n    exit 0\n    ;;\nesac\nexit 0\n",
            install_root.join("sbin/routehub").display(),
            active_ver_file.display()
        );
        fs::write(&service_script, mock_service).unwrap();
        fs::set_permissions(&service_script, fs::Permissions::from_mode(0o755)).unwrap();

        // Spawn a child that ignores SIGTERM (simulates hung daemon after execve()).
        let mut hung_daemon = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("trap '' TERM; while :; do sleep 1; done")
            .spawn()
            .unwrap();
        let hung_pid = hung_daemon.id();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ver_clone = active_ver_file.clone();
        let status_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let ver = fs::read_to_string(&ver_clone).unwrap_or_default();
                let body = format!(
                    "{{\"version\":\"{}\",\"startedAt\":\"2026-12-13T12:00:01Z\"}}",
                    ver.trim()
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        // Simulated apply where new version still reports old version and daemon ignores SIGTERM -> auto-rollback SIGKILLs hung daemon.
        let output = tokio::process::Command::new("/bin/sh")
            .arg(&helper)
            .arg("apply")
            .arg("--install-root")
            .arg(&install_root)
            .arg("--install-mode")
            .arg("entware")
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--stage-dir")
            .arg(&stage_dir)
            .arg("--live-exe")
            .arg(install_root.join("sbin/routehub"))
            .arg("--runtime-dir")
            .arg(temp.path())
            .arg("--service-script")
            .arg(&service_script)
            .arg("--pid")
            .arg(hung_pid.to_string())
            .arg("--authority")
            .arg(addr.to_string())
            .arg("--from-version")
            .arg("0.1.0-alpha.1")
            .arg("--to-version")
            .arg("0.1.0-alpha.2")
            .arg("--before-started-at")
            .arg("2026-12-13T12:00:00Z")
            .arg("--operation-id")
            .arg("upd-test1")
            .env("ROUTEHUB_UPDATE_LOCK", &lock_dir)
            .env("ROUTEHUB_UPDATE_GRACE_SLEEP", "0")
            .env("ROUTEHUB_UPDATE_POLL_TIMEOUT", "1")
            .env("ROUTEHUB_UPDATE_SOAK_SLEEP", "0")
            .env("ROUTEHUB_UPDATE_ROLLBACK_TIMEOUT", "8")
            .output()
            .await
            .unwrap();

        status_task.abort();
        let hung_status = hung_daemon.wait().unwrap();
        assert!(
            !hung_status.success(),
            "hung daemon should have been killed by SIGKILL"
        );

        assert_eq!(
            output.status.code(),
            Some(1),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!lock_dir.exists(), "lock_dir should be cleaned up on exit");
        // User config preserved, old binary and old zapret strategy restored!
        assert_eq!(
            fs::read(data_dir.join("config.json")).unwrap(),
            b"{\"keep\":true}"
        );
        assert_eq!(
            fs::read(install_root.join("sbin/routehub")).unwrap(),
            b"old-bin-v1"
        );
        assert_eq!(
            fs::read(data_dir.join("zapret-strategies/youtube.args")).unwrap(),
            b"old-args"
        );

        let state: SystemUpdateStatus =
            serde_json::from_slice(&fs::read(data_dir.join(STATE_FILE)).unwrap()).unwrap();
        assert_eq!(state.state, UpdateState::RolledBack);
        assert_eq!(state.current_version, "0.1.0-alpha.1");
        assert_eq!(state.history[0].result, HistoryResult::RolledBack);
    }

    #[tokio::test]
    async fn helper_script_apply_success_and_manual_rollback_under_offline_storage() {
        let helper = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../module/packaging/routehub-update-helper");
        let temp = tempfile::tempdir().unwrap();
        let install_root = temp.path().join("storage/routehub/opt");
        let data_dir = install_root.join("etc/routehub");
        let stage_dir = temp.path().join("routehub-update-stage");
        let live_dir = temp.path().join("live");
        let live_exe = live_dir.join("routehub");
        let lock_dir = temp.path().join("update-ok.lock");
        let active_ver_file = temp.path().join("active_version");
        let service_script = temp.path().join("service.sh");

        fs::create_dir_all(install_root.join("sbin")).unwrap();
        fs::create_dir_all(install_root.join("lib/routehub")).unwrap();
        fs::create_dir_all(data_dir.join("zapret-strategies")).unwrap();
        fs::create_dir_all(live_dir.join("helpers")).unwrap();
        fs::create_dir_all(stage_dir.join("rootfs/opt/sbin")).unwrap();
        fs::create_dir_all(stage_dir.join("rootfs/opt/lib/routehub")).unwrap();

        fs::write(install_root.join("sbin/routehub"), b"bin-v1").unwrap();
        fs::set_permissions(
            install_root.join("sbin/routehub"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::write(&live_exe, b"bin-v1").unwrap();
        fs::write(data_dir.join("config.json"), b"{\"keep\":\"user\"}").unwrap();
        fs::write(stage_dir.join("rootfs/opt/sbin/routehub"), b"bin-v2").unwrap();
        fs::set_permissions(
            stage_dir.join("rootfs/opt/sbin/routehub"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::write(
            stage_dir.join("rootfs/opt/lib/routehub/routehub-dns"),
            b"dns-v2",
        )
        .unwrap();
        fs::set_permissions(
            stage_dir.join("rootfs/opt/lib/routehub/routehub-dns"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::write(&active_ver_file, b"0.1.0-alpha.1").unwrap();
        let mock_service = format!(
            "#!/bin/sh\ncase \"$1\" in\n  stop) exit 0 ;;\n  start)\n    if grep -q bin-v2 '{}'; then\n      printf '0.1.0-alpha.2' > '{}'\n    elif grep -q bin-v1 '{}'; then\n      printf '0.1.0-alpha.1' > '{}'\n    fi\n    exit 0\n    ;;\nesac\nexit 0\n",
            install_root.join("sbin/routehub").display(),
            active_ver_file.display(),
            install_root.join("sbin/routehub").display(),
            active_ver_file.display(),
        );
        fs::write(&service_script, mock_service).unwrap();
        fs::set_permissions(&service_script, fs::Permissions::from_mode(0o755)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ver_clone = active_ver_file.clone();
        let status_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let ver = fs::read_to_string(&ver_clone).unwrap_or_default();
                let started = if ver.trim() == "0.1.0-alpha.2" {
                    "2026-12-13T12:00:05Z"
                } else {
                    "2026-12-13T12:00:00Z"
                };
                let body = format!(
                    "{{\"version\":\"{}\",\"startedAt\":\"{}\"}}",
                    ver.trim(),
                    started
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let apply_out = tokio::process::Command::new("/bin/sh")
            .arg(&helper)
            .arg("apply")
            .arg("--install-root")
            .arg(&install_root)
            .arg("--install-mode")
            .arg("offline-storage")
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--stage-dir")
            .arg(&stage_dir)
            .arg("--live-exe")
            .arg(&live_exe)
            .arg("--runtime-dir")
            .arg(temp.path())
            .arg("--service-script")
            .arg(&service_script)
            .arg("--pid")
            .arg("99999999")
            .arg("--authority")
            .arg(addr.to_string())
            .arg("--from-version")
            .arg("0.1.0-alpha.1")
            .arg("--to-version")
            .arg("0.1.0-alpha.2")
            .arg("--before-started-at")
            .arg("2026-12-13T12:00:00Z")
            .arg("--operation-id")
            .arg("upd-ok1")
            .env("ROUTEHUB_UPDATE_LOCK", &lock_dir)
            .env("ROUTEHUB_LIVE_DIR", &live_dir)
            .env("ROUTEHUB_UPDATE_GRACE_SLEEP", "0")
            .env("ROUTEHUB_UPDATE_POLL_TIMEOUT", "10")
            .env("ROUTEHUB_UPDATE_SOAK_SLEEP", "0")
            .output()
            .await
            .unwrap();
        assert!(
            apply_out.status.success(),
            "apply failed: {}",
            String::from_utf8_lossy(&apply_out.stderr)
        );
        assert_eq!(
            fs::read(install_root.join("sbin/routehub")).unwrap(),
            b"bin-v2"
        );
        assert_eq!(fs::read(&live_exe).unwrap(), b"bin-v2");
        assert_eq!(
            fs::read(live_dir.join("helpers/routehub-dns")).unwrap(),
            b"dns-v2"
        );
        assert_eq!(
            fs::read(data_dir.join("config.json")).unwrap(),
            b"{\"keep\":\"user\"}"
        );
        assert!(!stage_dir.exists());

        let state_after_apply: SystemUpdateStatus =
            serde_json::from_slice(&fs::read(data_dir.join(STATE_FILE)).unwrap()).unwrap();
        assert_eq!(state_after_apply.state, UpdateState::Succeeded);
        assert_eq!(state_after_apply.current_version, "0.1.0-alpha.2");
        assert!(state_after_apply.rollback.available);
        assert_eq!(
            state_after_apply.rollback.version.as_deref(),
            Some("0.1.0-alpha.1")
        );

        let rb_out = tokio::process::Command::new("/bin/sh")
            .arg(&helper)
            .arg("rollback")
            .arg("--install-root")
            .arg(&install_root)
            .arg("--install-mode")
            .arg("offline-storage")
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--live-exe")
            .arg(&live_exe)
            .arg("--runtime-dir")
            .arg(temp.path())
            .arg("--service-script")
            .arg(&service_script)
            .arg("--pid")
            .arg("99999999")
            .arg("--authority")
            .arg(addr.to_string())
            .arg("--from-version")
            .arg("0.1.0-alpha.2")
            .arg("--to-version")
            .arg("0.1.0-alpha.1")
            .arg("--before-started-at")
            .arg("2026-12-13T12:00:05Z")
            .arg("--operation-id")
            .arg("upd-rb1")
            .env("ROUTEHUB_UPDATE_LOCK", &lock_dir)
            .env("ROUTEHUB_LIVE_DIR", &live_dir)
            .env("ROUTEHUB_UPDATE_GRACE_SLEEP", "0")
            .env("ROUTEHUB_UPDATE_POLL_TIMEOUT", "10")
            .env("ROUTEHUB_UPDATE_SOAK_SLEEP", "0")
            .output()
            .await
            .unwrap();
        status_task.abort();

        assert!(
            rb_out.status.success(),
            "rollback failed: {}",
            String::from_utf8_lossy(&rb_out.stderr)
        );
        assert_eq!(
            fs::read(install_root.join("sbin/routehub")).unwrap(),
            b"bin-v1"
        );
        assert_eq!(fs::read(&live_exe).unwrap(), b"bin-v1");

        let state_after_rb: SystemUpdateStatus =
            serde_json::from_slice(&fs::read(data_dir.join(STATE_FILE)).unwrap()).unwrap();
        assert_eq!(state_after_rb.state, UpdateState::Succeeded);
        assert_eq!(state_after_rb.current_version, "0.1.0-alpha.1");
        assert!(!state_after_rb.rollback.available);
        assert_eq!(state_after_rb.history.len(), 2);
        assert_eq!(state_after_rb.history[0].action, OperationAction::Rollback);
        assert_eq!(state_after_rb.history[0].result, HistoryResult::Ok);
        assert_eq!(state_after_rb.history[1].action, OperationAction::Apply);
        assert_eq!(state_after_rb.history[1].result, HistoryResult::Ok);
    }

    #[tokio::test]
    async fn min_upgrade_from_offers_intermediate_release_and_skips_older_manifests() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let base_clone = base.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");

                let (status, body) = if path.starts_with("/repos/") {
                    (
                        "200 OK",
                        json!([
                            {
                                "tag_name": "v0.3.0",
                                "draft": false,
                                "prerelease": false,
                                "published_at": "2026-12-15T12:00:00Z",
                                "assets": [{
                                    "name": "release-manifest.json",
                                    "browser_download_url": format!("{base_clone}/dl/v0.3.0/release-manifest.json"),
                                    "size": 512
                                }]
                            },
                            {
                                "tag_name": "v0.2.0",
                                "draft": false,
                                "prerelease": false,
                                "published_at": "2026-12-14T12:00:00Z",
                                "assets": [{
                                    "name": "release-manifest.json",
                                    "browser_download_url": format!("{base_clone}/dl/v0.2.0/release-manifest.json"),
                                    "size": 512
                                }]
                            },
                            {
                                "tag_name": "v0.1.0-alpha.1",
                                "draft": false,
                                "prerelease": true,
                                "published_at": "2026-12-12T12:00:00Z",
                                "assets": [{
                                    "name": "release-manifest.json",
                                    "browser_download_url": format!("{base_clone}/dl/v0.1.0-alpha.1/release-manifest.json"),
                                    "size": 512
                                }]
                            }
                        ])
                        .to_string(),
                    )
                } else if path == "/dl/v0.3.0/release-manifest.json" {
                    (
                        "200 OK",
                        json!({
                            "schemaVersion": 1,
                            "version": "0.3.0",
                            "tag": "v0.3.0",
                            "channel": "stable",
                            "publishedAt": "2026-12-15T12:00:00Z",
                            "minUpgradeFrom": "0.2.0",
                            "artifacts": [{
                                "arch": ARCH,
                                "filename": "routehub-0.3.0-aarch64-3.10.ipk",
                                "url": format!("{base_clone}/dl/v0.3.0/routehub-0.3.0-aarch64-3.10.ipk"),
                                "sha256": "aa".repeat(32),
                                "size": 1024
                            }]
                        })
                        .to_string(),
                    )
                } else if path == "/dl/v0.2.0/release-manifest.json" {
                    (
                        "200 OK",
                        json!({
                            "schemaVersion": 1,
                            "version": "0.2.0",
                            "tag": "v0.2.0",
                            "channel": "stable",
                            "publishedAt": "2026-12-14T12:00:00Z",
                            "minUpgradeFrom": "0.1.0-alpha.1",
                            "artifacts": [{
                                "arch": ARCH,
                                "filename": "routehub-0.2.0-aarch64-3.10.ipk",
                                "url": format!("{base_clone}/dl/v0.2.0/routehub-0.2.0-aarch64-3.10.ipk"),
                                "sha256": "bb".repeat(32),
                                "size": 1024
                            }]
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", "{}".to_owned())
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let cfg = CheckConfig {
            api_base: Url::parse(&base).unwrap(),
            repo: DEFAULT_REPO.to_owned(),
            has_custom_base: true,
        };

        let step1 = check_releases_with_config(&cfg, "0.1.0-alpha.1", Channel::Stable, None)
            .await
            .unwrap()
            .expect("intermediate release 0.2.0");
        assert_eq!(step1.version, "0.2.0");

        let blocked = check_releases_with_config(&cfg, "0.0.9", Channel::Stable, None)
            .await
            .unwrap_err();
        assert!(blocked.to_string().contains("0.2.0"));

        let up_to_date = check_releases_with_config(&cfg, "0.3.0", Channel::Stable, None)
            .await
            .unwrap();
        assert!(up_to_date.is_none());

        server.abort();
    }

    #[test]
    fn space_budget_uses_uncompressed_binary_size_and_hardlink_mode() {
        let with_bin = AvailableUpdate {
            version: "0.2.0".into(),
            tag: "v0.2.0".into(),
            channel: Channel::Stable,
            published_at: String::new(),
            notes: String::new(),
            filename: "pkg.ipk".into(),
            url: "https://github.com/a/b/releases/download/v0.2.0/pkg.ipk".into(),
            sha256: "00".repeat(32),
            size: 3 << 20,
            binary_sha256: None,
            binary_size: Some(9 << 20),
            staged: false,
        };
        let (inst_hl, stage_hl) = required_space_bytes(&with_bin, true);
        assert_eq!(inst_hl, (9 << 20) + (4 << 20));
        assert_eq!(stage_hl, (3 << 20) + (9 << 20) + (4 << 20));

        let (inst_copy, stage_copy) = required_space_bytes(&with_bin, false);
        assert_eq!(inst_copy, (18 << 20) + (4 << 20));
        assert_eq!(stage_copy, (3 << 20) + (9 << 20) + (4 << 20));

        let mut without_bin = with_bin.clone();
        without_bin.binary_size = None;
        let (inst_est, stage_est) = required_space_bytes(&without_bin, true);
        assert_eq!(inst_est, (9 << 20) + (4 << 20));
        assert_eq!(stage_est, (3 << 20) + (9 << 20) + (4 << 20));
    }

    #[test]
    fn resolve_update_helper_prefers_staged_for_apply_and_installed_for_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let helper_dir = dir.path().join("helpers");
        let install_root = dir.path().join("opt");
        let stage_root = dir.path().join("stage/rootfs");
        fs::create_dir_all(&helper_dir).unwrap();
        fs::create_dir_all(install_root.join("lib/routehub")).unwrap();
        fs::create_dir_all(stage_root.join("opt/lib/routehub")).unwrap();

        let installed = helper_dir.join("routehub-update-helper");
        let staged = stage_root.join("opt/lib/routehub/routehub-update-helper");
        fs::write(&installed, b"#!/bin/sh\n# old\n").unwrap();
        fs::write(&staged, b"#!/bin/sh\n# new\n").unwrap();

        assert_eq!(
            resolve_update_helper("apply", &helper_dir, &install_root, &stage_root).unwrap(),
            staged
        );
        assert_eq!(
            resolve_update_helper("rollback", &helper_dir, &install_root, &stage_root).unwrap(),
            installed
        );
    }

    #[tokio::test]
    async fn helper_hardlinks_backup_and_replaces_superseded_n_minus_2() {
        use std::os::unix::fs::MetadataExt;

        let helper = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../module/packaging/routehub-update-helper");
        let temp = tempfile::tempdir().unwrap();
        let install_root = temp.path().join("opt");
        let data_dir = install_root.join("etc/routehub");
        let stage_dir = temp.path().join("stage");
        let lock_dir = temp.path().join("hl.lock");
        let service_script = install_root.join("etc/init.d/S98routehub");

        fs::create_dir_all(install_root.join("sbin")).unwrap();
        fs::create_dir_all(install_root.join("etc/init.d")).unwrap();
        fs::create_dir_all(install_root.join(".rollback-prev/sbin")).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(stage_dir.join("rootfs/opt/sbin")).unwrap();

        // Superseded N-2 backup present before apply
        fs::write(
            install_root.join(".rollback-prev/sbin/routehub"),
            b"n-2-old",
        )
        .unwrap();
        fs::write(
            install_root.join(".rollback-prev/manifest.json"),
            b"{\"version\":\"0.0.1\"}\n",
        )
        .unwrap();

        let live_bin = install_root.join("sbin/routehub");
        fs::write(&live_bin, b"n-1-current").unwrap();
        fs::set_permissions(&live_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let n_minus_1_ino = fs::symlink_metadata(&live_bin).unwrap().ino();

        let staged_bin = stage_dir.join("rootfs/opt/sbin/routehub");
        fs::write(&staged_bin, b"n-new-release").unwrap();
        fs::set_permissions(&staged_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let active_ver = temp.path().join("ver");
        fs::write(&active_ver, b"0.1.0-alpha.4").unwrap();
        let mock_service = format!(
            "#!/bin/sh\ncase \"$1\" in\n  stop) exit 0 ;;\n  start-once) printf '0.1.0-alpha.5' > '{}'; exit 0 ;;\nesac\n",
            active_ver.display()
        );
        fs::write(&service_script, mock_service).unwrap();
        fs::set_permissions(&service_script, fs::Permissions::from_mode(0o755)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ver_clone = active_ver.clone();
        let status_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let v = fs::read_to_string(&ver_clone).unwrap_or_default();
                let body = format!(
                    "{{\"version\":\"{}\",\"startedAt\":\"2026-12-23T00:00:01Z\"}}",
                    v.trim()
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let out = tokio::process::Command::new("/bin/sh")
            .arg(&helper)
            .arg("apply")
            .arg("--install-root")
            .arg(&install_root)
            .arg("--install-mode")
            .arg("entware")
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--stage-dir")
            .arg(&stage_dir)
            .arg("--live-exe")
            .arg(&live_bin)
            .arg("--runtime-dir")
            .arg(temp.path())
            .arg("--service-script")
            .arg(&service_script)
            .arg("--pid")
            .arg("999999")
            .arg("--authority")
            .arg(addr.to_string())
            .arg("--from-version")
            .arg("0.1.0-alpha.4")
            .arg("--to-version")
            .arg("0.1.0-alpha.5")
            .arg("--before-started-at")
            .arg("2026-12-23T00:00:00Z")
            .arg("--operation-id")
            .arg("upd-hl")
            .env("ROUTEHUB_UPDATE_LOCK", &lock_dir)
            .env("ROUTEHUB_UPDATE_GRACE_SLEEP", "0")
            .env("ROUTEHUB_UPDATE_POLL_TIMEOUT", "10")
            .env("ROUTEHUB_UPDATE_SOAK_SLEEP", "0")
            .output()
            .await
            .unwrap();
        status_srv.abort();
        assert!(
            out.status.success(),
            "helper failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        // Backup must contain the exact hard-linked N-1 inode (0 extra bytes during backup)
        let backup_bin = install_root.join(".rollback-prev/sbin/routehub");
        assert_eq!(fs::read(&backup_bin).unwrap(), b"n-1-current");
        assert_eq!(
            fs::symlink_metadata(&backup_bin).unwrap().ino(),
            n_minus_1_ino
        );
        // Live binary must now be the new N release on a different inode
        assert_eq!(fs::read(&live_bin).unwrap(), b"n-new-release");
        assert_ne!(
            fs::symlink_metadata(&live_bin).unwrap().ino(),
            n_minus_1_ino
        );
    }

    #[test]
    fn stage_root_uses_temp_dir_and_stale_lock_with_dead_pid_is_cleared() {
        let stage = stage_root();
        assert!(stage.starts_with(std::env::temp_dir()));

        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("routehub-test.lock");
        fs::create_dir(&lock).unwrap();

        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 0")
            .spawn()
            .unwrap();
        let dead_pid = child.id();
        let _ = child.wait();

        fs::write(lock.join("pid"), format!("{dead_pid}\n")).unwrap();
        assert!(
            !helper_lock_active_at(&lock),
            "dead PID lock should be treated as stale"
        );
        assert!(!lock.exists(), "stale lock should be removed");

        fs::create_dir(&lock).unwrap();
        fs::write(lock.join("pid"), format!("{}\n", std::process::id())).unwrap();
        assert!(
            helper_lock_active_at(&lock),
            "live PID lock should be active"
        );

        // In-flight handoff window keeps updater busy even after op_lock is released
        // and before the detached helper creates $LOCK_DIR.
        let state = UpdaterState::default();
        assert!(!state.is_in_flight());
        state.mark_in_flight(Duration::from_secs(60));
        assert!(state.is_in_flight());
        assert!(state.is_busy());
    }

    #[tokio::test]
    async fn stable_v0_1_0_upgrade_is_detected_on_both_prerelease_and_stable_channels() {
        assert!(version_gt("0.1.0", "0.1.0-alpha.14"));
        assert!(!version_gt("0.1.0-alpha.14", "0.1.0"));
        assert!(!is_prerelease("0.1.0"));
        assert!(is_prerelease("0.1.0-alpha.14"));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let base_clone = base.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = if path.contains("/releases") {
                    json!([
                        {
                            "tag_name": "v0.1.0",
                            "draft": false,
                            "prerelease": false,
                            "published_at": "2026-12-24T12:00:00Z",
                            "assets": [{
                                "name": "release-manifest.json",
                                "browser_download_url": format!("{base_clone}/v0.1.0/release-manifest.json"),
                                "size": 512
                            }]
                        },
                        {
                            "tag_name": "v0.1.0-alpha.14",
                            "draft": false,
                            "prerelease": true,
                            "published_at": "2026-12-24T11:00:00Z",
                            "assets": [{
                                "name": "release-manifest.json",
                                "browser_download_url": format!("{base_clone}/v0.1.0-alpha.14/release-manifest.json"),
                                "size": 512
                            }]
                        }
                    ])
                    .to_string()
                } else {
                    json!({
                        "schemaVersion": 1,
                        "version": "0.1.0",
                        "tag": "v0.1.0",
                        "channel": "stable",
                        "publishedAt": "2026-12-24T12:00:00Z",
                        "minUpgradeFrom": "0.1.0-alpha.1",
                        "notes": "Stable v0.1.0",
                        "artifacts": [{
                            "arch": "aarch64-3.10",
                            "filename": "routehub-0.1.0-aarch64-3.10.ipk",
                            "url": format!("{base_clone}/v0.1.0/routehub-0.1.0-aarch64-3.10.ipk"),
                            "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                            "size": 1024
                        }]
                    })
                    .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let cfg = CheckConfig {
            api_base: Url::parse(&base).unwrap(),
            repo: DEFAULT_REPO.to_owned(),
            has_custom_base: true,
        };

        let on_prerelease =
            check_releases_with_config(&cfg, "0.1.0-alpha.14", Channel::Prerelease, None)
                .await
                .unwrap()
                .expect("prerelease channel must see stable v0.1.0");
        assert_eq!(on_prerelease.version, "0.1.0");
        assert_eq!(on_prerelease.channel, Channel::Stable);

        let on_stable = check_releases_with_config(&cfg, "0.1.0-alpha.14", Channel::Stable, None)
            .await
            .unwrap()
            .expect("stable channel must see stable v0.1.0");
        assert_eq!(on_stable.version, "0.1.0");
        assert_eq!(on_stable.channel, Channel::Stable);

        let already_on_v010 = check_releases_with_config(&cfg, "0.1.0", Channel::Stable, None)
            .await
            .unwrap();
        assert!(already_on_v010.is_none());

        server.abort();
    }

    #[tokio::test]
    async fn offline_storage_service_sh_stages_lua_gz_and_helper_refreshes_legacy_service_sh() {
        let helper = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../module/packaging/routehub-update-helper");
        let service_template = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../module/packaging/service-internal.sh");
        assert!(service_template.is_file(), "service-internal.sh must exist");

        let temp = tempfile::tempdir().unwrap();
        let storage_dir = temp.path().join("storage/routehub");
        let install_root = storage_dir.join("opt");
        let data_dir = install_root.join("etc/routehub");
        let stage_dir = temp.path().join("routehub-update-stage");
        let live_dir = temp.path().join("routehub-live");
        let live_exe = live_dir.join("routehub");
        let lock_dir = temp.path().join("update-svc.lock");
        let service_lock = temp.path().join("svc-internal.lock");
        let service_script = storage_dir.join("service.sh");
        let active_ver_file = temp.path().join("active_version");
        let argv_file = temp.path().join("routehub.argv");
        let native_routing_marker = temp.path().join("native-routing.ran");

        fs::create_dir_all(install_root.join("sbin")).unwrap();
        fs::create_dir_all(install_root.join("lib/routehub/zapret2/lua")).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(live_dir.join("helpers/zapret2/lua")).unwrap();

        // Live Keenetic /storage/routehub/ layout: allow-lan, panel.key, and native-routing.sh directly under $root/.
        fs::write(storage_dir.join("allow-lan"), b"").unwrap();
        fs::write(
            storage_dir.join("panel.key"),
            b"0123456789abcdef0123456789abcdef\n",
        )
        .unwrap();
        fs::set_permissions(
            storage_dir.join("panel.key"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        fs::write(
            storage_dir.join("native-routing.sh"),
            format!(
                "#!/bin/sh\necho ran >> '{}'\n",
                native_routing_marker.display()
            ),
        )
        .unwrap();
        fs::set_permissions(
            storage_dir.join("native-routing.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        // Install v1 with legacy uncompressed .lua and a legacy service.sh matching live Keenetic shape.
        let stub_v1 = format!(
            "#!/bin/sh\nprintf '0.1.0-alpha.14' > '{}'\nwhile :; do sleep 1; done\n",
            active_ver_file.display()
        );
        fs::write(install_root.join("sbin/routehub"), &stub_v1).unwrap();
        fs::set_permissions(
            install_root.join("sbin/routehub"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::write(&live_exe, &stub_v1).unwrap();
        fs::set_permissions(&live_exe, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(data_dir.join("config.json"), b"{}").unwrap();
        fs::write(
            install_root.join("lib/routehub/zapret2/lua/zapret-lib.lua"),
            b"-- legacy lua",
        )
        .unwrap();
        fs::write(
            live_dir.join("helpers/zapret2/lua/zapret-lib.lua"),
            b"-- legacy live lua",
        )
        .unwrap();
        fs::write(&active_ver_file, b"0.1.0-alpha.14").unwrap();

        let legacy_service = format!(
            "#!/bin/sh\nset -eu\nroot={}\nruntime={}\nlog=\"$runtime/routehub.log\"\nstage_file() {{ cp \"$1\" \"$2\"; chmod \"$3\" \"$2\"; }}\nprepare_runtime() {{\n  stage_file \"$root/opt/lib/routehub/zapret2/lua/zapret-lib.lua\" \"$runtime/helpers/zapret2/lua/zapret-lib.lua\" 0644\n}}\nwait_ready() {{\n  wget -T 2 -Y off -qO- http://192.168.10.1:18952/api/status >/dev/null 2>&1\n}}\ncase \"${{1:-}}\" in\n  stop) exit 0 ;;\n  start)\n    [ -r \"$root/native-routing.sh\" ] && sh \"$root/native-routing.sh\"\n    prepare_runtime\n    \"$runtime/routehub\" serve -config \"$root/opt/etc/routehub/config.json\" -dns-listen 192.168.10.1:18955 &\n    wait_ready\n    ;;\nesac\n",
            storage_dir.display(),
            live_dir.display()
        );
        fs::write(&service_script, &legacy_service).unwrap();
        fs::set_permissions(&service_script, fs::Permissions::from_mode(0o755)).unwrap();

        // Stage v0.1.0 with ZERO legacy .lua files — only .lua.gz, fake/*.bin, blobs/*, presets/*, bundle.json, bin/nfqws2.
        let stage_opt = stage_dir.join("rootfs/opt");
        fs::create_dir_all(stage_opt.join("sbin")).unwrap();
        fs::create_dir_all(stage_opt.join("share/routehub")).unwrap();
        fs::create_dir_all(stage_opt.join("lib/routehub/zapret2/bin")).unwrap();
        fs::create_dir_all(stage_opt.join("lib/routehub/zapret2/lua")).unwrap();
        fs::create_dir_all(stage_opt.join("lib/routehub/zapret2/fake")).unwrap();
        fs::create_dir_all(stage_opt.join("lib/routehub/zapret2/blobs")).unwrap();
        fs::create_dir_all(stage_opt.join("lib/routehub/zapret2/presets")).unwrap();

        let stub_v2 = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nprintf '0.1.0' > '{}'\nwhile :; do sleep 1; done\n",
            argv_file.display(),
            active_ver_file.display()
        );
        fs::write(stage_opt.join("sbin/routehub"), &stub_v2).unwrap();
        fs::set_permissions(
            stage_opt.join("sbin/routehub"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::copy(
            &service_template,
            stage_opt.join("share/routehub/service-internal.sh"),
        )
        .unwrap();
        fs::set_permissions(
            stage_opt.join("share/routehub/service-internal.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::write(
            stage_opt.join("lib/routehub/routehub-zapret"),
            b"#!/bin/sh\n",
        )
        .unwrap();
        fs::set_permissions(
            stage_opt.join("lib/routehub/routehub-zapret"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::write(
            stage_opt.join("lib/routehub/zapret2/bin/nfqws2"),
            b"#!/bin/sh\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(
            stage_opt.join("lib/routehub/zapret2/bin/nfqws2"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        // Also verify flat executable file under zapret2/ preserves +x.
        fs::write(
            stage_opt.join("lib/routehub/zapret2/nfqws2"),
            b"#!/bin/sh\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(
            stage_opt.join("lib/routehub/zapret2/nfqws2"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        for lua_gz in [
            "zapret-lib.lua.gz",
            "zapret-antidpi.lua.gz",
            "zapret-auto.lua.gz",
            "zapret-obfs.lua.gz",
        ] {
            fs::write(
                stage_opt.join("lib/routehub/zapret2/lua").join(lua_gz),
                b"\x1f\x8b-gz",
            )
            .unwrap();
        }
        fs::write(
            stage_opt.join("lib/routehub/zapret2/fake/tls_clienthello_www_google_com.bin"),
            b"fake-tls",
        )
        .unwrap();
        fs::write(
            stage_opt.join("lib/routehub/zapret2/blobs/custom.bin"),
            b"blob-data",
        )
        .unwrap();
        fs::write(
            stage_opt.join("lib/routehub/zapret2/presets/default.args"),
            b"--lua-desync=fake\n",
        )
        .unwrap();
        fs::write(
            stage_opt.join("lib/routehub/zapret2/bundle.json"),
            b"{\"upstreamTag\":\"v1.0.9\"}\n",
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ver_clone = active_ver_file.clone();
        let status_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let ver = fs::read_to_string(&ver_clone).unwrap_or_default();
                let body = format!(
                    "{{\"version\":\"{}\",\"startedAt\":\"2026-12-24T12:00:05Z\"}}",
                    ver.trim()
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let apply_out = tokio::process::Command::new("/bin/sh")
            .arg(&helper)
            .arg("apply")
            .arg("--install-root")
            .arg(&install_root)
            .arg("--install-mode")
            .arg("offline-storage")
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--stage-dir")
            .arg(&stage_dir)
            .arg("--live-exe")
            .arg(&live_exe)
            .arg("--runtime-dir")
            .arg(temp.path())
            .arg("--service-script")
            .arg(&service_script)
            .arg("--pid")
            .arg("99999999")
            .arg("--authority")
            .arg(addr.to_string())
            .arg("--from-version")
            .arg("0.1.0-alpha.14")
            .arg("--to-version")
            .arg("0.1.0")
            .arg("--before-started-at")
            .arg("2026-12-24T12:00:00Z")
            .arg("--operation-id")
            .arg("upd-svc1")
            .env("ROUTEHUB_UPDATE_LOCK", &lock_dir)
            .env("ROUTEHUB_LIVE_DIR", &live_dir)
            .env("ROUTEHUB_SERVICE_LOCK", &service_lock)
            .env("ROUTEHUB_PANEL_HOST", "127.0.0.1")
            .env("ROUTEHUB_PANEL_PORT", addr.port().to_string())
            .env("ROUTEHUB_READY_TIMEOUT", "10")
            .env("ROUTEHUB_UPDATE_GRACE_SLEEP", "0")
            .env("ROUTEHUB_UPDATE_POLL_TIMEOUT", "10")
            .env("ROUTEHUB_UPDATE_ROLLBACK_TIMEOUT", "5")
            .env("ROUTEHUB_UPDATE_SOAK_SLEEP", "0")
            .output()
            .await
            .unwrap();

        assert!(
            apply_out.status.success(),
            "offline-storage apply with service.sh refresh failed: {}",
            String::from_utf8_lossy(&apply_out.stderr)
        );

        // Verify refreshed service.sh executed $root/native-routing.sh and passed $root/allow-lan,
        // $root/panel.key, and preserved -dns-listen 192.168.10.1:18955!
        assert!(
            native_routing_marker.is_file(),
            "refreshed service.sh must execute $root/native-routing.sh on start"
        );
        let argv_text = fs::read_to_string(&argv_file).unwrap();
        let argv_lines: Vec<&str> = argv_text.lines().collect();
        assert!(
            argv_lines.contains(&"-allow-lan"),
            "missing -allow-lan: {argv_lines:?}"
        );
        assert!(
            argv_lines.windows(2).any(|w| {
                w[0] == "-panel-key-file" && w[1] == storage_dir.join("panel.key").to_string_lossy()
            }),
            "expected $root/panel.key in argv: {argv_lines:?}"
        );
        assert!(
            argv_lines
                .windows(2)
                .any(|w| w[0] == "-dns-listen" && w[1] == "192.168.10.1:18955"),
            "expected preserved -dns-listen in argv: {argv_lines:?}"
        );

        // Exercise `upgrade` command while running (must succeed and keep daemon ready).
        let upgrade_out = tokio::process::Command::new("/bin/sh")
            .arg(&service_script)
            .arg("upgrade")
            .env("ROUTEHUB_SERVICE_LOCK", &service_lock)
            .env("ROUTEHUB_PANEL_HOST", "127.0.0.1")
            .env("ROUTEHUB_PANEL_PORT", addr.port().to_string())
            .env("ROUTEHUB_READY_TIMEOUT", "10")
            .output()
            .await
            .unwrap();
        assert!(
            upgrade_out.status.success(),
            "refreshed service.sh upgrade failed: {}",
            String::from_utf8_lossy(&upgrade_out.stderr)
        );

        // Stop the spawned stub daemon cleanly via the refreshed service.sh!
        let _ = tokio::process::Command::new("/bin/sh")
            .arg(&service_script)
            .arg("stop")
            .env("ROUTEHUB_SERVICE_LOCK", &service_lock)
            .output()
            .await;
        status_task.abort();

        // Verify service.sh was refreshed and preserved root, runtime, panel_host/port from status URL, dns_listen, and log.
        let refreshed = fs::read_to_string(&service_script).unwrap();
        assert!(refreshed.contains("# routehub-service-internal"));
        assert!(refreshed.contains(&format!(
            "root=\"${{ROUTEHUB_INTERNAL_ROOT:-{}}}\"",
            storage_dir.display()
        )));
        assert!(refreshed.contains(&format!(
            "runtime=\"${{ROUTEHUB_LIVE_DIR:-{}}}\"",
            live_dir.display()
        )));
        assert!(refreshed.contains("panel_host=\"${ROUTEHUB_PANEL_HOST:-192.168.10.1}\""));
        assert!(refreshed.contains("panel_port=\"${ROUTEHUB_PANEL_PORT:-18952}\""));
        assert!(refreshed.contains("dns_listen=\"${ROUTEHUB_DNS_LISTEN:-192.168.10.1:18955}\""));
        assert!(refreshed.contains("log=\"${ROUTEHUB_LOG_FILE:-$runtime/routehub.log}\""));

        // Stale legacy .lua must be pruned from both flash and live tmpfs.
        assert!(
            !install_root
                .join("lib/routehub/zapret2/lua/zapret-lib.lua")
                .exists()
        );
        assert!(!live_dir.join("helpers/zapret2/lua/zapret-lib.lua").exists());

        // Wipe live_dir and run `sh service.sh prepare` cold (simulating router reboot with ZERO .lua files!).
        fs::remove_dir_all(&live_dir).unwrap();
        let prep_out = tokio::process::Command::new("/bin/sh")
            .arg(&service_script)
            .arg("prepare")
            .env("ROUTEHUB_SERVICE_LOCK", &service_lock)
            .output()
            .await
            .unwrap();
        assert!(
            prep_out.status.success(),
            "refreshed service.sh prepare failed under set -eu with only .lua.gz: {}",
            String::from_utf8_lossy(&prep_out.stderr)
        );
        for lua_gz in [
            "zapret-lib.lua.gz",
            "zapret-antidpi.lua.gz",
            "zapret-auto.lua.gz",
            "zapret-obfs.lua.gz",
        ] {
            assert!(
                live_dir.join("helpers/zapret2/lua").join(lua_gz).is_file(),
                "missing staged {lua_gz}"
            );
        }
        assert!(
            live_dir
                .join("helpers/zapret2/fake/tls_clienthello_www_google_com.bin")
                .is_file()
        );
        assert!(live_dir.join("helpers/zapret2/blobs/custom.bin").is_file());
        assert!(
            live_dir
                .join("helpers/zapret2/presets/default.args")
                .is_file()
        );
        assert!(live_dir.join("helpers/zapret2/bundle.json").is_file());
        let nfqws_mode = fs::metadata(live_dir.join("helpers/zapret2/bin/nfqws2"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(nfqws_mode & 0o111, 0, "nfqws2 must be executable");
        let flat_nfqws_mode = fs::metadata(live_dir.join("helpers/zapret2/nfqws2"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(
            flat_nfqws_mode & 0o111,
            0,
            "legacy flat zapret2/nfqws2 must preserve executable mode"
        );

        // Backup must contain the original legacy service.sh so rollback restores it verbatim.
        assert_eq!(
            fs::read_to_string(install_root.join(".rollback-prev/service.sh")).unwrap(),
            legacy_service
        );

        // Removing the flat zapret2/nfqws2 from install_root and re-running service.sh prepare
        // must prune any stale flat live zapret2/nfqws2 while keeping zapret2/bin/nfqws2 intact.
        fs::remove_file(install_root.join("lib/routehub/zapret2/nfqws2")).unwrap();
        let prep_prune = tokio::process::Command::new("/bin/sh")
            .arg(&service_script)
            .arg("prepare")
            .env("ROUTEHUB_SERVICE_LOCK", &service_lock)
            .output()
            .await
            .unwrap();
        assert!(prep_prune.status.success());
        assert!(
            !live_dir.join("helpers/zapret2/nfqws2").exists(),
            "stale flat live zapret2/nfqws2 must be pruned when absent from install_root"
        );
        assert!(
            live_dir.join("helpers/zapret2/bin/nfqws2").is_file(),
            "bundled zapret2/bin/nfqws2 must remain staged"
        );
    }
}
