use crate::{
    auth::{Auth, error},
    config::Plan,
    core_store::{self, ManagedCore},
    geo_cache::{GeoBatch, GeoBatchSummary, GeoCache},
    runtime::{Selected, Settings},
    storage::{Log, LogStorage},
    transaction, xray,
    zapret::Zapret,
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    body::{self, Body, Bytes},
    extract::{ConnectInfo, Request, State},
    http::{HeaderValue, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use ipnet::IpNet;
use routehub_policy::{Binding, Destination, Plan as Policy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    ffi::CString,
    net::SocketAddr,
    os::unix::ffi::OsStrExt,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot},
};

const HTML: &str = include_str!("../../../module/panel/dist/index.html");
const LEGACY: &str = include_str!("../../../module/index.html");
const TRAFFIC_JS: &str = include_str!("../../../module/panel_traffic.js");
const CONTENT_POLICY: &str = "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; font-src data:; img-src data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

#[derive(Clone)]
pub(crate) struct Published {
    pub(crate) plan: Plan,
    pub(crate) revision: String,
    pub(crate) revision_number: u64,
    pub(crate) policy: Arc<Policy>,
    configured: Arc<Policy>,
    geo: Arc<GeoCache>,
    public: Bytes,
    pub(crate) runtime: Value,
}

impl Published {
    pub(crate) fn profile_references(&self) -> [Option<&str>; 2] {
        [
            self.runtime["vpn"]["profile"].as_str(),
            self.runtime["boot"]["profile"].as_str(),
        ]
        .map(|value| value.filter(|id| !id.is_empty()))
    }
}

pub(crate) struct App {
    pub(crate) authority: String,
    allowed: IpNet,
    pub(crate) auth: Arc<Auth>,
    state: RwLock<Arc<Published>>,
    pub(crate) status: Value,
    pub(crate) log: Option<Arc<Log>>,
    pub(crate) data_dir: PathBuf,
    pub(crate) config_path: PathBuf,
    pub(crate) helper_dir: PathBuf,
    pub(crate) engine_path: PathBuf,
    updates: mpsc::Sender<WorkerMessage>,
    pub(crate) topology: crate::topology::TopologyCache,
    pub(crate) capture_active: bool,
    effective_lan_mode: RwLock<String>,
    lan_trial_view: RwLock<Option<crate::lan_mode_api::LanModeTrialView>>,
    telemetry: Arc<crate::telemetry::Telemetry>,
    pub(crate) zapret: Arc<Zapret>,
    health: Option<Arc<crate::vpn_health::Health>>,
    pub(crate) subscriptions: crate::subscriptions_api::SubscriptionsState,
    pub(crate) core_runtime_dir: PathBuf,
    pub(crate) cores: crate::core_api::CoreState,
    pub(crate) updater: crate::updater::UpdaterState,
    pub(crate) storage: crate::storage::StorageState,
    pub(crate) diagnostics: crate::diagnostics_api::Diagnostics,
    pub(crate) hit_log: Arc<crate::hit_log::HitLog>,
    tproxy_probe: RwLock<Option<crate::lan::TproxyProbe>>,
    pub(crate) dns: crate::dns::DnsControl,
    xray_core_meta: RwLock<crate::core_store::XrayCoreMeta>,
    managed_awg_ports: RwLock<std::collections::HashMap<String, u16>>,
    geo_slot: tokio::sync::Semaphore,
    pub(crate) exit_groups: Arc<crate::exit_groups::ExitGroupManager>,
    pub(crate) alerts: Arc<crate::alerts::AlertDispatcher>,
    pub(crate) backup_slot: tokio::sync::Semaphore,
}

#[derive(Debug)]
pub(crate) struct ServerError {
    pub status: StatusCode,
    pub message: String,
}

impl ServerError {
    fn apply(err: impl std::fmt::Display) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            message: err.to_string(),
        }
    }
    fn conflict() -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: "Правила изменились. Загрузите свежую конфигурацию".into(),
        }
    }
    fn unavailable() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: "Применение конфигурации недоступно".into(),
        }
    }
}

impl IntoResponse for ServerError {
    fn into_response(self) -> Response {
        error(self.status, &self.message)
    }
}

pub(crate) struct RestoreRollbackState {
    pub(crate) prev_plan: Plan,
    pub(crate) prev_settings: Settings,
    pub(crate) prev_selected: Selected,
}

enum WorkerMessage {
    Plan(Box<PlanChange>),
    Runtime(RuntimeChange, oneshot::Sender<Result<Value, ServerError>>),
    Core(ManagedCore, oneshot::Sender<Result<(), ServerError>>),
    GeoBatch(
        GeoBatch,
        bool,
        oneshot::Sender<Result<GeoBatchSummary, ServerError>>,
    ),
    PruneRevisions(usize, oneshot::Sender<Result<u64, ServerError>>),
    ExitGroupSwitch(
        crate::exit_groups::FailoverTransition,
        oneshot::Sender<Result<(), ServerError>>,
    ),
    CommitRestore {
        base_revision: String,
        plan: Box<Plan>,
        runtime: Option<Settings>,
        result: oneshot::Sender<Result<(String, RestoreRollbackState), ServerError>>,
    },
    RollbackRestore {
        state: Box<RestoreRollbackState>,
        result: oneshot::Sender<Result<(), ServerError>>,
    },
    SwitchLanMode(
        crate::lan_mode_api::LanModeSwitchRequest,
        oneshot::Sender<Result<crate::lan_mode_api::LanModeState, ServerError>>,
    ),
    ConfirmLanMode(oneshot::Sender<Result<crate::lan_mode_api::LanModeState, ServerError>>),
    RollbackLanMode(oneshot::Sender<Result<crate::lan_mode_api::LanModeState, ServerError>>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VpnChange {
    enabled: bool,
    #[serde(default)]
    profile: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ZapretChange {
    service: String,
    enabled: bool,
    #[serde(default)]
    strategy: String,
}

enum RuntimeChange {
    Vpn(VpnChange),
    Boot(crate::runtime::Boot),
    Zapret(ZapretChange),
}

#[derive(Clone, Debug)]
pub(crate) struct ApplyOutcome {
    pub revision: String,
    pub revision_number: u64,
    pub hot_reloaded: bool,
}

struct PlanChange {
    expected: String,
    next: Plan,
    status_only: bool,
    non_dataplane: bool,
    meta: Option<(String, String)>,
    result: oneshot::Sender<Result<ApplyOutcome, ServerError>>,
}

impl App {
    pub(crate) fn snapshot(&self) -> Arc<Published> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn effective_lan_mode(&self) -> String {
        let mode = self
            .effective_lan_mode
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if !mode.is_empty() {
            return mode;
        }
        self.status["lanMode"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    pub(crate) fn set_effective_lan_mode(&self, mode: &str) {
        *self
            .effective_lan_mode
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = mode.to_owned();
    }

    pub(crate) fn has_pending_lan_trial(&self) -> bool {
        self.lan_trial_view
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    pub(crate) fn lan_trial_view(&self) -> Option<crate::lan_mode_api::LanModeTrialView> {
        self.lan_trial_view
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .map(crate::lan_mode_api::LanModeTrialView::with_fresh_remaining)
    }

    pub(crate) fn set_lan_trial_view(&self, view: Option<crate::lan_mode_api::LanModeTrialView>) {
        *self
            .lan_trial_view
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = view;
    }

    pub(crate) async fn lan_mode_state(
        &self,
        revision: Option<String>,
    ) -> crate::lan_mode_api::LanModeState {
        let snapshot = self.snapshot();
        let configured_mode = if self.capture_active {
            active_lan_mode(true, snapshot.plan.transparent.as_ref()).to_owned()
        } else {
            snapshot
                .plan
                .transparent
                .as_ref()
                .map(|t| {
                    if t.mode.is_empty() {
                        "tproxy".to_owned()
                    } else {
                        t.mode.clone()
                    }
                })
                .unwrap_or_default()
        };
        let mode = {
            let eff = self.effective_lan_mode();
            if eff.is_empty() && self.capture_active {
                configured_mode.clone()
            } else {
                eff
            }
        };
        let tproxy = current_tproxy_probe(self).await;
        crate::lan_mode_api::LanModeState {
            capture_active: self.capture_active,
            mode,
            configured_mode,
            tproxy,
            trial: self.lan_trial_view(),
            revision,
        }
    }

    pub(crate) async fn switch_lan_mode(
        &self,
        req: crate::lan_mode_api::LanModeSwitchRequest,
    ) -> Result<crate::lan_mode_api::LanModeState, ServerError> {
        let (result, recv) = oneshot::channel();
        self.updates
            .try_send(WorkerMessage::SwitchLanMode(req, result))
            .map_err(|_| ServerError::unavailable())?;
        recv.await.map_err(|_| ServerError::unavailable())?
    }

    pub(crate) async fn confirm_lan_mode(
        &self,
    ) -> Result<crate::lan_mode_api::LanModeState, ServerError> {
        let (result, recv) = oneshot::channel();
        self.updates
            .try_send(WorkerMessage::ConfirmLanMode(result))
            .map_err(|_| ServerError::unavailable())?;
        recv.await.map_err(|_| ServerError::unavailable())?
    }

    pub(crate) async fn rollback_lan_mode(
        &self,
    ) -> Result<crate::lan_mode_api::LanModeState, ServerError> {
        let (result, recv) = oneshot::channel();
        self.updates
            .try_send(WorkerMessage::RollbackLanMode(result))
            .map_err(|_| ServerError::unavailable())?;
        recv.await.map_err(|_| ServerError::unavailable())?
    }

    async fn runtime_view(&self) -> Value {
        let current = self.snapshot();
        let mut state = current.runtime.clone();
        if let Some(rss) = self.telemetry.xray_rss() {
            state["xrayRssBytes"] = json!(rss);
        }
        if let Some(health) = &self.health {
            if let Some(status) = health.status() {
                state["vpn"]["health"] = status;
            }
            let summary = health.history_summary();
            if summary.sample_count > 0 {
                if let Some(uptime) = summary.uptime24h_pct {
                    state["vpn"]["uptime24hPct"] = json!(uptime);
                }
                if let Some(avg) = summary.avg_latency_ms {
                    state["vpn"]["avgLatencyMs"] = json!(avg);
                }
            }
        }
        if !current.plan.exit_groups.is_empty() {
            state["groups"] = json!(self.exit_groups.runtime_views(&current.plan));
        }
        if current.plan.zapret {
            let eff = self.effective_lan_mode();
            let lan_mode = if !eff.is_empty() {
                eff
            } else {
                active_lan_mode(self.capture_active, current.plan.transparent.as_ref()).to_owned()
            };
            let (available, engine_status, engine_version, counters) = tokio::join!(
                self.zapret.capability(),
                self.zapret.engine_status(),
                self.zapret.engine_version(),
                self.zapret.counters(&lan_mode),
            );
            let bundle = self.zapret.bundle_meta();
            let proc_metrics = self.zapret.process_metrics();
            let trial = self.zapret.active_trial();
            apply_zapret_runtime_view(
                &mut state,
                self.zapret.strategies(),
                available,
                engine_status,
                engine_version,
                &lan_mode,
                counters.as_ref(),
            );
            apply_zapret_pro_runtime_view(
                &mut state,
                &bundle,
                &proc_metrics,
                trial.as_ref(),
                counters.as_ref(),
            );
        }
        state
    }

    pub(crate) fn health_handle(&self) -> Option<Arc<crate::vpn_health::Health>> {
        self.health.clone()
    }

    pub(crate) fn managed_awg_ports_snapshot(&self) -> std::collections::HashMap<String, u16> {
        self.managed_awg_ports
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) async fn apply_exit_group_transition(
        &self,
        transition: crate::exit_groups::FailoverTransition,
    ) -> Result<(), ServerError> {
        let (result, recv) = oneshot::channel();
        self.updates
            .try_send(WorkerMessage::ExitGroupSwitch(transition, result))
            .map_err(|_| ServerError::unavailable())?;
        recv.await.map_err(|_| ServerError::unavailable())?
    }

    pub(crate) async fn dns_settings(&self) -> crate::dns::Settings {
        self.dns.current_settings()
    }

    pub(crate) async fn restore_dns_settings(
        &self,
        settings: crate::dns::Settings,
    ) -> Result<(), crate::dns::DnsError> {
        self.dns.restore_settings(settings).await
    }

    pub(crate) fn trigger_dns_blocklist_refresh(&self) {
        self.dns.trigger_blocklist_refresh();
    }

    pub(crate) async fn commit_restore(
        &self,
        base_revision: &str,
        plan: Plan,
        runtime: Option<Settings>,
    ) -> Result<(String, RestoreRollbackState), ServerError> {
        let (result, recv) = oneshot::channel();
        self.updates
            .try_send(WorkerMessage::CommitRestore {
                base_revision: base_revision.to_owned(),
                plan: Box::new(plan),
                runtime,
                result,
            })
            .map_err(|_| ServerError::unavailable())?;
        recv.await.map_err(|_| ServerError::unavailable())?
    }

    pub(crate) async fn rollback_restore(
        &self,
        state: RestoreRollbackState,
    ) -> Result<(), ServerError> {
        let (result, recv) = oneshot::channel();
        self.updates
            .try_send(WorkerMessage::RollbackRestore {
                state: Box::new(state),
                result,
            })
            .map_err(|_| ServerError::unavailable())?;
        recv.await.map_err(|_| ServerError::unavailable())?
    }

    pub(crate) async fn refresh_geo_ids_background(
        &self,
        ids: Vec<String>,
    ) -> Result<GeoBatchSummary, ServerError> {
        self.refresh_geo_ids(ids).await
    }

    pub(crate) fn diagnostics_status(&self) -> Value {
        let mut status = self.status.clone();
        let eff = self.effective_lan_mode();
        if !eff.is_empty() {
            status["lanMode"] = json!(eff);
        }
        status
    }

    pub(crate) fn socks_fallback(&self) -> Option<crate::vpn_health::SocksFallback> {
        self.health
            .as_ref()
            .and_then(|health| health.socks_fallback())
    }

    pub(crate) async fn prune_revisions(&self, keep: usize) -> Result<u64, ServerError> {
        let (result, recv) = oneshot::channel();
        self.updates
            .try_send(WorkerMessage::PruneRevisions(keep, result))
            .map_err(|_| ServerError::unavailable())?;
        recv.await.map_err(|_| ServerError::unavailable())?
    }

    pub(crate) fn active_dns_blocklist_id(&self) -> Option<String> {
        self.dns.active_blocklist_id()
    }

    pub(crate) fn xray_core_meta(&self) -> crate::core_store::XrayCoreMeta {
        self.xray_core_meta
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn mark_managed_xray_archive_discarded(&self) {
        let mut meta = self
            .xray_core_meta
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !meta.managed_active {
            meta.managed_version = None;
        }
    }

    #[cfg(test)]
    pub(crate) fn set_xray_core_meta(&self, next: crate::core_store::XrayCoreMeta) {
        *self
            .xray_core_meta
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
    }

    #[cfg(test)]
    pub(crate) async fn test_storage_app(
        data_dir: PathBuf,
        core_runtime_dir: PathBuf,
        log: Option<Arc<Log>>,
        key: Option<String>,
    ) -> Arc<Self> {
        let published = publish(
            Plan::default(),
            &Selected::default(),
            "26.11.9",
            &crate::runtime::Boot::default(),
            "0123456789abcdef0123456789abcdef".into(),
            1,
            None,
            Arc::new(GeoCache::default()),
            &std::collections::HashMap::new(),
        )
        .expect("publish default test plan");
        let auth = Arc::new(Auth::new(data_dir.join("panel-password.json"), key));
        let dns = crate::dns::DnsControl::start(
            data_dir.clone(),
            None,
            "127.0.0.0/8".parse().unwrap(),
            None,
            None,
            false,
            Vec::new(),
        )
        .await
        .expect("start test dns control");
        let (updates, mut receiver) = mpsc::channel::<WorkerMessage>(8);
        let revisions_dir = data_dir.join("revisions");
        tokio::spawn(async move {
            while let Some(msg) = receiver.recv().await {
                if let WorkerMessage::PruneRevisions(keep, reply) = msg {
                    let res = crate::transaction::prune_keep(&revisions_dir, keep)
                        .map_err(ServerError::apply);
                    let _ = reply.send(res);
                }
            }
        });
        let storage = crate::storage::StorageState::load(&data_dir);
        let (alerts, _alerts_rx) = crate::alerts::AlertDispatcher::load(&data_dir);
        let telemetry = Arc::new(crate::telemetry::Telemetry::with_alerts(
            data_dir.clone(),
            Some(alerts.clone()),
        ));
        let zapret = Arc::new(Zapret::new(data_dir.join("helpers"), data_dir.clone()));
        Arc::new(Self {
            authority: "127.0.0.1:18387".into(),
            allowed: "127.0.0.0/8".parse().unwrap(),
            auth,
            state: RwLock::new(Arc::new(published)),
            status: json!({}),
            log,
            config_path: data_dir.join("config.json"),
            helper_dir: data_dir.join("helpers"),
            engine_path: data_dir.join("xray"),
            data_dir,
            updates,
            topology: crate::topology::TopologyCache::default(),
            capture_active: false,
            effective_lan_mode: RwLock::new(String::new()),
            lan_trial_view: RwLock::new(None),
            telemetry,
            zapret,
            health: None,
            subscriptions: Default::default(),
            core_runtime_dir: core_runtime_dir.clone(),
            cores: Default::default(),
            updater: Default::default(),
            storage,
            diagnostics: crate::diagnostics_api::Diagnostics::default(),
            hit_log: Arc::new(crate::hit_log::HitLog::new(
                core_runtime_dir.join(crate::hit_log::ACCESS_LOG_FILENAME),
                false,
            )),
            tproxy_probe: RwLock::new(None),
            dns,
            xray_core_meta: RwLock::new(crate::core_store::XrayCoreMeta {
                system_version: Some("26.11.9".into()),
                ..Default::default()
            }),
            managed_awg_ports: RwLock::new(std::collections::HashMap::new()),
            geo_slot: tokio::sync::Semaphore::new(1),
            exit_groups: Arc::new(crate::exit_groups::ExitGroupManager::new()),
            alerts,
            backup_slot: tokio::sync::Semaphore::new(1),
        })
    }

    async fn refresh_geo_ids(&self, ids: Vec<String>) -> Result<GeoBatchSummary, ServerError> {
        self.refresh_geo_ids_with_force(ids, false).await
    }

    async fn refresh_geo_ids_with_force(
        &self,
        ids: Vec<String>,
        force: bool,
    ) -> Result<GeoBatchSummary, ServerError> {
        if ids.is_empty() {
            return Ok(GeoBatchSummary::default());
        }
        let _permit = self.geo_slot.try_acquire().map_err(|_| ServerError {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: "Дождитесь текущего обновления GeoIP".into(),
        })?;
        let fallback = self.socks_fallback();
        let batch = match self
            .snapshot()
            .geo
            .prepare_batch_with_force(&ids, fallback.as_ref(), force)
            .await
        {
            Ok(batch) => batch,
            Err(err) => {
                self.alerts.notify(
                    crate::alerts::AlertKind::GeoUpdateFailed,
                    "Ошибка обновления баз GeoIP",
                    err.to_string(),
                );
                return Err(ServerError::apply(err));
            }
        };
        let (result, recv) = oneshot::channel();
        self.updates
            .try_send(WorkerMessage::GeoBatch(batch, force, result))
            .map_err(|_| ServerError::unavailable())?;
        let outcome = recv.await.map_err(|_| ServerError::unavailable())?;
        if let Err(err) = &outcome {
            self.alerts.notify(
                crate::alerts::AlertKind::GeoUpdateFailed,
                "Ошибка обновления баз GeoIP",
                &err.message,
            );
        }
        outcome
    }

    pub(crate) fn runtime_xray_version(&self) -> String {
        self.snapshot().runtime["xrayVersion"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    pub(crate) async fn install_core(&self, candidate: ManagedCore) -> Result<(), ServerError> {
        let (result, recv) = oneshot::channel();
        self.updates
            .try_send(WorkerMessage::Core(candidate, result))
            .map_err(|_| ServerError::unavailable())?;
        recv.await.map_err(|_| ServerError::unavailable())?
    }

    pub(crate) fn managed_awg_port(&self, id: &str) -> Option<u16> {
        self.managed_awg_ports
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .copied()
    }

    fn update_awg_ports(&self, awg: &crate::managed_awg::Pool) {
        *self
            .managed_awg_ports
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = awg.ports();
    }

    pub(crate) fn xray_path(&self) -> &Path {
        &self.engine_path
    }

    pub(crate) async fn commit(&self, expected: &str, next: Plan) -> Result<String, ServerError> {
        self.submit(expected, next, false, false, None)
            .await
            .map(|o| o.revision)
    }

    pub(crate) async fn commit_edit(
        &self,
        expected: &str,
        next: Plan,
        non_dataplane: bool,
        by: String,
        note: String,
    ) -> Result<String, ServerError> {
        self.submit(expected, next, false, non_dataplane, Some((by, note)))
            .await
            .map(|o| o.revision)
    }

    pub(crate) async fn commit_edit_outcome(
        &self,
        expected: &str,
        next: Plan,
        non_dataplane: bool,
        by: String,
        note: String,
    ) -> Result<ApplyOutcome, ServerError> {
        self.submit(expected, next, false, non_dataplane, Some((by, note)))
            .await
    }

    pub(crate) async fn commit_status(
        &self,
        expected: &str,
        next: Plan,
    ) -> Result<(), ServerError> {
        self.submit(expected, next, true, true, None)
            .await
            .map(|_| ())
    }

    async fn submit(
        &self,
        expected: &str,
        next: Plan,
        status_only: bool,
        non_dataplane: bool,
        meta: Option<(String, String)>,
    ) -> Result<ApplyOutcome, ServerError> {
        let (result, recv) = oneshot::channel();
        self.updates
            .try_send(WorkerMessage::Plan(Box::new(PlanChange {
                expected: expected.into(),
                next,
                status_only,
                non_dataplane,
                meta,
                result,
            })))
            .map_err(|_| ServerError::unavailable())?;
        recv.await.map_err(|_| ServerError::unavailable())?
    }
}

pub struct ServerConfig {
    pub plan: Plan,
    pub geo: GeoCache,
    pub engine: PathBuf,
    pub config: PathBuf,
    pub initial_key: Option<String>,
    pub allow_lan: bool,
    pub helper_dir: PathBuf,
    pub dns_listen: Option<SocketAddr>,
    pub log: Option<Arc<Log>>,
}

enum RuntimeDir {
    Temp(tempfile::TempDir),
    Adopted(PathBuf),
}

impl RuntimeDir {
    fn path(&self) -> &Path {
        match self {
            Self::Temp(dir) => dir.path(),
            Self::Adopted(path) => path.as_path(),
        }
    }

    fn forget(self) -> PathBuf {
        let path = self.path().to_path_buf();
        std::mem::forget(self);
        path
    }
}

impl Drop for RuntimeDir {
    fn drop(&mut self) {
        if let Self::Adopted(path) = self {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HandoffState {
    version: u8,
    pid: u32,
    start_stamp: u64,
    runtime_dir: PathBuf,
    xray_pid: Option<u32>,
    xray_config_path: Option<PathBuf>,
    xray_assets: Option<(PathBuf, Vec<(String, String)>)>,
    routing_api_dir: Option<PathBuf>,
    xray_version: String,
    capture_active: bool,
    dns_lan_active: bool,
    zapret_active: bool,
    managed_core_path: Option<PathBuf>,
    #[serde(default)]
    system_xray_version: Option<String>,
    #[serde(default)]
    managed_xray_version: Option<String>,
    #[serde(default)]
    health_port: u16,
    #[serde(default)]
    health_user: String,
    #[serde(default)]
    health_pass: String,
    #[serde(default)]
    selected: Option<Selected>,
    #[serde(default)]
    last_profile: String,
    #[serde(default)]
    sessions: Vec<crate::auth::HandoffSession>,
    #[serde(default)]
    exit_group_active: std::collections::HashMap<String, String>,
    #[serde(default)]
    access_log_enabled: bool,
}

enum ShutdownAction {
    Stop,
    Handoff,
}

struct HandoffBundle {
    state: HandoffState,
    handoff_path: PathBuf,
}

enum TaskOutcome {
    Stopped,
    Handoff(HandoffBundle),
}

impl TaskOutcome {
    fn into_unit(self) -> Result<()> {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn process_start_stamp(pid: u32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, fields) = text.rsplit_once(") ")?;
    let mut parts = fields.split_whitespace();
    if parts.next()? == "Z" {
        return None;
    }
    parts.nth(18)?.parse().ok()
}

#[cfg(not(target_os = "linux"))]
fn process_start_stamp(_pid: u32) -> Option<u64> {
    Some(1)
}

#[cfg(target_os = "linux")]
fn is_live_child(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return false;
    };
    let expected_ppid = format!("PPid:\t{}", std::process::id());
    let has_ppid = status.lines().any(|line| line.trim() == expected_ppid);
    let not_zombie = !status
        .lines()
        .any(|line| line.starts_with("State:") && line.contains('Z'));
    // SAFETY: kill(pid, 0) checks process existence without sending a signal.
    has_ppid && not_zombie && unsafe { libc::kill(pid as i32, 0) } == 0
}

#[cfg(not(target_os = "linux"))]
fn is_live_child(pid: u32) -> bool {
    // SAFETY: kill(pid, 0) checks process existence without sending a signal.
    pid > 1 && unsafe { libc::kill(pid as i32, 0) } == 0
}

fn non_health_inbounds(config: &Value) -> Option<Vec<&Value>> {
    Some(
        config
            .get("inbounds")?
            .as_array()?
            .iter()
            .filter(|ib| ib.get("tag").and_then(Value::as_str) != Some("routehub-vpn-health"))
            .collect(),
    )
}

fn handoff_xray_inbounds_compatible(
    adopted_cfg_path: &Path,
    expected_config: &Value,
    lan_mode: Option<&str>,
) -> bool {
    let Ok(bytes) = std::fs::read(adopted_cfg_path) else {
        return false;
    };
    let Ok(adopted_json) = serde_json::from_slice::<Value>(&bytes) else {
        return false;
    };
    let Some(adopted_inbounds) = non_health_inbounds(&adopted_json) else {
        return false;
    };
    let Some(expected_inbounds) = non_health_inbounds(expected_config) else {
        return false;
    };
    if adopted_json.get("policy") != expected_config.get("policy") {
        return false;
    }
    if lan_mode == Some("tproxy")
        && !adopted_inbounds
            .iter()
            .any(|ib| ib.get("tag").and_then(Value::as_str) == Some("lan-transparent-udp"))
    {
        return false;
    }
    adopted_inbounds == expected_inbounds
}

async fn apply_startup_zapret(
    zapret: &Zapret,
    handoff_active: bool,
    before: &Selected,
    after: &Selected,
) -> Result<()> {
    zapret.migrate_legacy_voice_ports();
    if handoff_active && after.zapret_active() {
        zapret.reload(before, after).await
    } else {
        zapret.select(before, after).await
    }
}

fn read_validated_handoff(path: &Path) -> Option<HandoffState> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).ok()?;
    // SAFETY: geteuid takes no arguments and returns current effective UID.
    let uid = unsafe { libc::geteuid() };
    if !meta.is_file()
        || meta.uid() != uid
        || meta.permissions().mode() & 0o077 != 0
        || meta.len() > 64 * 1024
    {
        return None;
    }
    let data = std::fs::read(path).ok()?;
    let state: HandoffState = serde_json::from_slice(&data).ok()?;
    if state.version != 1 || state.pid != std::process::id() {
        return None;
    }
    if process_start_stamp(state.pid) != Some(state.start_stamp) {
        return None;
    }
    let dir_meta = std::fs::symlink_metadata(&state.runtime_dir).ok()?;
    if !dir_meta.is_dir() || dir_meta.uid() != uid || dir_meta.permissions().mode() & 0o777 != 0o700
    {
        return None;
    }
    let _ = std::fs::remove_file(path);
    Some(state)
}

fn find_handoff() -> Option<HandoffState> {
    if let Some(path) = std::env::var_os("ROUTEHUB_HANDOFF").map(PathBuf::from)
        && let Some(state) = read_validated_handoff(&path)
    {
        return Some(state);
    }
    let root = std::env::temp_dir();
    let entries = std::fs::read_dir(root).ok()?;
    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with("routehub-rust-"))
        {
            let candidate = entry.path().join("handoff.json");
            if let Some(state) = read_validated_handoff(&candidate) {
                return Some(state);
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

fn resolve_handoff_binary(runtime_dir: &Path) -> Option<PathBuf> {
    let next = runtime_dir.join("routehub.next");
    if is_executable_file(&next) {
        return Some(next);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(raw) = exe.to_str()
            && let Some(stripped) = raw.strip_suffix(" (deleted)")
        {
            let candidate = PathBuf::from(stripped);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
        if is_executable_file(&exe) {
            return Some(exe);
        }
    }
    std::env::args_os()
        .next()
        .map(PathBuf::from)
        .filter(|path| path.is_absolute() && is_executable_file(path))
}

fn execve_handoff(binary: &Path, handoff_path: &Path) -> anyhow::Error {
    let Ok(c_bin) = CString::new(binary.as_os_str().as_bytes()) else {
        return anyhow::anyhow!("некорректный путь исполняемого файла для обновления");
    };
    let mut argv: Vec<CString> = std::env::args_os()
        .filter_map(|arg| CString::new(arg.as_bytes()).ok())
        .collect();
    if argv.is_empty() {
        argv.push(c_bin.clone());
    }
    let mut envp: Vec<CString> = std::env::vars_os()
        .filter(|(key, _)| key != "ROUTEHUB_HANDOFF")
        .filter_map(|(key, value)| {
            let mut combined = key.as_bytes().to_vec();
            combined.push(b'=');
            combined.extend_from_slice(value.as_bytes());
            CString::new(combined).ok()
        })
        .collect();
    let mut handoff_env = b"ROUTEHUB_HANDOFF=".to_vec();
    handoff_env.extend_from_slice(handoff_path.as_os_str().as_bytes());
    if let Ok(entry) = CString::new(handoff_env) {
        envp.push(entry);
    }
    let mut argv_ptrs: Vec<*const libc::c_char> = argv.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());
    let mut envp_ptrs: Vec<*const libc::c_char> = envp.iter().map(|s| s.as_ptr()).collect();
    envp_ptrs.push(std::ptr::null());
    // SAFETY: c_bin, argv_ptrs, and envp_ptrs are valid NUL-terminated arrays alive across execve.
    unsafe {
        libc::execve(c_bin.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
    }
    anyhow::Error::from(std::io::Error::last_os_error()).context("не удалось выполнить execve")
}

fn restore_handoff_selection(
    plan: &Plan,
    settings: &mut Option<Settings>,
    handoff: Option<&HandoffState>,
    allow_lan: bool,
    zapret: &Zapret,
) -> (Selected, Selected) {
    let mut selected = Selected::boot(plan, settings.as_ref());
    if plan.zapret {
        if let Some(settings) = settings.as_ref() {
            selected.youtube = settings.boot.zapret_youtube
                && zapret.has_strategy("youtube", &selected.youtube_strategy);
            selected.discord = settings.boot.zapret_discord
                && zapret.has_strategy("discord", &selected.discord_strategy);
        } else if allow_lan && let Some(services) = &plan.zapret_services {
            selected.youtube = services.youtube && zapret.has_strategy("youtube", "custom");
            selected.discord = services.discord && zapret.has_strategy("discord", "custom");
            selected.youtube_strategy = "custom".into();
            selected.discord_strategy = "custom".into();
        }
    }
    let Some(state) = handoff else {
        return (selected, Selected::default());
    };
    let has_profile = |id: &str| {
        !id.is_empty()
            && (plan.profiles.iter().any(|p| p.id == id)
                || plan.exit_groups.iter().any(|g| g.id == id))
    };
    if let Some(saved) = &state.selected {
        if has_profile(&saved.profile) {
            selected.profile = saved.profile.clone();
            selected.vpn = saved.vpn;
        } else {
            selected.vpn = false;
        }
        if !saved.youtube_strategy.is_empty() && zapret.is_strategy_known(&saved.youtube_strategy) {
            selected.youtube_strategy = saved.youtube_strategy.clone();
        }
        if !saved.discord_strategy.is_empty() && zapret.is_strategy_known(&saved.discord_strategy) {
            selected.discord_strategy = saved.discord_strategy.clone();
        }
        selected.youtube = plan.zapret
            && saved.youtube
            && zapret.has_strategy("youtube", &selected.youtube_strategy);
        selected.discord = plan.zapret
            && saved.discord
            && zapret.has_strategy("discord", &selected.discord_strategy);
    }
    if let Some(settings) = settings.as_mut() {
        if has_profile(&state.last_profile) {
            settings.last_profile = state.last_profile.clone();
        }
        if let Some(saved) = &state.selected {
            if !saved.youtube_strategy.is_empty()
                && zapret.is_strategy_known(&saved.youtube_strategy)
            {
                settings.youtube_strategy = saved.youtube_strategy.clone();
            }
            if !saved.discord_strategy.is_empty()
                && zapret.is_strategy_known(&saved.discord_strategy)
            {
                settings.discord_strategy = saved.discord_strategy.clone();
            }
        }
    }
    let zapret_before = if let Some(saved) = &state.selected {
        saved.clone()
    } else if state.zapret_active {
        Selected {
            youtube: selected.youtube || !selected.discord,
            discord: selected.discord,
            youtube_strategy: selected.youtube_strategy.clone(),
            discord_strategy: selected.discord_strategy.clone(),
            ..Default::default()
        }
    } else {
        Selected::default()
    };
    (selected, zapret_before)
}

fn can_adopt_handoff_xray(
    handoff: Option<&HandoffState>,
    awg_ports_empty: bool,
    live_check: impl Fn(u32) -> bool,
) -> bool {
    awg_ports_empty
        && handoff.is_some_and(|state| {
            state.xray_pid.is_some_and(live_check)
                && state.xray_config_path.as_ref().is_some_and(|p| p.exists())
        })
}

pub async fn serve(config: ServerConfig) -> Result<()> {
    let ServerConfig {
        plan,
        geo,
        engine,
        config,
        initial_key,
        allow_lan,
        helper_dir,
        dns_listen,
        log,
    } = config;
    let handoff = find_handoff();
    let mut capture = allow_lan
        .then(|| {
            if handoff.is_some() {
                crate::lan::Capture::new_handoff(&plan, &helper_dir)
            } else {
                crate::lan::Capture::new(&plan, &helper_dir)
            }
        })
        .transpose()?;
    let mut boot_lan_warning: Option<String> = None;
    let avoid = [
        plan.panel_port,
        plan.socks_port,
        plan.transparent.as_ref().map_or(0, |lan| lan.port),
        dns_listen.map_or(0, |address| address.port()),
    ];
    let (mut health, reservation) = match crate::vpn_health::Health::reserve(&avoid).await {
        Ok((health, reservation)) => (Some(Arc::new(health)), Some(reservation)),
        Err(_) => (None, None),
    };
    let address = plan.panel()?;
    let listener = TcpListener::bind(address).await?;
    let topology = crate::topology::TopologyCache::default();
    let inventory = inventory_for(&topology, &plan, allow_lan).await;
    let data_dir = config.parent().unwrap_or(Path::new(".")).to_path_buf();
    let zapret = Arc::new(Zapret::new(helper_dir.clone(), data_dir.clone()));
    let exit_groups = Arc::new(crate::exit_groups::ExitGroupManager::new());
    exit_groups.sync_plan(&plan, handoff.as_ref().map(|s| &s.exit_group_active));
    let active_groups = exit_groups.active_map();
    let mut settings = Settings::load(&config)?;
    let (mut selected, zapret_before) =
        restore_handoff_selection(&plan, &mut settings, handoff.as_ref(), allow_lan, &zapret);
    let mut prepared = selected.apply_with_groups(plan.clone(), &active_groups);
    // Prepare managed AWG pools BEFORE checking whether live Xray adoption is possible,
    // because active managed AWG requires starting a fresh Xray wired to the new local SOCKS port.
    let awg = crate::managed_awg::Pool::default()
        .prepare(&prepared, &selected)
        .await?;
    let skip_initial_pin =
        can_adopt_handoff_xray(handoff.as_ref(), awg.ports().is_empty(), is_live_child);
    let mut catalog_pin_pending = false;
    // On SIGUSR2 handoff adopting a live Xray process, skip slow catalog DNS pinning
    // so the panel and DNS daemon come back up immediately before routehub-dns watch trips.
    if !skip_initial_pin
        && let Err(err) = crate::subscriptions_api::pin_catalog_profiles(&mut prepared).await
    {
        catalog_pin_pending = true;
        prepared = selected.apply_with_groups(plan.clone(), &active_groups);
        if let Some(log) = &log {
            let _ = log.append(&format!(
                "Не удалось закрепить профили каталога при запуске: {err}"
            ));
        }
    }
    let settings = settings.unwrap_or_default();
    let engine = std::fs::canonicalize(engine)?;
    let runtime_dir = match &handoff {
        Some(state) => RuntimeDir::Adopted(state.runtime_dir.clone()),
        None => RuntimeDir::Temp(crate::runtime_dir::create()?),
    };
    let core_link = runtime_dir.path().join("xray-active");
    repoint_core(&core_link, &engine)?;
    let mut version = if let Some(state) = handoff.as_ref().filter(|s| !s.xray_version.is_empty()) {
        state.xray_version.clone()
    } else {
        xray::version(&engine).await
    };
    let initial_revision = new_revision()?;
    let rev_dir = data_dir.join("revisions");
    let revision_number = match transaction::init_index(&rev_dir, &config, &plan, &initial_revision)
    {
        Ok(rev_index) => rev_index.active.seq,
        Err(err) => {
            let msg = format!("Предупреждение: не удалось инициализировать индекс ревизий: {err}");
            eprintln!("{msg}");
            if let Some(log) = &log {
                let _ = log.append(&msg);
            }
            transaction::fallback_revision_number(&rev_dir)
        }
    };
    let mut published = publish(
        plan,
        &selected,
        &version,
        &settings.boot,
        initial_revision,
        revision_number,
        inventory.clone(),
        Arc::new(geo),
        &active_groups,
    )?;
    let access_log_path = runtime_dir.path().join(crate::hit_log::ACCESS_LOG_FILENAME);
    let mut compiled = xray::compile_runtime(
        &prepared,
        allow_lan,
        &published.policy,
        &awg.ports(),
        &published.geo,
    )?;
    xray::set_access_log(&mut compiled.json, &access_log_path);

    let socks = published.plan.socks();
    if let Err(err) =
        apply_startup_zapret(&zapret, handoff.is_some(), &zapret_before, &selected).await
    {
        if let Some(log) = &log {
            let _ = log.append(&err.to_string());
        }
        selected.youtube = false;
        selected.discord = false;
        published = publish(
            published.plan,
            &selected,
            &version,
            &settings.boot,
            published.revision,
            published.revision_number,
            inventory,
            published.geo,
            &active_groups,
        )?;
        compiled = xray::compile_runtime(
            &selected.apply_with_groups(prepared.clone(), &active_groups),
            allow_lan,
            &published.policy,
            &awg.ports(),
            &published.geo,
        )?;
        xray::set_access_log(&mut compiled.json, &access_log_path);
    }
    if let Some(health) = &health {
        health.append_config(&mut compiled.json, &prepared)?;
    }
    let mut adopted_result: Option<(xray::Engine, [u8; 32], Option<PathBuf>)> = None;
    let active_lan_mode = capture.as_ref().map(|c| c.name());
    if let Some(state) = &handoff
        && awg.ports().is_empty()
        && let (Some(xray_pid), Some(cfg_path)) = (state.xray_pid, state.xray_config_path.as_ref())
        && is_live_child(xray_pid)
        && cfg_path.exists()
        && handoff_xray_inbounds_compatible(cfg_path, &compiled.json, active_lan_mode)
        && let Ok(adopted_cfg) =
            xray::ConfigFile::adopt(cfg_path.clone(), state.xray_assets.clone())
        && let Ok(adopted_digest) = adopted_cfg.fingerprint()
    {
        if let Some(managed_path) = state
            .managed_core_path
            .as_ref()
            .filter(|path| path.exists())
        {
            let _ = repoint_core(&core_link, managed_path);
        }
        if !state.xray_version.is_empty() {
            version = state.xray_version.clone();
        }
        if let Some(capture) = &capture
            && state.capture_active
        {
            let _ = capture.refresh().await;
        }
        let engine_instance =
            xray::Engine::adopt(xray_pid, adopted_cfg, state.routing_api_dir.clone());
        adopted_result = Some((
            engine_instance,
            adopted_digest,
            state.managed_core_path.clone(),
        ));
    }
    let (xray, compiled_digest, managed, handoff_managed_path, capture_activated, xray_core_meta) =
        if let Some((adopted_engine, adopted_digest, managed_path)) = adopted_result {
            drop(compiled);
            drop(prepared);
            drop(reservation);
            let adopted_capture =
                capture.is_some() && handoff.as_ref().is_some_and(|state| state.capture_active);
            if let Some(state) = &handoff {
                health = crate::vpn_health::Health::from_adopted(
                    state.health_port,
                    state.health_user.clone(),
                    state.health_pass.clone(),
                )
                .map(Arc::new);
            }
            let managed_active = managed_path.as_ref().is_some_and(|p| p.exists());
            let managed_tmp_bytes = managed_path
                .as_ref()
                .and_then(|p| std::fs::symlink_metadata(p).ok())
                .filter(|m| m.is_file())
                .map_or(0, |m| m.len());
            let mut system_version = handoff
                .as_ref()
                .and_then(|s| s.system_xray_version.clone())
                .or_else(|| (!managed_active && !version.is_empty()).then(|| version.clone()));
            if managed_active && system_version.is_none() {
                let probed = xray::version(&engine).await;
                if !probed.is_empty() {
                    system_version = Some(probed);
                }
            }
            let managed_version = handoff
                .as_ref()
                .and_then(|s| s.managed_xray_version.clone())
                .or_else(|| (managed_active && !version.is_empty()).then(|| version.clone()));
            let xray_core_meta = core_store::XrayCoreMeta {
                system_version,
                managed_version,
                managed_active,
                managed_tmp_bytes,
            };
            (
                adopted_engine,
                adopted_digest,
                None,
                managed_path,
                adopted_capture,
                xray_core_meta,
            )
        } else {
            if skip_initial_pin {
                // Handoff adoption failed (e.g. ConfigFile::adopt error): pin catalog profiles
                // now and recompile Xray config before cold-starting Xray.
                let mut re_prepared =
                    selected.apply_with_groups(published.plan.clone(), &active_groups);
                if let Err(err) =
                    crate::subscriptions_api::pin_catalog_profiles(&mut re_prepared).await
                {
                    catalog_pin_pending = true;
                    re_prepared =
                        selected.apply_with_groups(published.plan.clone(), &active_groups);
                    if let Some(log) = &log {
                        let _ = log.append(&format!(
                            "Не удалось закрепить профили каталога при холодном старте: {err}"
                        ));
                    }
                }
                compiled = xray::compile_runtime(
                    &re_prepared,
                    allow_lan,
                    &published.policy,
                    &awg.ports(),
                    &published.geo,
                )?;
                xray::set_access_log(&mut compiled.json, &access_log_path);
                if let Some(health) = &health {
                    health.append_config(&mut compiled.json, &re_prepared)?;
                }
            }
            if let Some(state) = &handoff {
                if let Some(xray_pid) = state.xray_pid.filter(|&pid| is_live_child(pid)) {
                    xray::stop_adopted_child(xray_pid).await;
                }
                if let Some(capture) = &capture
                    && state.capture_active
                {
                    let _ = capture.cleanup().await;
                }
            }
            let xray_config = compiled.write(runtime_dir.path(), &published.geo, None)?;
            let mut compiled_digest = xray_config.fingerprint()?;
            drop(compiled);
            drop(prepared);
            let (mut managed, mut xray_core_meta) = match core_store::restore(
                &config,
                runtime_dir.path(),
                &engine,
                &version,
                &xray_config,
            )
            .await
            {
                Ok(outcome) => (outcome.managed, outcome.meta),
                Err(err) => {
                    if let Some(log) = &log {
                        let _ = log.append(&err.to_string());
                    }
                    (
                        None,
                        core_store::XrayCoreMeta {
                            system_version: (!version.is_empty()).then(|| version.clone()),
                            ..Default::default()
                        },
                    )
                }
            };
            if let Some(candidate) = &managed {
                repoint_core(&core_link, candidate.path())?;
            }
            drop(reservation);
            let xray = async {
                xray::check(&core_link, &xray_config).await?;
                if let Some(candidate) = &managed {
                    let candidate_config = xray::private_copy(&xray_config)?;
                    match initial_engine(
                        &core_link,
                        candidate_config,
                        socks,
                        capture.as_ref(),
                        candidate.version(),
                    )
                    .await
                    {
                        Ok(instance) => {
                            version = candidate.version().to_owned();
                            return Ok(instance);
                        }
                        Err(err) => {
                            if let Some(log) = &log {
                                let _ = log.append(&err.to_string());
                            }
                            repoint_core(&core_link, &engine)?;
                            managed = None;
                            xray_core_meta.managed_active = false;
                            xray_core_meta.managed_tmp_bytes = 0;
                        }
                    }
                }
                initial_engine(&core_link, xray_config, socks, capture.as_ref(), &version).await
            }
            .await;
            let (xray, next_capture, next_digest, next_warning) = boot_lan_fallback(
                xray,
                capture,
                compiled_digest,
                &published,
                &selected,
                &active_groups,
                &awg.ports(),
                &helper_dir,
                &core_link,
                runtime_dir.path(),
                &access_log_path,
                health.as_ref(),
                socks,
                &version,
                log.as_deref(),
            )
            .await;
            capture = next_capture;
            compiled_digest = next_digest;
            boot_lan_warning = next_warning;
            let xray = match xray {
                Ok(engine) => engine,
                Err(err) => {
                    let _ = zapret.select(&selected, &Selected::default()).await;
                    return Err(err);
                }
            };
            (
                xray,
                compiled_digest,
                managed,
                None,
                capture.is_some(),
                xray_core_meta,
            )
        };
    if version.is_empty() {
        published
            .runtime
            .as_object_mut()
            .map(|value| value.remove("xrayVersion"));
    } else {
        published.runtime["xrayVersion"] = json!(version);
    }
    let auth = Arc::new(Auth::new(
        config.with_file_name("panel-password.json"),
        initial_key,
    ));
    if let Some(state) = &handoff {
        auth.restore_sessions(&state.sessions);
    }
    let allowed = if address.ip().is_loopback() {
        "127.0.0.0/8".parse()?
    } else {
        published.plan.panel_network.parse()?
    };
    let lan_dns = (|| {
        let lan = published.plan.transparent.as_ref()?;
        crate::dns::LanDns::new(
            &helper_dir,
            &lan.interface,
            lan.source.parse().ok()?,
            published.plan.panel_host.parse().ok()?,
            dns_listen?.port(),
            allowed,
        )
    })();
    let dns_scope = if dns_listen.is_some_and(|address| address.ip().is_loopback()) {
        "127.0.0.0/8".parse()?
    } else {
        allowed
    };
    let handoff_dns_lan = handoff.as_ref().is_some_and(|s| s.dns_lan_active);
    // Critic B4: Initialize health.select(...) BEFORE DnsControl::start(...) so DNS-over-VPN
    // probes have an active SOCKS5 credential/channel immediately on startup!
    if let Some(health) = &health {
        health.select(Some((&selected, &published.plan)));
    }
    let dns = match crate::dns::DnsControl::start(
        data_dir.clone(),
        dns_listen,
        dns_scope,
        lan_dns,
        health.clone(),
        handoff_dns_lan,
        published.plan.extra_segments.clone(),
    )
    .await
    {
        Ok(dns) => dns,
        Err(error) => {
            if let Some(capture) = &capture {
                let _ = capture.cleanup().await;
            }
            let _ = zapret.select(&selected, &Selected::default()).await;
            let _ = xray.stop().await;
            return Err(error);
        }
    };
    dns.update_policy(published.policy.clone());
    let mut status = json!({"socks":socks.to_string(),"lan":capture_activated,"zapret":false,"panel":format!("http://{address}"),
        "version":env!("CARGO_PKG_VERSION"),"startedAt":Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos,true),
        "canEdit":auth.can_edit()});
    if capture_activated && let Some(capture) = capture.as_ref() {
        status["lanMode"] = json!(capture.name());
    }
    let (updates, receiver) = mpsc::channel(4);
    let (alerts, alerts_rx) = crate::alerts::AlertDispatcher::load(&data_dir);
    let telemetry = Arc::new(crate::telemetry::Telemetry::with_alerts(
        data_dir.clone(),
        Some(alerts.clone()),
    ));
    telemetry.set_xray_pid(xray.pid());
    let hit_log_pending = !xray.config_file().has_access_log()
        && !handoff.as_ref().is_some_and(|s| s.access_log_enabled);
    let hit_log = Arc::new(crate::hit_log::HitLog::new(
        access_log_path,
        hit_log_pending,
    ));
    let diagnostics = crate::diagnostics_api::Diagnostics::default();
    if let Some(warning) = boot_lan_warning {
        diagnostics.event(
            "network",
            "warn",
            "RouteHub",
            "Резервный запуск перехвата LAN",
            &warning,
        );
    }
    if catalog_pin_pending {
        diagnostics.event(
            "engine",
            "warn",
            "RouteHub",
            "Отложенная подготовка профилей",
            "Не удалось подтвердить адреса профилей каталога при старте; повтор в фоне.",
        );
    }
    let storage = crate::storage::StorageState::load(&data_dir);
    let initial_lan_mode = if capture_activated {
        capture
            .as_ref()
            .map(|c| c.name().to_owned())
            .unwrap_or_default()
    } else {
        String::new()
    };
    let app = Arc::new(App {
        authority: address.to_string(),
        allowed,
        auth,
        state: RwLock::new(Arc::new(published)),
        status,
        log: log.clone(),
        data_dir,
        config_path: config.clone(),
        helper_dir,
        topology,
        capture_active: capture_activated,
        effective_lan_mode: RwLock::new(initial_lan_mode),
        lan_trial_view: RwLock::new(None),
        telemetry: telemetry.clone(),
        zapret,
        health: health.clone(),
        engine_path: core_link,
        updates,
        subscriptions: Default::default(),
        core_runtime_dir: runtime_dir.path().to_path_buf(),
        cores: Default::default(),
        updater: Default::default(),
        storage,
        diagnostics,
        hit_log,
        tproxy_probe: RwLock::new(None),
        dns,
        xray_core_meta: RwLock::new(xray_core_meta),
        managed_awg_ports: RwLock::new(awg.ports()),
        geo_slot: tokio::sync::Semaphore::new(1),
        exit_groups,
        alerts: alerts.clone(),
        backup_slot: tokio::sync::Semaphore::new(1),
    });
    let routes = Router::new()
        .route(
            "/",
            get(|| async { asset(HTML, "text/html; charset=utf-8") }),
        )
        .route(
            "/legacy",
            get(|| async { asset(LEGACY, "text/html; charset=utf-8") }),
        )
        .route(
            "/panel-traffic.js",
            get(|| async { asset(TRAFFIC_JS, "text/javascript; charset=utf-8") }),
        )
        .route(
            "/api/status",
            get(|State(app): State<Arc<App>>| async move {
                let mut status = app.status.clone();
                let snapshot = app.snapshot();
                status["zapret"] = json!(
                    snapshot.runtime["zapret"]["youtube"]["enabled"] == true
                        || snapshot.runtime["zapret"]["discord"]["enabled"] == true
                );
                let eff_mode = app.effective_lan_mode();
                if !eff_mode.is_empty() {
                    status["lanMode"] = json!(eff_mode);
                }
                Json(status)
            }),
        )
        .route(
            "/api/plan",
            get(|State(app): State<Arc<App>>| async move {
                public_response(app.snapshot().public.clone())
            })
            .put(edit_plan),
        )
        .route(
            "/api/runtime",
            get(|State(app): State<Arc<App>>| async move { Json(app.runtime_view().await) }),
        )
        .route("/api/evaluate", post(evaluate))
        .route("/api/geoip/update", post(geo_update))
        .route("/api/runtime/vpn", axum::routing::put(set_vpn))
        .route(
            "/api/runtime/exit-group",
            axum::routing::put(set_exit_group),
        )
        .route("/api/panel/vpn-history", get(vpn_history))
        .route("/api/dns", get(dns_status).put(dns_apply))
        .route("/api/dns/test", post(dns_test))
        .route("/api/dns/blocklist/refresh", post(dns_blocklist_refresh))
        .route("/api/dns/log", get(dns_log))
        .route("/api/dns/log/clear", post(dns_log_clear))
        .route("/api/panel/capabilities", get(capabilities))
        .route(
            "/api/geoip",
            get(|State(app): State<Arc<App>>| async move {
                let snapshot = app.snapshot();
                Json(json!({"sources":snapshot.geo.status()}))
            }),
        )
        .route("/api/runtime/boot", axum::routing::put(set_boot))
        .route("/api/runtime/zapret", axum::routing::put(set_zapret))
        .route("/api/runtime/zapret/auto", post(zapret_auto))
        .route("/api/zapret/check", post(zapret_test))
        .route("/api/runtime/boot/check", post(boot_check))
        .route(
            "/api/panel/session",
            get(session).post(session).put(session).delete(session),
        )
        .route("/api/panel/password", axum::routing::put(session))
        .route(
            "/api/panel/log-storage",
            get(|State(app): State<Arc<App>>| async move {
                Json(
                    app.log
                        .as_ref()
                        .map_or_else(LogStorage::disabled, |log| log.status()),
                )
            }),
        )
        .route("/api/panel/logs", get(panel_logs))
        .route("/api/panel/revisions", get(revisions))
        .route("/api/panel/revisions/restore", post(restore_revision))
        .route("/api/panel/rules/quick-domain", post(quick_domain))
        .route("/api/panel/apply/preview", post(preview_plan))
        .route("/api/panel/saved-checks/results", get(saved_check_results))
        .route("/api/backup", post(backup))
        .route("/api/panel/router-resources", get(resources))
        .route("/api/devices", get(devices))
        .route(
            "/api/network/extra-segments",
            get(get_extra_segments).put(put_extra_segments),
        )
        .route("/api/network/tproxy-probe", post(post_tproxy_probe))
        .route(
            "/api/panel/topology",
            get(|State(app): State<Arc<App>>| async move {
                Json(
                    app.topology
                        .snapshot(&app.snapshot().plan, app.capture_active)
                        .await,
                )
            }),
        )
        .route(
            "/api/traffic",
            get(|State(app): State<Arc<App>>| async move { Json(app.telemetry.traffic()) }),
        )
        .merge(crate::subscriptions_api::router())
        .merge(crate::imports_api::router())
        .merge(crate::diagnostics_api::router())
        .merge(crate::core_api::router())
        .merge(crate::updater::router())
        .merge(crate::storage::router())
        .merge(crate::alerts::router())
        .merge(crate::backup::router())
        .merge(crate::lan_mode_api::router())
        .merge(crate::zapret_api::router())
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(
            app.clone(),
            crate::diagnostics_api::audit,
        ))
        .layer(middleware::from_fn_with_state(app.clone(), boundary))
        .with_state(app.clone());
    let msg = format!("RouteHub готов, панель {address}, SOCKS {socks}");
    if log.as_ref().is_none_or(|log| log.append(&msg).is_err()) {
        eprintln!("{msg}");
    }
    let (http_stop_tx, http_stop_rx) = oneshot::channel::<()>();
    let server = std::future::IntoFuture::into_future(
        axum::serve(
            listener,
            routes.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = shutdown() => {},
                _ = http_stop_rx => {},
            }
        }),
    );
    let mut server = std::pin::pin!(server);
    let refresh = crate::subscriptions_api::schedule(app.clone());
    let geo_refresh = watch_geo(app.clone());
    let storage_cleanup = crate::storage::watch_storage_cleanup(app.clone());
    let telemetry_run = telemetry.run();
    let _startup_confirm = tokio::spawn(crate::updater::confirm_startup(app.clone()));
    let last_config = xray::private_copy(xray.config_file()).ok();
    let handoff_app = app.clone();
    let mut worker = Worker {
        app,
        config,
        receiver,
        engine: Some(xray),
        last_config,
        digest: compiled_digest,
        selected,
        settings,
        version,
        socks,
        capture,
        capture_activated,
        pending_lan_trial: None,
        awg,
        managed,
        handoff_managed_path,
        catalog_pin_pending,
        backoff_step: 0,
        _runtime_dir: runtime_dir,
    };
    let refresh = async {
        refresh.await;
        std::future::pending::<()>().await
    };
    let alerts_for_health = Some(alerts.clone());
    let health_for_alerts = health.clone();
    let health_worker = async {
        if let Some(health) = health {
            health.run(alerts_for_health).await;
        }
        std::future::pending::<()>().await
    };
    let alerts_worker = async {
        alerts.run(alerts_rx, health_for_alerts).await;
        std::future::pending::<()>().await
    };
    let exit_group_prober = crate::exit_groups::run_prober(handoff_app.clone());
    let hit_log_tailer = crate::hit_log::run_tailer(handoff_app.clone());
    let profile_unpause = watch_profile_unpause(handoff_app.clone());
    let mut refresh = std::pin::pin!(refresh);
    let mut health_worker = std::pin::pin!(health_worker);
    let mut alerts_worker = std::pin::pin!(alerts_worker);
    let mut exit_group_prober = std::pin::pin!(exit_group_prober);
    let mut hit_log_tailer = std::pin::pin!(hit_log_tailer);
    let mut profile_unpause = std::pin::pin!(profile_unpause);
    let mut geo_refresh = std::pin::pin!(geo_refresh);
    let mut storage_cleanup = std::pin::pin!(storage_cleanup);
    let mut telemetry_run = std::pin::pin!(telemetry_run);
    let (stop, stopping) = oneshot::channel::<ShutdownAction>();
    let mut task = tokio::spawn(async move {
        let outcome = run_transactions(&mut worker, stopping).await;
        if worker.pending_lan_trial.is_some() {
            let _ = worker
                .rollback_lan_mode_internal(
                    "Автоматический откат неподтверждённого переключения режима LAN при остановке/перезапуске",
                )
                .await;
        }
        if matches!(outcome, Ok(ShutdownAction::Handoff)) {
            // Critic M1: Unconditional cleanup of any parallel Zapret trial on SIGUSR2.
            let _ = worker.app.zapret.cleanup_trial().await;
            let dns_lan_active = serde_json::to_value(worker.app.dns.snapshot().await)
                .ok()
                .and_then(|v| v["lanActive"].as_bool())
                .unwrap_or(false);
            let access_log_enabled = worker
                .engine
                .as_ref()
                .is_some_and(|e| e.config_file().has_access_log());
            let engine_handoff = worker.engine.take().map(xray::Engine::into_handoff);
            let managed_core_path = worker
                .managed
                .take()
                .map(|managed| {
                    let path = managed.path().to_path_buf();
                    std::mem::forget(managed);
                    path
                })
                .or_else(|| worker.handoff_managed_path.take());
            std::mem::forget(worker.last_config.take());
            let runtime_dir_path = std::mem::replace(
                &mut worker._runtime_dir,
                RuntimeDir::Adopted(PathBuf::new()),
            )
            .forget();
            let pid = std::process::id();
            let handoff_path = runtime_dir_path.join("handoff.json");
            let (health_port, health_user, health_pass) = worker
                .app
                .health
                .as_ref()
                .map(|h| {
                    let (port, user, pass) = h.credentials();
                    (port, user.to_owned(), pass.to_owned())
                })
                .unwrap_or_default();
            let xray_meta = worker.app.xray_core_meta();
            let state = HandoffState {
                version: 1,
                pid,
                start_stamp: process_start_stamp(pid).unwrap_or(1),
                runtime_dir: runtime_dir_path,
                xray_pid: engine_handoff.as_ref().and_then(|e| e.pid),
                xray_config_path: engine_handoff.as_ref().map(|e| e.config_path.clone()),
                xray_assets: engine_handoff.as_ref().and_then(|e| e.assets.clone()),
                routing_api_dir: engine_handoff
                    .as_ref()
                    .and_then(|e| e.routing_api_dir.clone()),
                xray_version: worker.version.clone(),
                capture_active: worker.capture_activated,
                dns_lan_active,
                zapret_active: worker.selected.zapret_active(),
                managed_core_path,
                system_xray_version: xray_meta.system_version,
                managed_xray_version: xray_meta.managed_version,
                health_port,
                health_user,
                health_pass,
                selected: Some(worker.selected.clone()),
                last_profile: worker.settings.last_profile.clone(),
                sessions: worker.app.auth.export_sessions(),
                exit_group_active: worker.app.exit_groups.active_map(),
                access_log_enabled,
            };
            return Ok(TaskOutcome::Handoff(HandoffBundle {
                state,
                handoff_path,
            }));
        }
        worker.app.dns.shutdown().await;
        let _ = worker.app.zapret.cleanup_trial().await;
        let zapret = worker
            .app
            .zapret
            .select(&worker.selected, &Selected::default())
            .await;
        let capture = if let Some(capture) = &worker.capture {
            capture.cleanup().await
        } else {
            Ok(())
        };
        let engine = if let Some(engine) = worker.engine.take() {
            engine.stop().await
        } else {
            Ok(())
        };
        outcome
            .map(|_| ())
            .and(zapret)
            .and(capture)
            .and(engine)
            .map(|_| TaskOutcome::Stopped)
    });
    let mut sigusr2 =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined2())?;
    let mut handoff_binary: Option<PathBuf> = None;
    let server_result: Result<()> = loop {
        tokio::select! {
            _ = &mut health_worker => unreachable!(),
            _ = &mut alerts_worker => unreachable!(),
            _ = &mut exit_group_prober => unreachable!(),
            _ = &mut hit_log_tailer => unreachable!(),
            _ = &mut profile_unpause => unreachable!(),
            _ = &mut geo_refresh => unreachable!(),
            _ = &mut storage_cleanup => unreachable!(),
            _ = &mut refresh => unreachable!(),
            _ = &mut telemetry_run => unreachable!(),
            _ = sigusr2.recv() => {
                if let Some(binary) = resolve_handoff_binary(&handoff_app.core_runtime_dir) {
                    handoff_binary = Some(binary);
                    let _ = http_stop_tx.send(());
                    break (&mut server).await.map_err(anyhow::Error::from);
                }
                if let Some(log) = &handoff_app.log {
                    let _ = log.append("SIGUSR2: не найден исполняемый файл для обновления без остановки");
                }
            }
            result = &mut server => break result.map_err(anyhow::Error::from),
            result = &mut task => return result?.and_then(|_| Ok(())),
        }
    };
    if let Some(binary) = handoff_binary {
        let _ = stop.send(ShutdownAction::Handoff);
        if let TaskOutcome::Handoff(bundle) = task.await?? {
            if let Ok(pending) = transaction::stage(&bundle.handoff_path, &bundle.state)
                && pending.persist(&bundle.handoff_path).is_ok()
            {
                let err = execve_handoff(&binary, &bundle.handoff_path);
                let _ = std::fs::remove_file(&bundle.handoff_path);
                return Err(err);
            }
            anyhow::bail!("не удалось сохранить состояние передачи управления");
        }
        return Ok(());
    }
    let _ = stop.send(ShutdownAction::Stop);
    server_result.and(task.await??.into_unit())
}

#[allow(clippy::too_many_arguments)]
async fn boot_lan_fallback(
    mut xray: Result<xray::Engine>,
    mut capture: Option<crate::lan::Capture>,
    mut compiled_digest: [u8; 32],
    published: &Published,
    selected: &Selected,
    active_groups: &std::collections::HashMap<String, String>,
    awg_ports: &std::collections::HashMap<String, u16>,
    helper_dir: &Path,
    core_link: &Path,
    runtime_dir: &Path,
    access_log_path: &Path,
    health: Option<&Arc<crate::vpn_health::Health>>,
    socks: SocketAddr,
    version: &str,
    log: Option<&crate::storage::Log>,
) -> (
    Result<xray::Engine>,
    Option<crate::lan::Capture>,
    [u8; 32],
    Option<String>,
) {
    let mut boot_lan_warning: Option<String> = None;
    if let Err(tproxy_err) = &xray
        && capture.as_ref().is_some_and(|c| c.name() == "tproxy")
    {
        let msg = format!(
            "Не удалось активировать TPROXY при старте ({tproxy_err}); автоматический откат на redirect-tcp"
        );
        if let Some(log) = log {
            let _ = log.append(&msg);
        }
        if let Some(prev) = &capture {
            let _ = prev.cleanup().await;
        }
        #[cfg(test)]
        let fallback_cap =
            crate::lan::Capture::for_mode_test(&published.plan, helper_dir, "redirect-tcp", false);
        #[cfg(not(test))]
        let fallback_cap =
            crate::lan::Capture::for_mode(&published.plan, helper_dir, "redirect-tcp", false);
        if let Ok(fallback_capture) = fallback_cap {
            let mut fb_plan = selected.apply_with_groups(published.plan.clone(), active_groups);
            if let Some(transparent) = fb_plan.transparent.as_mut() {
                transparent.mode = "redirect-tcp".to_owned();
            }
            if let Ok(mut fb_compiled) =
                xray::compile_runtime(&fb_plan, true, &published.policy, awg_ports, &published.geo)
            {
                xray::set_access_log(&mut fb_compiled.json, access_log_path);
                let health_ok =
                    health.map_or(Ok(()), |h| h.append_config(&mut fb_compiled.json, &fb_plan));
                if health_ok.is_ok()
                    && let Ok(fb_cfg) = fb_compiled.write(runtime_dir, &published.geo, None)
                    && let Ok(fb_digest) = fb_cfg.fingerprint()
                {
                    let fb_result =
                        initial_engine(core_link, fb_cfg, socks, Some(&fallback_capture), version)
                            .await;
                    if fb_result.is_ok() {
                        capture = Some(fallback_capture);
                        compiled_digest = fb_digest;
                        boot_lan_warning = Some(msg);
                        xray = fb_result;
                    } else {
                        let _ = fallback_capture.cleanup().await;
                    }
                }
            }
        }
    }
    if let Err(cap_err) = &xray
        && capture.is_some()
    {
        let msg = format!(
            "Не удалось активировать перехват LAN при старте ({cap_err}); панель запущена без перехвата LAN"
        );
        if let Some(log) = log {
            let _ = log.append(&msg);
        }
        if let Some(prev) = capture.take() {
            let _ = prev.cleanup().await;
        }
        let nc_plan = selected.apply_with_groups(published.plan.clone(), active_groups);
        if let Ok(mut nc_compiled) = xray::compile_runtime(
            &nc_plan,
            false,
            &published.policy,
            awg_ports,
            &published.geo,
        ) {
            xray::set_access_log(&mut nc_compiled.json, access_log_path);
            let health_ok =
                health.map_or(Ok(()), |h| h.append_config(&mut nc_compiled.json, &nc_plan));
            if health_ok.is_ok()
                && let Ok(nc_cfg) = nc_compiled.write(runtime_dir, &published.geo, None)
                && let Ok(nc_digest) = nc_cfg.fingerprint()
            {
                let nc_result = initial_engine(core_link, nc_cfg, socks, None, version).await;
                if nc_result.is_ok() {
                    compiled_digest = nc_digest;
                    boot_lan_warning = Some(msg);
                    xray = nc_result;
                }
            }
        }
    }
    (xray, capture, compiled_digest, boot_lan_warning)
}

async fn initial_engine(
    path: &Path,
    config: xray::ConfigFile,
    socks: SocketAddr,
    capture: Option<&crate::lan::Capture>,
    version: &str,
) -> Result<xray::Engine> {
    let Some(capture) = capture else {
        return xray::Engine::start(path.to_owned(), config, socks, version).await;
    };
    capture.prepare().await?;
    let engine = xray::Engine::start(path.to_owned(), config, socks, version).await;
    match engine {
        Ok(engine) => {
            if let Err(error) = capture
                .activate(engine.pid().context("ядро Xray завершилось")?)
                .await
            {
                let _ = capture.cleanup().await;
                let _ = engine.stop().await;
                return Err(error);
            }
            Ok(engine)
        }
        Err(error) => {
            let _ = capture.cleanup().await;
            Err(error)
        }
    }
}

async fn inventory_for(
    topology: &crate::topology::TopologyCache,
    plan: &Plan,
    capture: bool,
) -> Option<Vec<Binding>> {
    if !capture {
        return None;
    }
    Some(
        topology
            .snapshot(plan, true)
            .await
            .neighbors()
            .iter()
            .map(|neighbor| Binding {
                mac: neighbor.mac.clone(),
                address: neighbor.address.clone(),
                fixed: neighbor.fixed,
            })
            .collect(),
    )
}

fn new_revision() -> Result<String> {
    let mut entropy = [0u8; 16];
    getrandom::fill(&mut entropy)
        .map_err(|err| anyhow::anyhow!("не удалось создать ревизию: {err}"))?;
    Ok(hex::encode(entropy))
}

#[allow(clippy::too_many_arguments)]
fn publish(
    mut plan: Plan,
    selected: &Selected,
    version: &str,
    boot: &crate::runtime::Boot,
    revision: String,
    revision_number: u64,
    inventory: Option<Vec<Binding>>,
    geo: Arc<GeoCache>,
    active_groups: &std::collections::HashMap<String, String>,
) -> Result<Published> {
    plan.exit_group_active = active_groups.clone();
    let capture = inventory.is_some();
    let configured = Arc::new(plan.policy(capture, inventory.clone(), &geo)?);
    let policy = if selected.changes_policy(&plan) {
        Arc::new(
            selected
                .apply_with_groups(plan.clone(), active_groups)
                .policy(capture, inventory, &geo)?,
        )
    } else {
        configured.clone()
    };
    let public = public_plan(&plan, &revision, revision_number)?;
    let runtime = selected.state(version, &plan, boot, capture);
    Ok(Published {
        plan,
        revision,
        revision_number,
        configured,
        policy,
        geo,
        public,
        runtime,
    })
}

struct Worker {
    app: Arc<App>,
    config: PathBuf,
    receiver: mpsc::Receiver<WorkerMessage>,
    engine: Option<xray::Engine>,
    last_config: Option<xray::ConfigFile>,
    digest: [u8; 32],
    selected: Selected,
    settings: Settings,
    version: String,
    socks: SocketAddr,
    capture: Option<crate::lan::Capture>,
    capture_activated: bool,
    pending_lan_trial: Option<crate::lan_mode_api::LanModeTrial>,
    awg: crate::managed_awg::Pool,
    managed: Option<ManagedCore>,
    handoff_managed_path: Option<PathBuf>,
    catalog_pin_pending: bool,
    backoff_step: usize,
    _runtime_dir: RuntimeDir,
}

const CRASH_BACKOFF_SECS: [u64; 4] = [1, 2, 5, 15];

async fn handle_worker_message(worker: &mut Worker, message: Option<WorkerMessage>) -> bool {
    match message {
        Some(WorkerMessage::Plan(change)) => {
            let PlanChange {
                expected,
                next,
                status_only,
                non_dataplane,
                meta,
                result,
            } = *change;
            let _ = result.send(
                worker
                    .apply(&expected, next, status_only, non_dataplane, meta)
                    .await,
            );
            true
        }
        Some(WorkerMessage::Runtime(change, result)) => {
            let _ = result.send(worker.change_runtime(change).await);
            true
        }
        Some(WorkerMessage::Core(candidate, result)) => {
            if let Err(err) = worker.trial_lock_error() {
                let _ = result.send(Err(err));
            } else {
                let _ = result.send(
                    worker
                        .change_core(candidate)
                        .await
                        .map_err(ServerError::apply),
                );
            }
            true
        }
        Some(WorkerMessage::GeoBatch(batch, force, result)) => {
            let _ = result.send(
                worker
                    .change_geo_batch(batch, force)
                    .await
                    .map_err(ServerError::apply),
            );
            true
        }
        Some(WorkerMessage::PruneRevisions(keep, result)) => {
            let history = worker.app.data_dir.join("revisions");
            let res = transaction::prune_keep(&history, keep).map_err(ServerError::apply);
            let _ = result.send(res);
            true
        }
        Some(WorkerMessage::ExitGroupSwitch(transition, result)) => {
            let _ = result.send(worker.switch_exit_group(transition).await);
            true
        }
        Some(WorkerMessage::CommitRestore {
            base_revision,
            plan,
            runtime,
            result,
        }) => {
            let _ = result.send(worker.commit_restore(&base_revision, *plan, runtime).await);
            true
        }
        Some(WorkerMessage::RollbackRestore { state, result }) => {
            let _ = result.send(worker.rollback_restore(*state).await);
            true
        }
        Some(WorkerMessage::SwitchLanMode(req, result)) => {
            let _ = result.send(worker.switch_lan_mode(req).await);
            true
        }
        Some(WorkerMessage::ConfirmLanMode(result)) => {
            let _ = result.send(worker.confirm_lan_mode().await);
            true
        }
        Some(WorkerMessage::RollbackLanMode(result)) => {
            let _ = result.send(worker.rollback_lan_mode().await);
            true
        }
        None => false,
    }
}

fn compute_next_active_groups(
    plan: &Plan,
    manager: &crate::exit_groups::ExitGroupManager,
) -> std::collections::HashMap<String, String> {
    let now_utc = Utc::now();
    let mut next_active_groups = manager.active_map();
    next_active_groups.retain(|id, member| {
        plan.exit_groups.iter().any(|g| {
            g.id == *id
                && (member == crate::exit_groups::FAIL_SENTINEL
                    || g.member_ids.iter().any(|m| m == member))
        })
    });
    for group in &plan.exit_groups {
        if let Some(pinned) = group.active_pin_at(now_utc) {
            next_active_groups.insert(group.id.clone(), pinned.to_owned());
        } else if group.mode == "manual" {
            if let Some(pref) = group.preferred_member() {
                next_active_groups.insert(group.id.clone(), pref.to_owned());
            }
        } else {
            next_active_groups
                .entry(group.id.clone())
                .or_insert_with(|| {
                    group
                        .preferred_member()
                        .unwrap_or(crate::exit_groups::FAIL_SENTINEL)
                        .to_owned()
                });
        }
    }
    next_active_groups
}

fn reconcile_restored_runtime(
    plan: &Plan,
    current_selected: &Selected,
    current_settings: &Settings,
    incoming_runtime: Option<&Settings>,
    zapret: &Zapret,
) -> (Selected, Settings) {
    let selectable = |id: &str| {
        !id.is_empty()
            && (plan
                .profiles
                .iter()
                .any(|p| p.id == id && !p.subscription_missing)
                || plan.exit_groups.iter().any(|g| g.id == id))
    };
    let first_selectable = || {
        if selectable(&plan.default_target) {
            plan.default_target.clone()
        } else {
            plan.profiles
                .iter()
                .find(|p| !p.subscription_missing)
                .map(|p| p.id.clone())
                .or_else(|| plan.exit_groups.first().map(|g| g.id.clone()))
                .unwrap_or_default()
        }
    };

    let mut next_settings = incoming_runtime
        .cloned()
        .unwrap_or_else(|| current_settings.clone());

    if !next_settings.boot.profile.is_empty() && !selectable(&next_settings.boot.profile) {
        let replacement = first_selectable();
        if replacement.is_empty() {
            next_settings.boot.profile.clear();
            next_settings.boot.vpn = false;
        } else {
            next_settings.boot.profile = replacement;
        }
    } else if next_settings.boot.vpn && next_settings.boot.profile.is_empty() {
        let replacement = first_selectable();
        if replacement.is_empty() {
            next_settings.boot.vpn = false;
        } else {
            next_settings.boot.profile = replacement;
        }
    }
    if !next_settings.last_profile.is_empty() && !selectable(&next_settings.last_profile) {
        next_settings.last_profile = if selectable(&next_settings.boot.profile) {
            next_settings.boot.profile.clone()
        } else {
            first_selectable()
        };
    }
    if !plan.zapret {
        next_settings.boot.zapret_youtube = false;
        next_settings.boot.zapret_discord = false;
    }

    let mut next_selected = if incoming_runtime.is_some() {
        let mut sel = Selected::boot(plan, Some(&next_settings));
        // Keep VPN active if either restored boot wants VPN OR live VPN was active and a target exists.
        if !sel.vpn && current_selected.vpn && selectable(&sel.profile) {
            sel.vpn = true;
        }
        sel
    } else {
        let mut sel = current_selected.clone();
        if !selectable(&sel.profile) {
            let replacement = if selectable(&next_settings.boot.profile) {
                next_settings.boot.profile.clone()
            } else {
                first_selectable()
            };
            sel.profile = replacement;
            if sel.profile.is_empty() {
                sel.vpn = false;
            }
        }
        sel
    };

    if !plan.zapret {
        next_selected.youtube = false;
        next_selected.discord = false;
    } else {
        next_selected.youtube = next_selected.youtube
            && zapret.has_strategy("youtube", &next_selected.youtube_strategy);
        next_selected.discord = next_selected.discord
            && zapret.has_strategy("discord", &next_selected.discord_strategy);
    }

    (next_selected, next_settings)
}

async fn run_transactions(
    worker: &mut Worker,
    mut stopping: oneshot::Receiver<ShutdownAction>,
) -> Result<ShutdownAction> {
    loop {
        let trial_deadline = worker
            .pending_lan_trial
            .as_ref()
            .map_or_else(tokio::time::Instant::now, |t| t.deadline);
        let has_trial = worker.pending_lan_trial.is_some();
        if let Some(engine) = worker.engine.as_mut() {
            let pin_delay = if worker.catalog_pin_pending {
                Duration::from_secs(15)
            } else {
                Duration::from_secs(86_400)
            };
            tokio::select! {
                action = &mut stopping => {
                    return Ok(action.unwrap_or(ShutdownAction::Stop));
                }
                _ = tokio::time::sleep_until(trial_deadline), if has_trial => {
                    let _ = worker
                        .rollback_lan_mode_internal(
                            "Время подтверждения TPROXY истекло — выполнен автоматический откат",
                        )
                        .await;
                }
                state = engine.wait() => {
                    let msg = match state {
                        Ok(status) => format!("ядро Xray завершилось: {status}"),
                        Err(err) => format!("ошибка ожидания ядра Xray: {err}"),
                    };
                    if let Some(log) = &worker.app.log {
                        let _ = log.append(&msg);
                    }
                    worker.app.diagnostics.event(
                        "engine",
                        "error",
                        "Xray",
                        "Ядро Xray завершилось",
                        &msg,
                    );
                    worker.app.alerts.notify(
                        crate::alerts::AlertKind::XrayCrash,
                        "Ядро Xray завершилось",
                        &msg,
                    );
                    worker.app.telemetry.set_xray_pid(None);
                    if let Some(previous) = worker.engine.take()
                        && let Ok(cfg) = previous.stop_for_restart().await
                    {
                        worker.last_config = Some(cfg);
                    }
                }
                _ = tokio::time::sleep(pin_delay), if worker.catalog_pin_pending => {
                    worker.retry_catalog_pin().await;
                }
                message = worker.receiver.recv() => {
                    if !handle_worker_message(worker, message).await {
                        return Ok(ShutdownAction::Stop);
                    }
                }
            }
        } else {
            let delay = Duration::from_secs(
                CRASH_BACKOFF_SECS[worker.backoff_step.min(CRASH_BACKOFF_SECS.len() - 1)],
            );
            tokio::select! {
                action = &mut stopping => {
                    return Ok(action.unwrap_or(ShutdownAction::Stop));
                }
                _ = tokio::time::sleep_until(trial_deadline), if has_trial => {
                    let _ = worker
                        .rollback_lan_mode_internal(
                            "Время подтверждения TPROXY истекло — выполнен автоматический откат",
                        )
                        .await;
                }
                _ = tokio::time::sleep(delay) => {
                    match worker.recover_engine().await {
                        Ok(()) => {
                            worker.backoff_step = 0;
                            if let Some(log) = &worker.app.log {
                                let _ = log.append("Ядро Xray перезапущено после сбоя");
                            }
                            worker.app.diagnostics.event(
                                "engine",
                                "info",
                                "Xray",
                                "Ядро Xray восстановлено",
                                "",
                            );
                        }
                        Err(err) => {
                            worker.backoff_step =
                                (worker.backoff_step + 1).min(CRASH_BACKOFF_SECS.len() - 1);
                            let msg = format!("Не удалось перезапустить Xray: {err}");
                            if let Some(log) = &worker.app.log {
                                let _ = log.append(&msg);
                            }
                            worker.app.diagnostics.event(
                                "engine",
                                "warn",
                                "Xray",
                                "Повторный запуск Xray не удался",
                                &msg,
                            );
                        }
                    }
                }
                message = worker.receiver.recv() => {
                    if !handle_worker_message(worker, message).await {
                        return Ok(ShutdownAction::Stop);
                    }
                }
            }
        }
    }
}

fn repoint_core(link: &Path, target: &Path) -> Result<()> {
    let stage = link.with_extension("new");
    symlink(target, &stage)?;
    if let Err(error) = std::fs::rename(&stage, link) {
        let _ = std::fs::remove_file(&stage);
        return Err(error.into());
    }
    Ok(())
}

impl Worker {
    fn effective_plan(&self, plan: &Plan) -> Plan {
        let mut eff = plan.clone();
        if let Some(trial) = &self.pending_lan_trial
            && let Some(t) = eff.transparent.as_mut()
        {
            t.mode = trial.target_mode.clone();
        }
        eff
    }

    fn trial_lock_error(&self) -> Result<(), ServerError> {
        if self.pending_lan_trial.is_some() {
            return Err(ServerError {
                status: StatusCode::CONFLICT,
                message: crate::lan_mode_api::TRIAL_LOCK_MESSAGE.into(),
            });
        }
        Ok(())
    }

    async fn build_capture_for_mode(
        &self,
        plan: &Plan,
        mode: &str,
        check_port: bool,
    ) -> Result<crate::lan::Capture> {
        #[cfg(test)]
        {
            crate::lan::Capture::for_mode_test(
                plan,
                &self.app.helper_dir,
                mode,
                check_port && plan.panel_host == "127.0.0.1",
            )
        }
        #[cfg(not(test))]
        {
            crate::lan::Capture::for_mode(plan, &self.app.helper_dir, mode, check_port)
        }
    }

    async fn compile_config_for_plan(
        &self,
        plan: &Plan,
        geo: &GeoCache,
        capture: bool,
        inventory: Option<Vec<Binding>>,
        active_groups: &std::collections::HashMap<String, String>,
    ) -> Result<xray::ConfigFile> {
        let mut prepared = self.selected.apply_with_groups(plan.clone(), active_groups);
        if crate::subscriptions_api::pin_catalog_profiles(&mut prepared)
            .await
            .is_err()
        {
            prepared = self.selected.apply_with_groups(plan.clone(), active_groups);
        }
        let policy = prepared.policy(capture, inventory, geo)?;
        let mut compiled =
            xray::compile_runtime(&prepared, capture, &policy, &self.awg.ports(), geo)?;
        xray::set_access_log(&mut compiled.json, self.app.hit_log.path());
        if let Some(health) = &self.app.health {
            health.append_config(&mut compiled.json, &prepared)?;
        }
        compiled.write(self._runtime_dir.path(), geo, None)
    }

    async fn switch_lan_mode(
        &mut self,
        req: crate::lan_mode_api::LanModeSwitchRequest,
    ) -> Result<crate::lan_mode_api::LanModeState, ServerError> {
        self.trial_lock_error()?;
        let active = self.app.snapshot();
        if let Some(rev) = req.revision.as_deref()
            && !rev.is_empty()
            && rev != active.revision
        {
            return Err(ServerError::conflict());
        }
        let Some(current_mode) = self.capture.as_ref().map(|c| c.name().to_owned()) else {
            return Err(ServerError::apply(
                "Переключение режима LAN доступно только при активном захвате LAN",
            ));
        };
        if req.mode == current_mode {
            return Ok(self.app.lan_mode_state(None).await);
        }
        if req.mode == "tproxy" {
            let probe = {
                #[cfg(test)]
                {
                    if let Some(cached) = self
                        .app
                        .tproxy_probe
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone()
                    {
                        cached
                    } else {
                        let fresh = crate::lan::probe_tproxy(&self.app.helper_dir).await;
                        *self
                            .app
                            .tproxy_probe
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            Some(fresh.clone());
                        fresh
                    }
                }
                #[cfg(not(test))]
                {
                    let fresh = crate::lan::probe_tproxy(&self.app.helper_dir).await;
                    *self
                        .app
                        .tproxy_probe
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(fresh.clone());
                    fresh
                }
            };
            if !probe.supported {
                return Err(ServerError::apply(probe.detail));
            }
        }

        // Pre-flight Plan::normalize + xray -test BEFORE touching live capture or stopping Xray
        let mut candidate_plan = active.plan.clone();
        let Some(transparent) = candidate_plan.transparent.as_mut() else {
            return Err(ServerError::apply("В плане отсутствует секция transparent"));
        };
        transparent.mode = req.mode.clone();
        candidate_plan
            .normalize(&active.geo)
            .map_err(ServerError::apply)?;
        let inventory = inventory_for(&self.app.topology, &candidate_plan, true).await;
        let active_groups = self.app.exit_groups.active_map();
        let candidate_cfg = self
            .compile_config_for_plan(
                &candidate_plan,
                &active.geo,
                true,
                inventory.clone(),
                &active_groups,
            )
            .await
            .map_err(ServerError::apply)?;
        let candidate_digest = candidate_cfg.fingerprint().map_err(ServerError::apply)?;
        let xray_path = self.app.xray_path().to_path_buf();
        xray::check(&xray_path, &candidate_cfg)
            .await
            .map_err(ServerError::apply)?;

        // Atomic cutover: old_capture.cleanup -> stop Xray -> new_capture.prepare -> start Xray -> new_capture.activate -> health gate
        let old_capture = self
            .capture
            .take()
            .ok_or_else(|| ServerError::apply("Захват LAN недоступен"))?;
        let _ = old_capture.cleanup().await;
        let old_config = if let Some(previous) = self.engine.take() {
            Some(
                previous
                    .stop_for_restart()
                    .await
                    .map_err(ServerError::apply)?,
            )
        } else {
            self.last_config
                .as_ref()
                .and_then(|cfg| xray::private_copy(cfg).ok())
        };
        let old_backup = old_config
            .as_ref()
            .and_then(|cfg| xray::private_copy(cfg).ok());

        let version = self.version.clone();
        let cutover_result: Result<(crate::lan::Capture, xray::Engine)> = async {
            let new_capture = self
                .build_capture_for_mode(&candidate_plan, &req.mode, true)
                .await?;
            new_capture.prepare().await?;
            let new_engine = match xray::Engine::start(
                xray_path.clone(),
                candidate_cfg,
                self.socks,
                &version,
            )
            .await
            {
                Ok(e) => e,
                Err(err) => {
                    let _ = new_capture.cleanup().await;
                    return Err(err);
                }
            };
            let pid = match new_engine.pid() {
                Some(pid) => pid,
                None => {
                    let _ = new_capture.cleanup().await;
                    let _ = new_engine.stop().await;
                    anyhow::bail!("ядро Xray завершилось до активации перехвата LAN");
                }
            };
            if let Err(err) = new_capture.activate(pid).await {
                let _ = new_capture.cleanup().await;
                let _ = new_engine.stop().await;
                return Err(err);
            }
            // Health gate: verify capture status == "active" + VPN verify if active
            let status_ok = match new_capture.status().await {
                Ok(st) if st == "active" => true,
                Ok(_) if req.mode == "tproxy" => false,
                Err(_) if req.mode == "tproxy" => false,
                _ => new_capture.refresh().await.is_ok(),
            };
            if !status_ok {
                let _ = new_capture.cleanup().await;
                let _ = new_engine.stop().await;
                anyhow::bail!(
                    "Проверка активности перехвата {} не подтвердила статус active",
                    req.mode
                );
            }
            if self.selected.vpn
                && let Some(health) = &self.app.health
            {
                let is_group = active
                    .plan
                    .profiles
                    .iter()
                    .any(|p| p.id == self.selected.profile && p.xray_group.is_some());
                if !health.verify(is_group).await {
                    let _ = new_capture.cleanup().await;
                    let _ = new_engine.stop().await;
                    anyhow::bail!(
                        "Контрольный HTTPS-запрос через активный VPN не прошёл после переключения режима LAN"
                    );
                }
            }
            Ok((new_capture, new_engine))
        }
        .await;

        let (new_capture, new_engine) = match cutover_result {
            Ok(pair) => pair,
            Err(err) => {
                // Immediate rollback to previous mode & Xray config
                let _ = old_capture.prepare().await;
                if let Some(restore_cfg) = old_config {
                    match xray::Engine::start(xray_path.clone(), restore_cfg, self.socks, &version)
                        .await
                    {
                        Ok(restored) => {
                            if let Some(pid) = restored.pid() {
                                let _ = old_capture.activate(pid).await;
                            }
                            self.last_config = xray::private_copy(restored.config_file()).ok();
                            self.app.telemetry.set_xray_pid(restored.pid());
                            self.engine = Some(restored);
                        }
                        Err(restore_err) => {
                            let _ = old_capture.cleanup().await;
                            self.last_config = old_backup;
                            self.app.telemetry.set_xray_pid(None);
                            self.engine = None;
                            self.app.diagnostics.event(
                                "engine",
                                "error",
                                "LAN",
                                "Не удалось восстановить Xray после сбоя переключения режима LAN",
                                restore_err.to_string(),
                            );
                        }
                    }
                }
                self.capture = Some(old_capture);
                self.capture_activated = self.engine.is_some();
                self.app.set_effective_lan_mode(&current_mode);
                return Err(ServerError::apply(err));
            }
        };

        self.capture = Some(new_capture);
        self.capture_activated = true;
        self.digest = candidate_digest;
        self.last_config = xray::private_copy(new_engine.config_file()).ok();
        self.backoff_step = 0;
        self.app.telemetry.set_xray_pid(new_engine.pid());
        self.engine = Some(new_engine);
        self.app.set_effective_lan_mode(&req.mode);

        // redirect-tcp -> tproxy enters unconfirmed trial WITHOUT writing config.json yet!
        if current_mode == "redirect-tcp" && req.mode == "tproxy" {
            let secs = req
                .trial_seconds
                .unwrap_or(crate::lan_mode_api::DEFAULT_TRIAL_SECONDS)
                .clamp(
                    crate::lan_mode_api::MIN_TRIAL_SECONDS,
                    crate::lan_mode_api::MAX_TRIAL_SECONDS,
                );
            let now = Utc::now();
            let expires_at = now + chrono::TimeDelta::seconds(secs as i64);
            let trial = crate::lan_mode_api::LanModeTrial {
                target_mode: req.mode.clone(),
                previous_mode: current_mode,
                started_at: now,
                expires_at,
                deadline: tokio::time::Instant::now() + Duration::from_secs(secs),
            };
            let view = trial.view();
            self.pending_lan_trial = Some(trial);
            self.app.set_lan_trial_view(Some(view));
            self.app.diagnostics.event(
                "network",
                "warn",
                "LAN",
                "Пробное переключение режима LAN на TPROXY",
                format!("Ожидается подтверждение в течение {secs} секунд."),
            );
            return Ok(self.app.lan_mode_state(None).await);
        }

        // tproxy -> redirect-tcp persists immediately
        let revision = self
            .persist_lan_mode_plan(
                &active,
                candidate_plan,
                inventory,
                &active_groups,
                "Переключение режима LAN на redirect-tcp",
            )
            .await?;
        self.app.diagnostics.event(
            "network",
            "info",
            "LAN",
            "Режим перехвата LAN изменён",
            format!("Активный режим: {}", req.mode),
        );
        Ok(self.app.lan_mode_state(Some(revision)).await)
    }

    async fn persist_lan_mode_plan(
        &mut self,
        active: &Published,
        next_plan: Plan,
        inventory: Option<Vec<Binding>>,
        active_groups: &std::collections::HashMap<String, String>,
        note: &str,
    ) -> Result<String, ServerError> {
        let revision = new_revision().map_err(ServerError::apply)?;
        let next_seq = active.revision_number + 1;
        let mut published = publish(
            next_plan,
            &self.selected,
            &self.version,
            &self.settings.boot,
            revision.clone(),
            next_seq,
            inventory,
            active.geo.clone(),
            active_groups,
        )
        .map_err(ServerError::apply)?;
        let history = self.app.data_dir.join("revisions");
        let pending =
            transaction::stage(&self.config, &published.plan).map_err(ServerError::apply)?;
        let snapshot = transaction::archive(&history, &active.revision, &active.plan)
            .map_err(ServerError::apply)?;
        if let Err(err) = pending.persist(&self.config) {
            let _ = std::fs::remove_file(&snapshot);
            return Err(ServerError::apply(err.error));
        }
        if let Ok(index) = transaction::record_commit(
            &history,
            &self.config,
            &published.plan,
            &revision,
            "Панель".into(),
            note.into(),
            1,
            "ok".into(),
        ) && index.active.seq != published.revision_number
        {
            published.revision_number = index.active.seq;
            published.public = public_plan(
                &published.plan,
                &published.revision,
                published.revision_number,
            )
            .map_err(ServerError::apply)?;
        }
        self.app.dns.update_policy(published.policy.clone());
        *self
            .app
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(published);
        transaction::prune(&history);
        Ok(revision)
    }

    async fn confirm_lan_mode(&mut self) -> Result<crate::lan_mode_api::LanModeState, ServerError> {
        let Some(trial) = self.pending_lan_trial.take() else {
            return Err(ServerError {
                status: StatusCode::CONFLICT,
                message: "Нет активного пробного переключения режима LAN".into(),
            });
        };
        let active = self.app.snapshot();
        let mut next_plan = active.plan.clone();
        if let Some(t) = next_plan.transparent.as_mut() {
            t.mode = trial.target_mode.clone();
        }
        let inventory = inventory_for(&self.app.topology, &next_plan, true).await;
        let active_groups = self.app.exit_groups.active_map();
        let revision = match self
            .persist_lan_mode_plan(
                &active,
                next_plan,
                inventory,
                &active_groups,
                &format!("Подтверждение режима LAN {}", trial.target_mode),
            )
            .await
        {
            Ok(rev) => rev,
            Err(err) => {
                self.pending_lan_trial = Some(trial);
                return Err(err);
            }
        };
        self.app.set_lan_trial_view(None);
        self.app.set_effective_lan_mode(&trial.target_mode);
        self.app.diagnostics.event(
            "network",
            "ok",
            "LAN",
            "Режим LAN подтверждён",
            format!("Сохранён режим {}", trial.target_mode),
        );
        Ok(self.app.lan_mode_state(Some(revision)).await)
    }

    async fn rollback_lan_mode(
        &mut self,
    ) -> Result<crate::lan_mode_api::LanModeState, ServerError> {
        if self.pending_lan_trial.is_none() {
            return Err(ServerError {
                status: StatusCode::CONFLICT,
                message: "Нет активного пробного переключения режима LAN".into(),
            });
        }
        self.rollback_lan_mode_internal("Переключение режима LAN отменено пользователем")
            .await
    }

    async fn rollback_lan_mode_internal(
        &mut self,
        reason: &str,
    ) -> Result<crate::lan_mode_api::LanModeState, ServerError> {
        let Some(trial) = self.pending_lan_trial.take() else {
            return Ok(self.app.lan_mode_state(None).await);
        };
        self.app.set_lan_trial_view(None);
        let active = self.app.snapshot();
        let mut prev_plan = active.plan.clone();
        if let Some(t) = prev_plan.transparent.as_mut() {
            t.mode = trial.previous_mode.clone();
        }
        let inventory = inventory_for(&self.app.topology, &prev_plan, true).await;
        let active_groups = self.app.exit_groups.active_map();
        let prev_cfg = self
            .compile_config_for_plan(&prev_plan, &active.geo, true, inventory, &active_groups)
            .await
            .map_err(ServerError::apply)?;
        let prev_digest = prev_cfg.fingerprint().map_err(ServerError::apply)?;
        let xray_path = self.app.xray_path().to_path_buf();
        let version = self.version.clone();

        if let Some(current_capture) = self.capture.take() {
            let _ = current_capture.cleanup().await;
        }
        if let Some(engine) = self.engine.take() {
            let _ = engine.stop().await;
        }
        let prev_capture = self
            .build_capture_for_mode(&prev_plan, &trial.previous_mode, true)
            .await
            .map_err(ServerError::apply)?;
        prev_capture.prepare().await.map_err(ServerError::apply)?;
        let restored_engine =
            match xray::Engine::start(xray_path, prev_cfg, self.socks, &version).await {
                Ok(engine) => engine,
                Err(err) => {
                    let _ = prev_capture.cleanup().await;
                    self.capture = Some(prev_capture);
                    self.capture_activated = false;
                    self.app.set_effective_lan_mode(&trial.previous_mode);
                    return Err(ServerError::apply(err));
                }
            };
        if let Some(pid) = restored_engine.pid()
            && let Err(err) = prev_capture.activate(pid).await
        {
            let _ = prev_capture.cleanup().await;
            let _ = restored_engine.stop().await;
            self.capture = Some(prev_capture);
            self.capture_activated = false;
            self.app.set_effective_lan_mode(&trial.previous_mode);
            return Err(ServerError::apply(err));
        }

        self.capture = Some(prev_capture);
        self.capture_activated = true;
        self.digest = prev_digest;
        self.last_config = xray::private_copy(restored_engine.config_file()).ok();
        self.backoff_step = 0;
        self.app.telemetry.set_xray_pid(restored_engine.pid());
        self.engine = Some(restored_engine);
        self.app.set_effective_lan_mode(&trial.previous_mode);
        self.app.diagnostics.event(
            "network",
            "warn",
            "LAN",
            "Откат режима перехвата LAN",
            format!("{reason} (восстановлен режим {})", trial.previous_mode),
        );
        Ok(self.app.lan_mode_state(None).await)
    }

    /// Apply a RAM-only active-member switch for an `ExitGroup`.
    /// Performs ZERO flash writes and uses <50ms zero-downtime `Engine::reload_rules()`
    /// whenever only `routing.rules` changed.
    async fn switch_exit_group(
        &mut self,
        transition: crate::exit_groups::FailoverTransition,
    ) -> Result<(), ServerError> {
        let active = self.app.snapshot();
        let active_groups = self.app.exit_groups.active_map();
        let capture = self.capture.is_some();
        let inventory = inventory_for(&self.app.topology, &active.plan, capture).await;
        let published = publish(
            active.plan.clone(),
            &self.selected,
            &self.version,
            &self.settings.boot,
            active.revision.clone(),
            active.revision_number,
            inventory.clone(),
            active.geo.clone(),
            &active_groups,
        )
        .map_err(ServerError::apply)?;
        let effective = self.effective_plan(&published.plan);
        let mut prepared = self.selected.apply_with_groups(effective, &active_groups);
        if crate::subscriptions_api::pin_catalog_profiles(&mut prepared)
            .await
            .is_err()
        {
            prepared = self
                .selected
                .apply_with_groups(self.effective_plan(&published.plan), &active_groups);
        }
        let compile_policy = if self.pending_lan_trial.is_some() {
            Arc::new(
                prepared
                    .policy(capture, inventory, &published.geo)
                    .map_err(ServerError::apply)?,
            )
        } else {
            published.policy.clone()
        };
        let awg = self
            .awg
            .prepare(&prepared, &self.selected)
            .await
            .map_err(ServerError::apply)?;
        let config = xray::compile_runtime(
            &prepared,
            capture,
            &compile_policy,
            &awg.ports(),
            &published.geo,
        )
        .and_then(|mut compiled| {
            xray::set_access_log(&mut compiled.json, self.app.hit_log.path());
            if let Some(health) = &self.app.health {
                health.append_config(&mut compiled.json, &prepared)?;
            }
            compiled.write(
                self._runtime_dir.path(),
                &published.geo,
                self.engine.as_ref().map(xray::Engine::config_file),
            )
        })
        .map_err(ServerError::apply)?;
        let digest = config.fingerprint().map_err(ServerError::apply)?;
        let changed = digest != self.digest;
        let hot_reload = changed
            && self
                .engine
                .as_ref()
                .is_some_and(|engine| engine.can_reload_rules(&config));
        if hot_reload {
            let path = self.app.xray_path().to_path_buf();
            let engine = self.engine.as_mut().ok_or_else(ServerError::unavailable)?;
            match engine.reload_rules(&path, &config).await {
                Ok(xray::RulesReload::Applied) => {
                    engine.remember_config(config);
                    self.last_config = xray::private_copy(engine.config_file()).ok();
                }
                Ok(xray::RulesReload::MessageTooLarge) => {
                    xray::check(&path, &config)
                        .await
                        .map_err(ServerError::apply)?;
                    self.replace_config(true, config, || Ok(()))
                        .await
                        .map_err(ServerError::apply)?;
                }
                Err(err) => {
                    if !matches!(
                        engine.reload_rules(&path, engine.config_file()).await,
                        Ok(xray::RulesReload::Applied)
                    ) && let Ok(last_good) = xray::private_copy(engine.config_file())
                    {
                        let _ = self.replace_config(true, last_good, || Ok(())).await;
                    }
                    return Err(ServerError::apply(err));
                }
            }
        } else if changed {
            xray::check(self.app.xray_path(), &config)
                .await
                .map_err(ServerError::apply)?;
            self.replace_config(true, config, || Ok(()))
                .await
                .map_err(ServerError::apply)?;
        }
        self.digest = digest;
        self.app.update_awg_ports(&awg);
        self.awg = awg;
        if let Some(health) = &self.app.health {
            health.select(Some((&self.selected, &published.plan)));
        }
        self.app.dns.update_policy(published.policy.clone());
        *self
            .app
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(published);
        self.app.diagnostics.event(
            "failover",
            "warn",
            "ExitGroup",
            "Переключение группы выходов",
            format!("{}: {}", transition.group_id, transition.reason),
        );
        self.app.alerts.notify(
            crate::alerts::AlertKind::Failover,
            format!(
                "Failover группы {}: {} → {}",
                transition.group_id, transition.from, transition.to
            ),
            &transition.reason,
        );
        Ok(())
    }

    /// Atomically validate and apply an encrypted backup's `Plan` and optional
    /// `runtime::Settings` together, reconciling `self.selected` and `self.settings`
    /// against the incoming plan instead of rejecting when old active/boot profiles differ.
    async fn commit_restore(
        &mut self,
        expected: &str,
        mut plan: Plan,
        incoming_runtime: Option<Settings>,
    ) -> Result<(String, RestoreRollbackState), ServerError> {
        self.trial_lock_error()?;
        let active = self.app.snapshot();
        if expected != active.revision {
            return Err(ServerError::conflict());
        }
        let geo = if plan.geo_sources == active.plan.geo_sources {
            active.geo.clone()
        } else {
            Arc::new(
                GeoCache::load(&self.app.data_dir, &plan.geo_sources)
                    .map_err(ServerError::apply)?,
            )
        };
        plan.normalize(&geo).map_err(ServerError::apply)?;

        let prev_state = RestoreRollbackState {
            prev_plan: active.plan.clone(),
            prev_settings: self.settings.clone(),
            prev_selected: self.selected.clone(),
        };

        let (next_selected, next_settings) = reconcile_restored_runtime(
            &plan,
            &self.selected,
            &self.settings,
            incoming_runtime.as_ref(),
            &self.app.zapret,
        );

        let revision = new_revision().map_err(ServerError::apply)?;
        let next_seq = active.revision_number + 1;
        let capture = self.capture.is_some();
        let inventory = inventory_for(&self.app.topology, &plan, capture).await;
        let next_active_groups = compute_next_active_groups(&plan, &self.app.exit_groups);
        let mut published = publish(
            plan,
            &next_selected,
            &self.version,
            &next_settings.boot,
            revision.clone(),
            next_seq,
            inventory,
            geo,
            &next_active_groups,
        )
        .map_err(ServerError::apply)?;

        let mut prepared =
            next_selected.apply_with_groups(published.plan.clone(), &next_active_groups);
        crate::subscriptions_api::pin_catalog_profiles(&mut prepared)
            .await
            .map_err(ServerError::apply)?;
        let awg = self
            .awg
            .prepare(&prepared, &next_selected)
            .await
            .map_err(ServerError::apply)?;
        let config = xray::compile_runtime(
            &prepared,
            capture,
            &published.policy,
            &awg.ports(),
            &published.geo,
        )
        .and_then(|mut compiled| {
            xray::set_access_log(&mut compiled.json, self.app.hit_log.path());
            if let Some(health) = &self.app.health {
                health.append_config(&mut compiled.json, &prepared)?;
            }
            compiled.write(
                self._runtime_dir.path(),
                &published.geo,
                self.engine.as_ref().map(xray::Engine::config_file),
            )
        })
        .map_err(ServerError::apply)?;
        let digest = config.fingerprint().map_err(ServerError::apply)?;
        let changed = digest != self.digest;
        let hot_reload = changed
            && self
                .engine
                .as_ref()
                .is_some_and(|engine| engine.can_reload_rules(&config));
        if changed && !hot_reload {
            xray::check(self.app.xray_path(), &config)
                .await
                .map_err(ServerError::apply)?;
        }

        let history = self.app.data_dir.join("revisions");
        let pending_cfg =
            transaction::stage(&self.config, &published.plan).map_err(ServerError::apply)?;
        let runtime_path = self.config.with_file_name("runtime.json");
        let pending_rt = if incoming_runtime.is_some()
            || serde_json::to_vec(&next_settings).ok() != serde_json::to_vec(&self.settings).ok()
        {
            Some(transaction::stage(&runtime_path, &next_settings).map_err(ServerError::apply)?)
        } else {
            None
        };
        let snapshot = transaction::archive(&history, &active.revision, &active.plan)
            .map_err(ServerError::apply)?;
        let destination = self.config.clone();

        if self.selected.zapret_differs(&next_selected) {
            self.app
                .zapret
                .select(&self.selected, &next_selected)
                .await
                .map_err(|err| {
                    let _ = std::fs::remove_file(&snapshot);
                    ServerError::apply(err)
                })?;
        }

        let result = if hot_reload {
            self.reload_rules(config, pending_cfg, &destination).await
        } else {
            self.activate(changed, config, pending_cfg, &destination)
                .await
                .map(|()| changed)
        };
        if let Err(err) = result {
            let _ = std::fs::remove_file(snapshot);
            if self.selected.zapret_differs(&next_selected) {
                let _ = self.app.zapret.select(&next_selected, &self.selected).await;
            }
            return Err(ServerError::apply(err));
        }

        if published.plan.extra_segments != active.plan.extra_segments {
            let mut capture_touched = false;
            let sync_err: Option<String> = match self
                .app
                .dns
                .sync_extra_segments(&published.plan.extra_segments)
                .await
            {
                Err(err) => Some(err.message),
                Ok(()) => {
                    if let Some(capture) = self.capture.as_mut() {
                        capture_touched = true;
                        match capture
                            .reconfigure_extra_segments(
                                published.plan.extra_segments.clone(),
                                self.engine.as_ref().and_then(xray::Engine::pid),
                            )
                            .await
                        {
                            Ok(()) => None,
                            Err(err) => {
                                let _ = self
                                    .app
                                    .dns
                                    .sync_extra_segments(&active.plan.extra_segments)
                                    .await;
                                Some(err.to_string())
                            }
                        }
                    } else {
                        None
                    }
                }
            };
            if let Some(err_msg) = sync_err {
                if let Ok(rollback_cfg) = transaction::stage(&self.config, &active.plan) {
                    let _ = rollback_cfg.persist(&self.config);
                }
                let _ = self.rollback_restore(prev_state).await;
                if capture_touched && let Some(capture) = self.capture.as_mut() {
                    let _ = capture.cleanup().await;
                    let _ = capture.prepare().await;
                    if self.capture_activated
                        && let Some(pid) = self.engine.as_ref().and_then(xray::Engine::pid)
                    {
                        let _ = capture.activate(pid).await;
                    }
                }
                let _ = std::fs::remove_file(&snapshot);
                return Err(ServerError::apply(err_msg));
            }
        }

        if let Some(pending_rt) = pending_rt {
            pending_rt
                .persist(&runtime_path)
                .map_err(|err| ServerError::apply(err.error))?;
        }

        self.digest = digest;
        self.app.update_awg_ports(&awg);
        self.awg = awg;
        self.selected = next_selected;
        self.settings = next_settings;
        self.app.exit_groups.sync_plan(&published.plan, None);
        if let Some(health) = &self.app.health {
            health.select(Some((&self.selected, &published.plan)));
        }
        self.app.dns.update_policy(published.policy.clone());
        if let Ok(index) = transaction::record_commit(
            &history,
            &self.config,
            &published.plan,
            &revision,
            "Резервная копия".into(),
            "Восстановление из зашифрованной резервной копии".into(),
            1,
            "ok".into(),
        ) && index.active.seq != published.revision_number
        {
            published.revision_number = index.active.seq;
            published.public = public_plan(
                &published.plan,
                &published.revision,
                published.revision_number,
            )
            .map_err(ServerError::apply)?;
        }
        *self
            .app
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(published);
        transaction::prune(&history);
        Ok((revision, prev_state))
    }

    /// Restore prior in-memory `Plan`, `Settings`, `Selected`, and Xray state
    /// after a subsequent step (DNS or alerts) failed during backup restore.
    /// Does NOT write `runtime.json` or `config.json` (handled by `FourFileSnapshot::restore_all`).
    async fn rollback_restore(&mut self, state: RestoreRollbackState) -> Result<(), ServerError> {
        let RestoreRollbackState {
            prev_plan,
            prev_settings,
            prev_selected,
        } = state;
        let active = self.app.snapshot();
        let geo = Arc::new(
            GeoCache::load(&self.app.data_dir, &prev_plan.geo_sources)
                .unwrap_or_else(|_| active.geo.as_ref().clone()),
        );
        let capture = self.capture.is_some();
        let inventory = inventory_for(&self.app.topology, &prev_plan, capture).await;
        let active_groups = compute_next_active_groups(&prev_plan, &self.app.exit_groups);
        let revision = new_revision().map_err(ServerError::apply)?;
        let published = publish(
            prev_plan,
            &prev_selected,
            &self.version,
            &prev_settings.boot,
            revision,
            active.revision_number + 1,
            inventory,
            geo,
            &active_groups,
        )
        .map_err(ServerError::apply)?;
        let mut prepared = prev_selected.apply_with_groups(published.plan.clone(), &active_groups);
        let _ = crate::subscriptions_api::pin_catalog_profiles(&mut prepared).await;
        if let Ok(awg) = self.awg.prepare(&prepared, &prev_selected).await {
            if let Ok(config) = xray::compile_runtime(
                &prepared,
                capture,
                &published.policy,
                &awg.ports(),
                &published.geo,
            )
            .and_then(|mut compiled| {
                xray::set_access_log(&mut compiled.json, self.app.hit_log.path());
                if let Some(health) = &self.app.health {
                    health.append_config(&mut compiled.json, &prepared)?;
                }
                compiled.write(
                    self._runtime_dir.path(),
                    &published.geo,
                    self.engine.as_ref().map(xray::Engine::config_file),
                )
            }) && let Ok(digest) = config.fingerprint()
            {
                let changed = digest != self.digest;
                if self
                    .replace_config(changed, config, || Ok(()))
                    .await
                    .is_ok()
                {
                    self.digest = digest;
                }
            }
            self.app.update_awg_ports(&awg);
            self.awg = awg;
        }
        if self.selected.zapret_differs(&prev_selected) {
            let _ = self.app.zapret.select(&self.selected, &prev_selected).await;
        }
        self.selected = prev_selected;
        self.settings = prev_settings;
        self.app.exit_groups.sync_plan(&published.plan, None);
        if let Some(health) = &self.app.health {
            health.select(Some((&self.selected, &published.plan)));
        }
        if published.plan.extra_segments != active.plan.extra_segments {
            let _ = self
                .app
                .dns
                .sync_extra_segments(&published.plan.extra_segments)
                .await;
            if let Some(capture) = self.capture.as_mut() {
                let _ = capture
                    .reconfigure_extra_segments(
                        published.plan.extra_segments.clone(),
                        self.engine.as_ref().and_then(xray::Engine::pid),
                    )
                    .await;
            }
        }
        self.app.dns.update_policy(published.policy.clone());
        *self
            .app
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(published);
        Ok(())
    }

    async fn retry_catalog_pin(&mut self) {
        let active = self.app.snapshot();
        let active_groups = self.app.exit_groups.active_map();
        let effective = self.effective_plan(&active.plan);
        let mut prepared = self.selected.apply_with_groups(effective, &active_groups);
        if crate::subscriptions_api::pin_catalog_profiles(&mut prepared)
            .await
            .is_err()
        {
            return;
        }
        let capture = self.capture.is_some();
        let compile_policy = if self.pending_lan_trial.is_some() {
            let inv = inventory_for(&self.app.topology, &prepared, capture).await;
            let Ok(pol) = prepared.policy(capture, inv, &active.geo) else {
                return;
            };
            Arc::new(pol)
        } else {
            active.policy.clone()
        };
        let Ok(mut compiled) = xray::compile_runtime(
            &prepared,
            capture,
            &compile_policy,
            &self.awg.ports(),
            &active.geo,
        ) else {
            return;
        };
        xray::set_access_log(&mut compiled.json, self.app.hit_log.path());
        if let Some(health) = &self.app.health
            && health.append_config(&mut compiled.json, &prepared).is_err()
        {
            return;
        }
        let Ok(config) = compiled.write(
            self._runtime_dir.path(),
            &active.geo,
            self.engine.as_ref().map(xray::Engine::config_file),
        ) else {
            return;
        };
        let Ok(digest) = config.fingerprint() else {
            return;
        };
        let changed = digest != self.digest;
        if changed && xray::check(self.app.xray_path(), &config).await.is_err() {
            return;
        }
        if self
            .replace_config(changed, config, || Ok(()))
            .await
            .is_ok()
        {
            self.digest = digest;
            self.catalog_pin_pending = false;
            self.app.diagnostics.event(
                "engine",
                "info",
                "RouteHub",
                "Профили каталога подготовлены",
                "",
            );
        }
    }

    async fn recover_engine(&mut self) -> Result<()> {
        let cfg = if let Some(last) = &self.last_config {
            xray::private_copy(last)?
        } else {
            let active = self.app.snapshot();
            let active_groups = self.app.exit_groups.active_map();
            let effective = self.effective_plan(&active.plan);
            let mut prepared = self.selected.apply_with_groups(effective, &active_groups);
            if crate::subscriptions_api::pin_catalog_profiles(&mut prepared)
                .await
                .is_err()
            {
                prepared = self
                    .selected
                    .apply_with_groups(self.effective_plan(&active.plan), &active_groups);
            }
            let compile_policy = if self.pending_lan_trial.is_some() {
                let inv =
                    inventory_for(&self.app.topology, &prepared, self.capture.is_some()).await;
                Arc::new(prepared.policy(self.capture.is_some(), inv, &active.geo)?)
            } else {
                active.policy.clone()
            };
            let mut compiled = xray::compile_runtime(
                &prepared,
                self.capture.is_some(),
                &compile_policy,
                &self.awg.ports(),
                &active.geo,
            )?;
            xray::set_access_log(&mut compiled.json, self.app.hit_log.path());
            if let Some(health) = &self.app.health {
                health.append_config(&mut compiled.json, &prepared)?;
            }
            compiled.write(self._runtime_dir.path(), &active.geo, None)?
        };
        let path = self.app.xray_path().to_path_buf();
        xray::check(&path, &cfg).await?;
        let version = self.version.clone();
        let engine = self.restart(&path, cfg, &version).await?;
        self.app
            .hit_log
            .set_pending_restart(!engine.config_file().has_access_log());
        self.last_config = xray::private_copy(engine.config_file()).ok();
        self.app.telemetry.set_xray_pid(engine.pid());
        self.engine = Some(engine);
        Ok(())
    }

    async fn change_geo_batch(
        &mut self,
        mut batch: GeoBatch,
        force: bool,
    ) -> Result<GeoBatchSummary> {
        let active = self.app.snapshot();
        let plan = &active.plan;
        batch.apply_shrink_guard(&active.geo, &plan.rules, &plan.devices, force);
        let updated_names: Vec<String> = batch
            .updates
            .iter()
            .map(|u| format!("{} ({})", u.id(), u.version()))
            .collect();
        let updated_count = batch.updates.len();
        let up_to_date_count = batch.up_to_date.len();
        let failures = batch.failures.clone();
        let rollbacks = batch.rollbacks.clone();

        let geo = Arc::new(batch.candidate(&active.geo)?);
        let has_updates = !batch.updates.is_empty();
        if has_updates {
            plan.policy(true, None, &geo)
                .context("в обновлённой базе отсутствуют теги, используемые в активных правилах")?;
        }
        let reload = has_updates && batch.needs_reload(&active.geo, &plan.rules, &plan.devices);
        let capture = self.capture.is_some();
        let inventory = if has_updates {
            inventory_for(&self.app.topology, plan, capture).await
        } else {
            None
        };
        let active_groups = self.app.exit_groups.active_map();
        let updated = if has_updates {
            publish(
                plan.clone(),
                &self.selected,
                &self.version,
                &self.settings.boot,
                active.revision.clone(),
                active.revision_number,
                inventory,
                geo.clone(),
                &active_groups,
            )?
        } else {
            let mut unchanged = active.as_ref().clone();
            unchanged.geo = geo.clone();
            unchanged
        };

        let installed = if has_updates {
            batch.install(&active.geo)?
        } else {
            Vec::new()
        };

        let mut reloaded = false;
        if reload {
            let mut prepared_plan = self
                .selected
                .apply_with_groups(self.effective_plan(plan), &active_groups);
            crate::subscriptions_api::pin_catalog_profiles(&mut prepared_plan).await?;
            let compile_policy = if self.pending_lan_trial.is_some() {
                let inv = inventory_for(&self.app.topology, &prepared_plan, capture).await;
                Arc::new(prepared_plan.policy(capture, inv, &updated.geo)?)
            } else {
                updated.policy.clone()
            };
            let mut config = xray::compile_runtime(
                &prepared_plan,
                capture,
                &compile_policy,
                &self.awg.ports(),
                &updated.geo,
            )?;
            xray::set_access_log(&mut config.json, self.app.hit_log.path());
            if let Some(health) = &self.app.health {
                health.append_config(&mut config.json, &prepared_plan)?;
            }
            let private = config.write(
                self._runtime_dir.path(),
                &updated.geo,
                self.engine.as_ref().map(xray::Engine::config_file),
            )?;
            let digest = private.fingerprint()?;
            let changed = digest != self.digest;
            let hot_reload = changed
                && self
                    .engine
                    .as_ref()
                    .is_some_and(|engine| engine.can_reload_rules(&private));

            let apply_res: Result<()> = if hot_reload {
                let path = self.app.xray_path().to_path_buf();
                let engine = self.engine.as_mut().context("Ядро не запущено")?;
                match engine.reload_rules(&path, &private).await {
                    Ok(xray::RulesReload::Applied) => {
                        engine.remember_config(private);
                        self.last_config = xray::private_copy(engine.config_file()).ok();
                        Ok(())
                    }
                    Ok(xray::RulesReload::MessageTooLarge) => {
                        xray::check(&path, &private).await?;
                        self.replace_config(true, private, || Ok(())).await
                    }
                    Err(err) => {
                        if !matches!(
                            engine.reload_rules(&path, engine.config_file()).await,
                            Ok(xray::RulesReload::Applied)
                        ) && let Ok(last_good) = xray::private_copy(engine.config_file())
                        {
                            let _ = self.replace_config(true, last_good, || Ok(())).await;
                        }
                        Err(err)
                    }
                }
            } else {
                if changed {
                    xray::check(self.app.xray_path(), &private).await?;
                }
                self.replace_config(changed, private, || Ok(())).await
            };

            if let Err(error) = apply_res {
                for item in installed.into_iter().rev() {
                    let _ = item.rollback();
                }
                return Err(error);
            }
            self.digest = digest;
            reloaded = changed;
        }

        for item in installed {
            item.commit();
        }
        geo.persist_sync_state_if_changed_async(&active.geo).await;

        self.app.dns.update_policy(updated.policy.clone());
        *self
            .app
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(updated);

        let failed_total = failures.len() + rollbacks.len();
        let summary = GeoBatchSummary {
            updated: updated_count,
            unchanged: up_to_date_count,
            failed: failed_total,
            reloaded,
        };

        let all_failed_bail = updated_names.is_empty()
            && up_to_date_count == 0
            && rollbacks.is_empty()
            && !failures.is_empty();
        if (!failures.is_empty() || !rollbacks.is_empty()) && !all_failed_bail {
            let mut alert_parts: Vec<String> = failures
                .iter()
                .map(|(id, _, err, _)| format!("{id}: {err}"))
                .collect();
            alert_parts.extend(
                rollbacks
                    .iter()
                    .map(|rb| format!("{}: {}", rb.id, rb.error)),
            );
            self.app.alerts.notify(
                crate::alerts::AlertKind::GeoUpdateFailed,
                if !rollbacks.is_empty() && failures.is_empty() {
                    "Обновление GeoIP отклонено защитой"
                } else {
                    "Ошибка обновления баз GeoIP"
                },
                alert_parts.join("; "),
            );
        }

        if !updated_names.is_empty() {
            let detail = if failed_total == 0 {
                format!("Обновлено: {}", updated_names.join(", "))
            } else {
                format!(
                    "Обновлено: {}; ошибки/откаты: {}",
                    updated_names.join(", "),
                    failed_total
                )
            };
            self.app.diagnostics.event(
                "update",
                if failed_total == 0 { "ok" } else { "warn" },
                "GeoIP",
                "Обновление баз GeoIP",
                detail,
            );
        } else if failed_total > 0 {
            let mut details: Vec<String> = failures
                .iter()
                .map(|(id, _, err, _)| format!("{id}: {err}"))
                .collect();
            details.extend(
                rollbacks
                    .iter()
                    .map(|rb| format!("{}: {}", rb.id, rb.error)),
            );
            self.app.diagnostics.event(
                "update",
                "warn",
                "GeoIP",
                "Ошибка обновления баз GeoIP",
                details.join("; "),
            );
            if up_to_date_count == 0 && rollbacks.is_empty() && !failures.is_empty() {
                anyhow::bail!("{}", failures[0].2);
            }
        }
        Ok(summary)
    }

    async fn change_core(&mut self, candidate: ManagedCore) -> Result<()> {
        let base_config = self
            .engine
            .as_ref()
            .map(xray::Engine::config_file)
            .or(self.last_config.as_ref())
            .context("Ядро не запущено")?;
        let candidate_config = xray::private_copy(base_config)?;
        xray::check(candidate.path(), &candidate_config).await?;
        let config_path = self.config.clone();
        let (candidate, pending) = tokio::task::spawn_blocking(move || {
            let pending = core_store::stage_compressed_core(&candidate, &config_path)?;
            Ok::<_, anyhow::Error>((candidate, pending))
        })
        .await??;
        let link = self.app.xray_path().to_owned();
        let previous_path = std::fs::read_link(&link)?;
        let old_config = if let Some(previous) = self.engine.take() {
            previous.stop_for_restart().await?
        } else {
            xray::private_copy(
                self.last_config
                    .as_ref()
                    .context("Конфигурация Xray недоступна")?,
            )?
        };
        let old_backup = xray::private_copy(&old_config).ok();
        let attempt = match self
            .restart(candidate.path(), candidate_config, candidate.version())
            .await
        {
            Ok(current) if self.selected.vpn => {
                let active = self.app.snapshot();
                let group = active
                    .plan
                    .profiles
                    .iter()
                    .any(|p| p.id == self.selected.profile && p.xray_group.is_some());
                let verified = match &self.app.health {
                    Some(health) => health.verify(group).await,
                    None => false,
                };
                if verified {
                    Ok(current)
                } else {
                    let _ = current.stop().await;
                    Err(anyhow::anyhow!(
                        "Контрольный HTTPS-запрос через активный VPN не прошёл после обновления"
                    ))
                }
            }
            result => result,
        };
        let failure = match attempt {
            Ok(current) => match repoint_core(&link, candidate.path()) {
                Ok(()) => match pending.commit() {
                    Ok(()) => {
                        let tmp_bytes = candidate.tmp_bytes();
                        self.last_config = xray::private_copy(current.config_file()).ok();
                        self.backoff_step = 0;
                        self.app.telemetry.set_xray_pid(current.pid());
                        self.engine = Some(current);
                        self.version = candidate.version().to_owned();
                        self.managed = Some(candidate);
                        self.handoff_managed_path = None;
                        {
                            let mut meta = self
                                .app
                                .xray_core_meta
                                .write()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            meta.managed_version = Some(self.version.clone());
                            meta.managed_active = true;
                            meta.managed_tmp_bytes = tmp_bytes;
                        }
                        let mut active = self.app.snapshot().as_ref().clone();
                        active.runtime["xrayVersion"] = json!(self.version);
                        *self
                            .app
                            .state
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(active);
                        return Ok(());
                    }
                    Err(error) => {
                        let _ = current.stop().await;
                        repoint_core(&link, &previous_path)?;
                        error
                    }
                },
                Err(error) => {
                    let _ = current.stop().await;
                    error
                }
            },
            Err(error) => error,
        };
        let version = self.version.clone();
        match self.restart(&previous_path, old_config, &version).await {
            Ok(restored) => {
                self.last_config = xray::private_copy(restored.config_file()).ok();
                self.app.telemetry.set_xray_pid(restored.pid());
                self.engine = Some(restored);
            }
            Err(restore_err) => {
                self.last_config = old_backup;
                self.app.telemetry.set_xray_pid(None);
                self.engine = None;
                self.app.diagnostics.event(
                    "engine",
                    "error",
                    "Xray",
                    "Не удалось восстановить Xray после сбоя обновления",
                    restore_err.to_string(),
                );
            }
        }
        Err(failure.context("Обновление не применилось, прежнее ядро Xray восстановлено"))
    }

    async fn change_runtime(&mut self, change: RuntimeChange) -> Result<Value, ServerError> {
        let active = self.app.snapshot();
        let plan = &active.plan;
        let mut next = self.selected.clone();
        let mut settings = self.settings.clone();
        let selectable = |id: &str| {
            plan.profiles
                .iter()
                .any(|profile| profile.id == id && !profile.subscription_missing)
                || plan.exit_groups.iter().any(|group| group.id == id)
        };
        let choose = || {
            if selectable(&settings.last_profile) {
                settings.last_profile.clone()
            } else if selectable(&plan.default_target) {
                plan.default_target.clone()
            } else {
                plan.profiles
                    .iter()
                    .find(|p| !p.subscription_missing)
                    .map(|p| p.id.clone())
                    .unwrap_or_default()
            }
        };
        let mut boot_only = false;
        let mut is_zapret_change = false;
        match change {
            RuntimeChange::Vpn(input) => {
                if !input.profile.is_empty() {
                    next.profile.clone_from(&input.profile);
                } else if !selectable(&next.profile) {
                    next.profile = choose();
                }
                if !selectable(&next.profile) && (input.enabled || !input.profile.is_empty()) {
                    return Err(ServerError {
                        status: StatusCode::BAD_REQUEST,
                        message: "Выберите существующий профиль VPN".into(),
                    });
                }
                next.vpn = input.enabled;
                if input.enabled || !input.profile.is_empty() {
                    settings.last_profile.clone_from(&next.profile);
                }
            }
            RuntimeChange::Boot(mut boot) => {
                if !selectable(&boot.profile) && !boot.profile.is_empty() {
                    return Err(ServerError {
                        status: StatusCode::BAD_REQUEST,
                        message: "Выберите существующий профиль автозапуска".into(),
                    });
                }
                if boot.vpn && boot.profile.is_empty() {
                    boot.profile = choose();
                    if boot.profile.is_empty() {
                        return Err(ServerError {
                            status: StatusCode::BAD_REQUEST,
                            message: "Выберите существующий профиль автозапуска".into(),
                        });
                    }
                }
                if boot.zapret_youtube || boot.zapret_discord {
                    if !plan.zapret {
                        return Err(ServerError {
                            status: StatusCode::CONFLICT,
                            message: "Zapret не разрешён в конфигурации RouteHub".into(),
                        });
                    }
                    let mut boot_selection = next.clone();
                    boot_selection.youtube = boot.zapret_youtube;
                    boot_selection.discord = boot.zapret_discord;
                    self.app
                        .zapret
                        .validate(&boot_selection)
                        .map_err(ServerError::apply)?;
                }
                settings.boot = boot;
                boot_only = true;
            }
            RuntimeChange::Zapret(input) => {
                let (enabled, strategy, saved) = match input.service.as_str() {
                    "youtube" => (
                        &mut next.youtube,
                        &mut next.youtube_strategy,
                        &mut settings.youtube_strategy,
                    ),
                    "discord" => (
                        &mut next.discord,
                        &mut next.discord_strategy,
                        &mut settings.discord_strategy,
                    ),
                    _ => {
                        return Err(ServerError {
                            status: StatusCode::BAD_REQUEST,
                            message: "Укажите YouTube или Discord".into(),
                        });
                    }
                };
                if !input.strategy.is_empty() {
                    *strategy = input.strategy;
                }
                if !strategy.is_empty() && !self.app.zapret.is_strategy_known(strategy) {
                    return Err(ServerError {
                        status: StatusCode::BAD_REQUEST,
                        message: "Неизвестная стратегия Zapret".into(),
                    });
                }
                if input.enabled && !plan.zapret {
                    return Err(ServerError {
                        status: StatusCode::CONFLICT,
                        message: "Zapret не разрешён в конфигурации RouteHub".into(),
                    });
                }
                if input.enabled && !self.app.zapret.has_strategy(&input.service, strategy) {
                    return Err(ServerError {
                        status: StatusCode::BAD_REQUEST,
                        message: "Установите и выберите подготовленную стратегию Zapret".into(),
                    });
                }
                *enabled = input.enabled;
                saved.clone_from(strategy);
                is_zapret_change = true;
            }
        }
        let capture = self.capture.is_some();
        if boot_only {
            let path = self.config.with_file_name("runtime.json");
            let pending = transaction::stage(&path, &settings).map_err(ServerError::apply)?;
            pending
                .persist(&path)
                .map_err(|err| ServerError::apply(err.error))?;
            self.settings = settings;
            let mut updated = active.as_ref().clone();
            updated.runtime =
                self.selected
                    .state(&self.version, &updated.plan, &self.settings.boot, capture);
            *self
                .app
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(updated);
            return Ok(self.app.runtime_view().await);
        }
        let (next_plan, sync_plan_zapret) = if is_zapret_change {
            match sync_plan_zapret_services(plan, &next) {
                Some(updated) => (updated, true),
                None => (plan.clone(), false),
            }
        } else {
            (plan.clone(), false)
        };
        let active_groups = self.app.exit_groups.active_map();
        let inventory = inventory_for(&self.app.topology, &next_plan, capture).await;
        let mut published = publish(
            next_plan,
            &next,
            &self.version,
            &settings.boot,
            active.revision.clone(),
            active.revision_number,
            inventory.clone(),
            active.geo.clone(),
            &active_groups,
        )
        .map_err(ServerError::apply)?;
        let effective_next = self.effective_plan(&published.plan);
        let mut prepared = next.apply_with_groups(effective_next, &active_groups);
        crate::subscriptions_api::pin_catalog_profiles(&mut prepared)
            .await
            .map_err(ServerError::apply)?;
        let compile_policy = if self.pending_lan_trial.is_some() {
            Arc::new(
                prepared
                    .policy(capture, inventory.clone(), &published.geo)
                    .map_err(ServerError::apply)?,
            )
        } else {
            published.policy.clone()
        };
        let awg = self
            .awg
            .prepare(&prepared, &next)
            .await
            .map_err(ServerError::apply)?;
        let config = xray::compile_runtime(
            &prepared,
            capture,
            &compile_policy,
            &awg.ports(),
            &published.geo,
        )
        .and_then(|mut compiled| {
            xray::set_access_log(&mut compiled.json, self.app.hit_log.path());
            if let Some(health) = &self.app.health {
                health.append_config(&mut compiled.json, &prepared)?;
            }
            compiled.write(
                self._runtime_dir.path(),
                &published.geo,
                self.engine.as_ref().map(xray::Engine::config_file),
            )
        })
        .map_err(ServerError::apply)?;
        let digest = config.fingerprint().map_err(ServerError::apply)?;
        let changed = digest != self.digest;
        let hot_reload = changed
            && self
                .engine
                .as_ref()
                .is_some_and(|engine| engine.can_reload_rules(&config));
        if changed && !hot_reload {
            xray::check(self.app.xray_path(), &config)
                .await
                .map_err(ServerError::apply)?;
        }
        let path = self.config.with_file_name("runtime.json");
        let pending = transaction::stage(&path, &settings).map_err(ServerError::apply)?;
        let pending_plan = if sync_plan_zapret {
            Some(transaction::stage(&self.config, &published.plan).map_err(ServerError::apply)?)
        } else {
            None
        };
        self.app
            .zapret
            .select(&self.selected, &next)
            .await
            .map_err(ServerError::apply)?;
        let apply_result = if hot_reload {
            self.reload_rules(config, pending, &path).await.map(|_| ())
        } else {
            self.activate(changed, config, pending, &path).await
        };
        if let Err(error) = apply_result {
            drop(pending_plan);
            self.app
                .zapret
                .select(&next, &self.selected)
                .await
                .context("не удалось восстановить прежнее состояние Zapret")
                .map_err(ServerError::apply)?;
            return Err(ServerError::apply(error));
        }
        if let Some(pending_plan) = pending_plan {
            match pending_plan.persist(&self.config) {
                Ok(_) => {
                    let history = self.app.data_dir.join("revisions");
                    transaction::refresh_config_hash(&history, &self.config, &published.plan);
                }
                Err(err) => {
                    let msg = format!(
                        "Предупреждение: не удалось сохранить config.json при изменении состояния Zapret: {}",
                        err.error
                    );
                    eprintln!("{msg}");
                    if let Some(log) = &self.app.log {
                        let _ = log.append(&msg);
                    }
                    if let Ok(reconciled) = publish(
                        active.plan.clone(),
                        &next,
                        &self.version,
                        &settings.boot,
                        active.revision.clone(),
                        active.revision_number,
                        inventory,
                        active.geo.clone(),
                        &active_groups,
                    ) {
                        published = reconciled;
                    }
                }
            }
        }
        self.digest = digest;
        self.app.update_awg_ports(&awg);
        self.awg = awg;
        self.selected = next;
        self.settings = settings;
        if let Some(health) = &self.app.health {
            health.select(Some((&self.selected, &published.plan)));
        }
        self.app.dns.update_policy(published.policy.clone());
        *self
            .app
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(published);
        let runtime = self.app.runtime_view().await;
        Ok(runtime)
    }

    async fn apply(
        &mut self,
        expected: &str,
        mut plan: Plan,
        status_only: bool,
        non_dataplane: bool,
        meta: Option<(String, String)>,
    ) -> Result<ApplyOutcome, ServerError> {
        if !status_only {
            self.trial_lock_error()?;
        }
        let active = self.app.snapshot();
        if expected != active.revision {
            return Err(ServerError::conflict());
        }
        let geo = if plan.geo_sources == active.plan.geo_sources {
            active.geo.clone()
        } else {
            Arc::new(
                GeoCache::load(&self.app.data_dir, &plan.geo_sources)
                    .map_err(ServerError::apply)?,
            )
        };
        plan.normalize(&geo).map_err(ServerError::apply)?;
        validate_runtime_references(&plan, &active.runtime).map_err(ServerError::apply)?;
        let revision = if status_only {
            active.revision.clone()
        } else {
            new_revision().map_err(ServerError::apply)?
        };
        let next_seq = if status_only {
            active.revision_number
        } else {
            active.revision_number + 1
        };
        let capture = self.capture.is_some();
        let inventory = inventory_for(&self.app.topology, &plan, capture).await;
        let next_active_groups = compute_next_active_groups(&plan, &self.app.exit_groups);
        let mut published = publish(
            plan,
            &self.selected,
            &self.version,
            &self.settings.boot,
            revision.clone(),
            next_seq,
            inventory.clone(),
            geo,
            &next_active_groups,
        )
        .map_err(ServerError::apply)?;
        let history = self.app.data_dir.join("revisions");
        if status_only {
            transaction::stage(&self.config, &published.plan)
                .and_then(|pending| {
                    pending.persist(&self.config)?;
                    Ok(())
                })
                .map_err(ServerError::apply)?;
            transaction::refresh_config_hash(&history, &self.config, &published.plan);
            let revision_number = published.revision_number;
            *self
                .app
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(published);
            return Ok(ApplyOutcome {
                revision,
                revision_number,
                hot_reloaded: false,
            });
        }
        if let Some(error) = crate::saved_checks::compare(
            (&active.plan, &active.configured),
            (&published.plan, &published.configured),
            capture,
            inventory.as_deref().unwrap_or_default(),
        )
        .1
        .into_iter()
        .next()
        {
            return Err(ServerError::apply(error));
        }
        let (default_by, default_note, change_count) =
            describe_commit(&active.plan, &published.plan);
        let (by, note) = meta.unwrap_or((default_by, default_note));
        let checks_only = (non_dataplane || plan_only_saved_checks(&active.plan, &published.plan))
            && published.plan.geo_sources == active.plan.geo_sources;
        if checks_only {
            let pending =
                transaction::stage(&self.config, &published.plan).map_err(ServerError::apply)?;
            let snapshot = transaction::archive(&history, &active.revision, &active.plan)
                .map_err(ServerError::apply)?;
            if let Err(err) = pending.persist(&self.config) {
                let _ = std::fs::remove_file(snapshot);
                return Err(ServerError::apply(err.error));
            }
            if let Ok(index) = transaction::record_commit(
                &history,
                &self.config,
                &published.plan,
                &revision,
                by,
                note,
                change_count,
                "ok".into(),
            ) && index.active.seq != published.revision_number
            {
                published.revision_number = index.active.seq;
                published.public = public_plan(
                    &published.plan,
                    &published.revision,
                    published.revision_number,
                )
                .map_err(ServerError::apply)?;
            }
            let revision_number = published.revision_number;
            *self
                .app
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(published);
            transaction::prune(&history);
            return Ok(ApplyOutcome {
                revision,
                revision_number,
                hot_reloaded: false,
            });
        }
        let mut prepared = self
            .selected
            .apply_with_groups(published.plan.clone(), &next_active_groups);
        crate::subscriptions_api::pin_catalog_profiles(&mut prepared)
            .await
            .map_err(ServerError::apply)?;
        let awg = self
            .awg
            .prepare(&prepared, &self.selected)
            .await
            .map_err(ServerError::apply)?;
        let config = xray::compile_runtime(
            &prepared,
            capture,
            &published.policy,
            &awg.ports(),
            &published.geo,
        )
        .and_then(|mut compiled| {
            xray::set_access_log(&mut compiled.json, self.app.hit_log.path());
            if let Some(health) = &self.app.health {
                health.append_config(&mut compiled.json, &prepared)?;
            }
            compiled.write(
                self._runtime_dir.path(),
                &published.geo,
                self.engine.as_ref().map(xray::Engine::config_file),
            )
        })
        .map_err(ServerError::apply)?;
        let digest = config.fingerprint().map_err(ServerError::apply)?;
        let changed = digest != self.digest;
        let hot_reload = changed
            && self
                .engine
                .as_ref()
                .is_some_and(|engine| engine.can_reload_rules(&config));
        if changed && !hot_reload {
            xray::check(self.app.xray_path(), &config)
                .await
                .map_err(ServerError::apply)?;
        }
        let pending =
            transaction::stage(&self.config, &published.plan).map_err(ServerError::apply)?;
        let snapshot = transaction::archive(&history, &active.revision, &active.plan)
            .map_err(ServerError::apply)?;
        let extra_segments_changed = published.plan.extra_segments != active.plan.extra_segments;
        let prev_config = if extra_segments_changed {
            self.engine
                .as_ref()
                .and_then(|engine| xray::private_copy(engine.config_file()).ok())
                .or_else(|| {
                    self.last_config
                        .as_ref()
                        .and_then(|cfg| xray::private_copy(cfg).ok())
                })
        } else {
            None
        };
        let destination = self.config.clone();
        let result = if hot_reload {
            self.reload_rules(config, pending, &destination).await
        } else {
            self.activate(changed, config, pending, &destination)
                .await
                .map(|()| changed)
        };
        let restarted = result.map_err(|err| {
            let _ = std::fs::remove_file(&snapshot);
            ServerError::apply(err)
        })?;
        let was_hot_reloaded = hot_reload && !restarted;
        if extra_segments_changed {
            let mut capture_touched = false;
            let sync_err: Option<String> = match self
                .app
                .dns
                .sync_extra_segments(&published.plan.extra_segments)
                .await
            {
                Err(err) => Some(err.message),
                Ok(()) => {
                    if let Some(capture) = self.capture.as_mut() {
                        capture_touched = true;
                        match capture
                            .reconfigure_extra_segments(
                                published.plan.extra_segments.clone(),
                                self.engine.as_ref().and_then(xray::Engine::pid),
                            )
                            .await
                        {
                            Ok(()) => None,
                            Err(err) => {
                                let _ = self
                                    .app
                                    .dns
                                    .sync_extra_segments(&active.plan.extra_segments)
                                    .await;
                                Some(err.to_string())
                            }
                        }
                    } else {
                        None
                    }
                }
            };
            if let Some(err_msg) = sync_err {
                let rollback_dest = self.config.clone();
                if let Ok(rollback_pending) = transaction::stage(&rollback_dest, &active.plan) {
                    if let Some(prev_cfg) = prev_config {
                        let _ = self
                            .replace_config(true, prev_cfg, || {
                                rollback_pending
                                    .persist(&rollback_dest)
                                    .map_err(|error| error.error)?;
                                Ok(())
                            })
                            .await;
                    } else {
                        let _ = rollback_pending.persist(&rollback_dest);
                    }
                }
                if capture_touched && let Some(capture) = self.capture.as_mut() {
                    let _ = capture.cleanup().await;
                    let _ = capture.prepare().await;
                    if self.capture_activated
                        && let Some(pid) = self.engine.as_ref().and_then(xray::Engine::pid)
                    {
                        let _ = capture.activate(pid).await;
                    }
                }
                let _ = std::fs::remove_file(&snapshot);
                return Err(ServerError::apply(err_msg));
            }
        }
        self.digest = digest;
        self.app.update_awg_ports(&awg);
        self.awg = awg;
        if !self.selected.vpn {
            let selectable = |id: &str| {
                published
                    .plan
                    .profiles
                    .iter()
                    .any(|p| p.id == id && !p.subscription_missing)
                    || published.plan.exit_groups.iter().any(|g| g.id == id)
            };
            let next_valid = || {
                if selectable(&published.plan.default_target) {
                    published.plan.default_target.clone()
                } else {
                    published
                        .plan
                        .profiles
                        .iter()
                        .find(|p| !p.subscription_missing)
                        .map(|p| p.id.clone())
                        .unwrap_or_default()
                }
            };
            let mut runtime_dirty = false;
            if !self.selected.profile.is_empty() && !selectable(&self.selected.profile) {
                self.selected.profile = next_valid();
                runtime_dirty = true;
            }
            if !self.settings.last_profile.is_empty() && !selectable(&self.settings.last_profile) {
                self.settings.last_profile = if selectable(&self.selected.profile) {
                    self.selected.profile.clone()
                } else {
                    next_valid()
                };
                runtime_dirty = true;
            }
            if runtime_dirty {
                let runtime_path = self.config.with_file_name("runtime.json");
                if let Ok(pending_rt) = transaction::stage(&runtime_path, &self.settings) {
                    let _ = pending_rt.persist(&runtime_path);
                }
                published.runtime = self.selected.state(
                    &self.version,
                    &published.plan,
                    &self.settings.boot,
                    capture,
                );
            }
        }
        self.app.exit_groups.sync_plan(&published.plan, None);
        if let Some(health) = &self.app.health {
            health.select(Some((&self.selected, &published.plan)));
        }
        self.app.dns.update_policy(published.policy.clone());
        if let Ok(index) = transaction::record_commit(
            &history,
            &self.config,
            &published.plan,
            &revision,
            by,
            note,
            change_count,
            "ok".into(),
        ) && index.active.seq != published.revision_number
        {
            published.revision_number = index.active.seq;
            published.public = public_plan(
                &published.plan,
                &published.revision,
                published.revision_number,
            )
            .map_err(ServerError::apply)?;
        }
        let revision_number = published.revision_number;
        *self
            .app
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(published);
        transaction::prune(&history);
        Ok(ApplyOutcome {
            revision,
            revision_number,
            hot_reloaded: was_hot_reloaded,
        })
    }

    async fn activate(
        &mut self,
        changed: bool,
        config: xray::ConfigFile,
        pending: tempfile::NamedTempFile,
        destination: &Path,
    ) -> Result<()> {
        self.replace_config(changed, config, || {
            pending.persist(destination).map_err(|error| error.error)?;
            Ok(())
        })
        .await
    }

    async fn reload_rules(
        &mut self,
        config: xray::ConfigFile,
        pending: tempfile::NamedTempFile,
        destination: &Path,
    ) -> Result<bool> {
        let path = self.app.xray_path().to_path_buf();
        let engine = self.engine.as_mut().context("Ядро не запущено")?;
        let failure = match engine.reload_rules(&path, &config).await {
            Ok(xray::RulesReload::Applied) => match pending.persist(destination) {
                Ok(_) => {
                    engine.remember_config(config);
                    self.last_config = xray::private_copy(engine.config_file()).ok();
                    return Ok(false);
                }
                Err(error) => error.error.into(),
            },
            Ok(xray::RulesReload::MessageTooLarge) => {
                // gRPC rejected the message before invoking the router. Preserve
                // support for large plans by using the checked start path.
                xray::check(&path, &config).await?;
                self.activate(true, config, pending, destination).await?;
                return Ok(true);
            }
            Err(error) => error,
        };
        // Even a failed client request may have reached Xray. Reapply the
        // last committed rules before reporting the failure to the caller.
        if !matches!(
            engine.reload_rules(&path, engine.config_file()).await,
            Ok(xray::RulesReload::Applied)
        ) {
            let last_good = xray::private_copy(engine.config_file())?;
            self.replace_config(true, last_good, || Ok(()))
                .await
                .context("не удалось восстановить прежнюю конфигурацию Xray")?;
        }
        Err(failure.context("изменения не применились, прежняя конфигурация восстановлена"))
    }

    async fn replace_config(
        &mut self,
        changed: bool,
        config: xray::ConfigFile,
        persist: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        if !changed {
            return persist();
        }
        let path = self.app.xray_path().to_path_buf();
        let old_config = if let Some(previous) = self.engine.take() {
            Some(previous.stop_for_restart().await?)
        } else {
            self.last_config
                .as_ref()
                .and_then(|cfg| xray::private_copy(cfg).ok())
        };
        let old_backup = old_config
            .as_ref()
            .and_then(|cfg| xray::private_copy(cfg).ok());
        let version = self.version.clone();
        let new = self.restart(&path, config, &version).await;
        let failure = match new {
            Ok(engine) => match persist() {
                Ok(_) => {
                    self.app
                        .hit_log
                        .set_pending_restart(!engine.config_file().has_access_log());
                    self.last_config = xray::private_copy(engine.config_file()).ok();
                    self.backoff_step = 0;
                    self.app.telemetry.set_xray_pid(engine.pid());
                    self.engine = Some(engine);
                    return Ok(());
                }
                Err(err) => {
                    let _ = engine.stop().await;
                    err
                }
            },
            Err(err) => err,
        };
        if let Some(old_config) = old_config {
            match self.restart(&path, old_config, &version).await {
                Ok(engine) => {
                    self.last_config = xray::private_copy(engine.config_file()).ok();
                    self.app.telemetry.set_xray_pid(engine.pid());
                    self.engine = Some(engine);
                }
                Err(restore_err) => {
                    self.last_config = old_backup;
                    self.app.telemetry.set_xray_pid(None);
                    self.engine = None;
                    self.app.diagnostics.event(
                        "engine",
                        "error",
                        "Xray",
                        "Не удалось восстановить Xray после сбоя конфигурации",
                        restore_err.to_string(),
                    );
                }
            }
        }
        Err(failure.context("изменения не применились, прежняя конфигурация восстановлена"))
    }

    async fn restart(
        &mut self,
        path: &Path,
        config: xray::ConfigFile,
        version: &str,
    ) -> Result<xray::Engine> {
        let engine = xray::Engine::start(path.to_owned(), config, self.socks, version).await?;
        if let Some(capture) = &self.capture {
            if self.capture_activated {
                if let Err(error) = capture.refresh().await {
                    let _ = engine.stop().await;
                    return Err(error);
                }
            } else {
                let pid = engine.pid().context("ядро Xray завершилось")?;
                if let Err(error) = capture.activate(pid).await {
                    let _ = capture.deactivate().await;
                    let _ = engine.stop().await;
                    return Err(error);
                }
                self.capture_activated = true;
            }
        }
        Ok(engine)
    }
}

async fn shutdown() -> Result<()> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! { result=tokio::signal::ctrl_c() => result?, _=terminate.recv()=>{} }
    Ok(())
}

async fn boundary(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
    next: Next,
) -> Response {
    if request
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        != Some(app.authority.as_str())
    {
        return (StatusCode::BAD_REQUEST, "Недопустимый HTTP Host\n").into_response();
    }
    if !app.allowed.contains(&peer.ip().to_canonical()) {
        return (StatusCode::FORBIDDEN, "Адрес клиента вне подсети панели\n").into_response();
    }
    let path = request.uri().path();
    let requires_auth = (path.starts_with("/api/panel/") && path != "/api/panel/session")
        || path.starts_with("/api/system/")
        || path.starts_with("/api/dns/");
    let mut response = if requires_auth && !app.auth.authorized(request.headers()) {
        error(StatusCode::UNAUTHORIZED, "Войдите в панель")
    } else {
        next.run(request).await
    };
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONTENT_POLICY),
    );
    if headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v == "application/json")
    {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        let (parts, body) = response.into_parts();
        if let Ok(mut bytes) = body::to_bytes(body, 8 << 20).await.map(|b| b.to_vec()) {
            bytes.push(b'\n');
            return Response::from_parts(parts, Body::from(bytes));
        }
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Не удалось сформировать ответ",
        );
    }
    response
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExitGroupSwitchRequest {
    group_id: String,
    member_id: String,
}

async fn set_exit_group(State(app): State<Arc<App>>, request: Request) -> Response {
    let input: ExitGroupSwitchRequest = match authenticated_json(&app, request, 1024).await {
        Ok(input) => input,
        Err(response) => return *response,
    };
    let snapshot = app.snapshot();
    let Some(group) = snapshot
        .plan
        .exit_groups
        .iter()
        .find(|g| g.id == input.group_id)
    else {
        return error(StatusCode::NOT_FOUND, "Группа выходов не найдена");
    };
    let transition = match app.exit_groups.set_active_member(
        group,
        &input.member_id,
        format!("Ручное переключение на {}", input.member_id),
    ) {
        Ok(tr) => tr,
        Err(err) => return error(StatusCode::BAD_REQUEST, &err.to_string()),
    };
    if let Some(transition) = transition
        && let Err(err) = app.apply_exit_group_transition(transition.clone()).await
    {
        app.exit_groups.rollback_transition(&transition);
        return err.into_response();
    }
    Json(app.runtime_view().await).into_response()
}

async fn vpn_history(State(app): State<Arc<App>>) -> Json<crate::vpn_health::VpnHistorySnapshot> {
    let snapshot = app
        .health
        .as_ref()
        .map(|health| health.history_snapshot())
        .unwrap_or_default();
    Json(snapshot)
}

async fn set_vpn(State(app): State<Arc<App>>, request: Request) -> Response {
    runtime_request(app, request, RuntimeChange::Vpn).await
}

async fn set_zapret(State(app): State<Arc<App>>, request: Request) -> Response {
    runtime_request(app, request, RuntimeChange::Zapret).await
}

async fn devices(State(app): State<Arc<App>>) -> Response {
    let active = app.snapshot();
    match app
        .topology
        .device_list(
            &active.plan,
            &active.policy,
            app.allowed,
            app.capture_active,
        )
        .await
    {
        Ok(list) => Json(list).into_response(),
        Err(message) => error(StatusCode::SERVICE_UNAVAILABLE, message),
    }
}

async fn set_boot(State(app): State<Arc<App>>, request: Request) -> Response {
    runtime_request(app, request, RuntimeChange::Boot).await
}

async fn runtime_request<T: serde::de::DeserializeOwned>(
    app: Arc<App>,
    request: Request,
    change: impl FnOnce(T) -> RuntimeChange,
) -> Response {
    if !app.auth.can_edit()
        || !Auth::same_origin(request.headers())
        || !app.auth.authorized(request.headers())
    {
        return error(StatusCode::FORBIDDEN, "Доступ к управлению запрещён");
    }
    let media = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if media
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        != Some("application/json")
    {
        return error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Требуется application/json",
        );
    }
    let Some(payload) = body::to_bytes(request.into_body(), 2048)
        .await
        .ok()
        .and_then(|input| serde_json::from_slice::<T>(&input).ok())
    else {
        return error(StatusCode::BAD_REQUEST, "Некорректный запрос управления");
    };
    let (result, recv) = oneshot::channel();
    if app
        .updates
        .try_send(WorkerMessage::Runtime(change(payload), result))
        .is_err()
    {
        return ServerError::unavailable().into_response();
    }
    match recv.await {
        Ok(Ok(state)) => Json(state).into_response(),
        Ok(Err(error)) => error.into_response(),
        Err(_) => ServerError::unavailable().into_response(),
    }
}

async fn evaluate(State(app): State<Arc<App>>, request: Request) -> Response {
    let input = body::to_bytes(request.into_body(), 4096)
        .await
        .ok()
        .and_then(|data| serde_json::from_slice::<Destination>(&data).ok());
    let Some(input) = input else {
        return error(StatusCode::BAD_REQUEST, "Некорректный запрос JSON");
    };
    let snapshot = app.snapshot();
    let decision = match snapshot.policy.evaluate(&input) {
        Ok(result) => result,
        Err(err) => return error(StatusCode::BAD_REQUEST, &err),
    };
    let configured = configured_target(&snapshot.plan, &decision);
    let mut value = match serde_json::to_value(&decision) {
        Ok(value) => value,
        Err(_) => {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Не удалось сформировать ответ",
            );
        }
    };
    value["configuredTarget"] = json!(configured);
    if decision.target == "direct" && configured != decision.target {
        let active = &snapshot.runtime;
        if configured == "zapret"
            && active["zapret"]["youtube"]["enabled"] != true
            && active["zapret"]["discord"]["enabled"] != true
        {
            value["runtimeReason"] = json!("zapret-disabled");
        } else if configured != "zapret" && active["vpn"]["enabled"] != true {
            value["runtimeReason"] = json!("vpn-disabled");
        }
    }
    let client = if decision.device_mac.is_empty() {
        routehub_policy::normalize_mac(&input.client_mac).unwrap_or_default()
    } else {
        decision.device_mac
    };
    if !client.is_empty()
        && let Some(device) = snapshot
            .policy
            .devices()
            .iter()
            .find(|device| device.mac == client)
    {
        let mut policy = json!({"mode":device.mode,"active":device.active});
        if !device.reason.is_empty() {
            policy["reason"] = json!(device.reason);
        }
        value["clientPolicy"] = policy;
    }
    Json(value).into_response()
}

fn configured_target<'a>(plan: &'a Plan, decision: &'a routehub_policy::Decision) -> &'a str {
    if !decision.game_preset_id.is_empty() {
        return &decision.target;
    }
    let (rules, fallback) = if decision.scope == "device" {
        let Some(device) = plan.devices.iter().find(|device| {
            routehub_policy::normalize_mac(&device.mac).is_ok_and(|mac| mac == decision.device_mac)
        }) else {
            return &decision.target;
        };
        (&device.rules, &device.default_target)
    } else {
        (&plan.rules, &plan.default_target)
    };
    if !decision.rule.is_empty() {
        return rules
            .iter()
            .find(|rule| rule.name.trim() == decision.rule)
            .map_or(decision.target.as_str(), |rule| rule.target.as_str());
    }
    if fallback.is_empty() {
        &decision.target
    } else {
        fallback
    }
}

async fn session(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    app.auth.clone().session(request, peer.ip()).await
}

fn asset(content: &'static str, media: &'static str) -> Response {
    ([(header::CONTENT_TYPE, media)], content).into_response()
}

async fn not_found(uri: Uri) -> Response {
    if uri.path().starts_with("/api/") {
        error(StatusCode::NOT_FOUND, "Маршрут не найден")
    } else {
        (StatusCode::NOT_FOUND, "404 page not found\n").into_response()
    }
}

fn public_response(body: Bytes) -> Response {
    (
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        body,
    )
        .into_response()
}

fn active_lan_mode(
    capture_active: bool,
    transparent: Option<&crate::config::Transparent>,
) -> &'static str {
    if !capture_active {
        return "";
    }
    match transparent {
        Some(t) if t.mode == "redirect-tcp" => "redirect-tcp",
        Some(_) => "tproxy",
        None => "",
    }
}

fn apply_zapret_runtime_view(
    state: &mut Value,
    strategies: Vec<Value>,
    available: bool,
    engine_status: &str,
    engine_version: Option<String>,
    lan_mode: &str,
    counters: Option<&crate::zapret::ZapretCounters>,
) {
    state["zapret"]["strategies"] = json!(strategies);
    state["zapret"]["available"] = json!(available);
    state["zapret"]["engineStatus"] = json!(engine_status);
    state["zapret"]["engineVersion"] = json!(engine_version);
    state["zapret"]["nfqws2Version"] = json!(engine_version);
    state["zapret"]["lanMode"] = json!(lan_mode);
    state["zapret"]["zeroInterruption"] = json!(true);
    state["zapret"]["udpReachable"] =
        json!(counters.map_or(lan_mode == "tproxy", |c| c.udp_reachable));
    if let Some(counters) = counters {
        state["zapret"]["packets"] = json!(counters.packets);
        state["zapret"]["bytes"] = json!(counters.bytes);
        state["zapret"]["queueSeq"] = json!(counters.queue_seq);
        state["zapret"]["packetsSeen"] = json!(counters.packets_seen);
        state["zapret"]["mode"] = json!(counters.mode);
        state["zapret"]["replyHookActive"] = json!(counters.reply_hook_active);
        state["zapret"]["tcpPackets"] = json!(counters.tcp_packets);
        state["zapret"]["tcpBytes"] = json!(counters.tcp_bytes);
        state["zapret"]["udpPackets"] = json!(counters.udp_packets);
        state["zapret"]["udpBytes"] = json!(counters.udp_bytes);
    } else if let Some(zapret) = state["zapret"].as_object_mut() {
        for key in [
            "packets",
            "bytes",
            "queueSeq",
            "packetsSeen",
            "mode",
            "replyHookActive",
            "tcpPackets",
            "tcpBytes",
            "udpPackets",
            "udpBytes",
        ] {
            zapret.remove(key);
        }
    }
}

fn apply_zapret_pro_runtime_view(
    state: &mut Value,
    bundle: &crate::zapret_strategies::ZapretBundleMeta,
    metrics: &crate::zapret_strategies::ZapretProcessMetrics,
    trial: Option<&crate::zapret::ActiveTrial>,
    counters: Option<&crate::zapret::ZapretCounters>,
) {
    state["zapret"]["bundledVersion"] = json!(bundle.bundled_version);
    state["zapret"]["luaBundleVersion"] = json!(bundle.lua_bundle_version);
    state["zapret"]["blobCount"] = json!(bundle.blob_count);
    state["zapret"]["usingBundledBinary"] = json!(bundle.using_bundled_binary);
    state["zapret"]["pid"] = json!(metrics.pid);
    state["zapret"]["rssKb"] = json!(metrics.rss_kb);
    state["zapret"]["uptimeSec"] = json!(metrics.uptime_sec);
    state["zapret"]["trialActive"] = json!(trial.is_some());
    state["zapret"]["trialQueue"] = json!(trial.map(|t| t.queue));
    state["zapret"]["trialStrategy"] =
        json!(trial.and_then(|t| { (!t.strategy.is_empty()).then_some(t.strategy.as_str()) }));
    if counters.is_none() {
        state["zapret"]["replyHookActive"] = json!(false);
        state["zapret"]["tcpPackets"] = json!(0u64);
        state["zapret"]["tcpBytes"] = json!(0u64);
        state["zapret"]["udpPackets"] = json!(0u64);
        state["zapret"]["udpBytes"] = json!(0u64);
    }
}

fn sync_plan_zapret_services(plan: &Plan, selected: &Selected) -> Option<Plan> {
    let mut updated = plan.clone();
    updated.zapret_services = Some(crate::config::ZapretServices {
        youtube: selected.youtube,
        discord: selected.discord,
    });
    (!field_eq(&plan.zapret_services, &updated.zapret_services)).then_some(updated)
}

fn public_plan(plan: &Plan, revision: &str, revision_number: u64) -> Result<Bytes> {
    // Serialize the redacted profile list directly to avoid copying provider
    // config, private keys and credentials into an intermediate JSON tree.
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Public<'a> {
        panel_host: &'a str,
        #[serde(skip_serializing_if = "str_empty")]
        panel_network: &'a str,
        panel_port: u16,
        socks_port: u16,
        zapret: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        transparent: Option<&'a crate::config::Transparent>,
        profiles: Vec<routehub_subscriptions::Profile>,
        rules: &'a [routehub_policy::Rule],
        default_target: &'a str,
        #[serde(skip_serializing_if = "<[routehub_policy::Device]>::is_empty")]
        devices: &'a [routehub_policy::Device],
        #[serde(skip_serializing_if = "Option::is_none")]
        zapret_services: Option<&'a crate::config::ZapretServices>,
        #[serde(skip_serializing_if = "<[serde_json::Value]>::is_empty")]
        geo_sources: &'a [Value],
        #[serde(skip_serializing_if = "<[routehub_policy::NamedSet]>::is_empty")]
        named_sets: &'a [routehub_policy::NamedSet],
        #[serde(skip_serializing_if = "<[crate::config::GamePreset]>::is_empty")]
        games: &'a [crate::config::GamePreset],
        #[serde(skip_serializing_if = "<[crate::saved_checks::SavedCheck]>::is_empty")]
        saved_checks: &'a [crate::saved_checks::SavedCheck],
        #[serde(skip_serializing_if = "Vec::is_empty")]
        subscriptions: Vec<routehub_subscriptions::Subscription>,
        #[serde(skip_serializing_if = "<[crate::exit_groups::ExitGroup]>::is_empty")]
        exit_groups: &'a [crate::exit_groups::ExitGroup],
        #[serde(skip_serializing_if = "<[crate::config::ExtraLanSegment]>::is_empty")]
        extra_segments: &'a [crate::config::ExtraLanSegment],
        revision: &'a str,
        revision_number: u64,
    }
    fn str_empty(value: &&str) -> bool {
        value.is_empty()
    }
    let mut bytes = serde_json::to_vec(&Public {
        panel_host: &plan.panel_host,
        panel_network: &plan.panel_network,
        panel_port: plan.panel_port,
        socks_port: plan.socks_port,
        zapret: plan.zapret,
        transparent: plan.transparent.as_ref(),
        profiles: plan.profiles.iter().map(|p| p.public()).collect(),
        rules: &plan.rules,
        default_target: &plan.default_target,
        devices: &plan.devices,
        zapret_services: plan.zapret_services.as_ref(),
        geo_sources: &plan.geo_sources,
        named_sets: &plan.named_sets,
        games: &plan.games,
        saved_checks: &plan.saved_checks,
        subscriptions: routehub_subscriptions::public_subscriptions(&plan.subscriptions),
        exit_groups: &plan.exit_groups,
        extra_segments: &plan.extra_segments,
        revision,
        revision_number,
    })?;
    bytes.push(b'\n');
    Ok(bytes.into())
}

fn field_eq<T: Serialize>(a: &T, b: &T) -> bool {
    serde_json::to_vec(a).ok() == serde_json::to_vec(b).ok()
}

fn plan_only_saved_checks(old: &Plan, new: &Plan) -> bool {
    field_eq(&old.profiles, &new.profiles)
        && field_eq(&old.rules, &new.rules)
        && old.default_target == new.default_target
        && field_eq(&old.devices, &new.devices)
        && field_eq(&old.zapret_services, &new.zapret_services)
        && old.geo_sources == new.geo_sources
        && field_eq(&old.named_sets, &new.named_sets)
        && field_eq(&old.games, &new.games)
        && field_eq(&old.subscriptions, &new.subscriptions)
        && field_eq(&old.exit_groups, &new.exit_groups)
        && field_eq(&old.extra_segments, &new.extra_segments)
        && !field_eq(&old.saved_checks, &new.saved_checks)
}

fn describe_commit(old: &Plan, new: &Plan) -> (String, String, usize) {
    let mut parts: Vec<&'static str> = Vec::new();
    let mut changes = 0usize;
    if !field_eq(&old.profiles, &new.profiles) {
        parts.push("профили");
        changes += old.profiles.len().abs_diff(new.profiles.len()).max(1);
    }
    if !field_eq(&old.rules, &new.rules) {
        parts.push("правила");
        changes += old.rules.len().abs_diff(new.rules.len()).max(1);
    }
    if old.default_target != new.default_target {
        parts.push("маршрут по умолчанию");
        changes += 1;
    }
    if !field_eq(&old.devices, &new.devices) {
        parts.push("устройства");
        changes += old.devices.len().abs_diff(new.devices.len()).max(1);
    }
    if !field_eq(&old.named_sets, &new.named_sets) {
        parts.push("наборы");
        changes += old.named_sets.len().abs_diff(new.named_sets.len()).max(1);
    }
    if !field_eq(&old.games, &new.games) {
        parts.push("игровые пресеты");
        changes += old.games.len().abs_diff(new.games.len()).max(1);
    }
    if !field_eq(&old.saved_checks, &new.saved_checks) {
        parts.push("сохранённые проверки");
        changes += old
            .saved_checks
            .len()
            .abs_diff(new.saved_checks.len())
            .max(1);
    }
    if old.geo_sources != new.geo_sources {
        parts.push("GeoIP");
        changes += 1;
    }
    if !field_eq(&old.zapret_services, &new.zapret_services) {
        parts.push("Zapret");
        changes += 1;
    }
    if !field_eq(&old.exit_groups, &new.exit_groups) {
        parts.push("группы выходов");
        changes += old.exit_groups.len().abs_diff(new.exit_groups.len()).max(1);
    }
    if !field_eq(&old.extra_segments, &new.extra_segments) {
        parts.push("сегменты LAN");
        changes += old
            .extra_segments
            .len()
            .abs_diff(new.extra_segments.len())
            .max(1);
    }
    let subscriptions_changed = !field_eq(&old.subscriptions, &new.subscriptions);
    if subscriptions_changed {
        parts.push("подписки");
        changes += old
            .subscriptions
            .len()
            .abs_diff(new.subscriptions.len())
            .max(1);
    }
    let by = if subscriptions_changed && parts.iter().all(|p| matches!(*p, "подписки" | "профили"))
    {
        "RouteHub".into()
    } else {
        "Панель".into()
    };
    let note = if parts.is_empty() {
        "Обновлён план маршрутизации".into()
    } else {
        format!("Изменено: {}", parts.join(", "))
    };
    (by, note, changes.max(1))
}

async fn revisions(State(app): State<Arc<App>>) -> Json<Vec<Value>> {
    let history = app.data_dir.join("revisions");
    if let Ok(Some(index)) = transaction::read_index(&history) {
        let mut rows = Vec::with_capacity(1 + index.entries.len());
        rows.push(json!({
            "revision": index.active.token,
            "revisionNumber": index.active.seq,
            "active": true,
            "createdAt": index.active.at,
            "by": index.active.by,
            "note": index.active.note,
            "changes": index.active.changes,
            "result": index.active.result,
        }));
        for entry in index.entries {
            if transaction::revision_path(&history, &entry.token).is_ok_and(|path| path.is_file()) {
                rows.push(json!({
                    "revision": entry.token,
                    "revisionNumber": entry.seq,
                    "active": false,
                    "createdAt": entry.at,
                    "by": entry.by,
                    "note": entry.note,
                    "changes": entry.changes,
                    "result": entry.result,
                }));
            }
        }
        return Json(rows);
    }
    let snapshot = app.snapshot();
    let mut rows = vec![json!({
        "revision": snapshot.revision,
        "revisionNumber": snapshot.revision_number,
        "active": true,
        "createdAt": Utc::now(),
        "by": "RouteHub",
        "note": "Активная конфигурация",
        "changes": 0,
        "result": "ok",
    })];
    let mut archived = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&history) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(id) = name.to_str().and_then(|v| v.strip_suffix(".json")) else {
                continue;
            };
            if id.len() != 32
                || !id
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 || meta.len() > 4 << 20 {
                continue;
            }
            let Ok(at) = meta.modified() else {
                continue;
            };
            archived.push((at, id.to_owned()));
        }
    }
    archived.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let total = archived.len();
    for (idx, (at, id)) in archived.into_iter().enumerate() {
        rows.push(json!({
            "revision": id,
            "revisionNumber": (total - idx) as u64,
            "active": false,
            "createdAt": chrono::DateTime::<Utc>::from(at),
            "by": "RouteHub",
            "note": "Сохранена перед заменой плана маршрутизации",
            "changes": 0,
            "result": "ok",
        }));
    }
    Json(rows)
}

async fn resources(State(app): State<Arc<App>>) -> Response {
    match app.telemetry.resources() {
        Some(sample) => Json(sample).into_response(),
        None => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Первый замер ещё готовится",
        ),
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PlanUpdate {
    revision: String,
    profiles: Option<Vec<ProfileUpdate>>,
    rules: Option<Vec<routehub_policy::Rule>>,
    default_target: Option<String>,
    devices: Option<Vec<routehub_policy::Device>>,
    zapret_services: Option<crate::config::ZapretServices>,
    geo_sources: Option<Vec<Value>>,
    named_sets: Option<Vec<routehub_policy::NamedSet>>,
    games: Option<Vec<crate::config::GamePreset>>,
    saved_checks: Option<Vec<crate::saved_checks::SavedCheck>>,
    exit_groups: Option<Vec<crate::exit_groups::ExitGroup>>,
    extra_segments: Option<Vec<crate::config::ExtraLanSegment>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProfileUpdate {
    id: String,
    protocol: String,
    label: Option<String>,
    location: Option<String>,
    #[serde(rename = "server")]
    _server: Option<String>,
    #[serde(rename = "xrayGroup")]
    _xray_group: Option<bool>,
    #[serde(rename = "groupSize")]
    _group_size: Option<usize>,
    #[serde(rename = "awgNative")]
    _awg_native: Option<bool>,
    #[serde(rename = "awgMtu")]
    _awg_mtu: Option<u16>,
    #[serde(rename = "awgKeepaliveSec")]
    _awg_keepalive_sec: Option<u16>,
    #[serde(rename = "disabled")]
    _disabled: Option<bool>,
    #[serde(rename = "pausedUntil")]
    _paused_until: Option<String>,
    uri: Option<String>,
    outbound: Option<Value>,
    interface: Option<String>,
    awg_version: Option<String>,
    awg_config: Option<String>,
}

impl ProfileUpdate {
    fn merge(
        self,
        profiles: &[routehub_subscriptions::Profile],
    ) -> Result<routehub_subscriptions::Profile> {
        let old = profiles.iter().find(|profile| profile.id == self.id);
        if old.is_some_and(|p| !p.subscription_id.is_empty()) {
            ensure!(
                self.uri.is_none()
                    && self.outbound.is_none()
                    && self.interface.is_none()
                    && self.awg_config.is_none()
                    && old.is_some_and(|p| p.protocol == self.protocol),
                "параметры подключения профиля обновляются его подпиской"
            );
        }
        ensure!(
            self.uri
                .as_ref()
                .is_none_or(|v| !v.is_empty() && self.outbound.is_none())
                && self
                    .interface
                    .as_ref()
                    .is_none_or(|v| !v.is_empty() && self.awg_config.is_none())
                && self.awg_config.as_ref().is_none_or(|v| !v.is_empty()),
            "проверьте способ подключения в профиле"
        );
        let same = old.filter(|p| p.protocol == self.protocol);
        let mut profile = same.cloned().unwrap_or_default();
        profile.id = self.id;
        profile.protocol = self.protocol;
        if let Some(label) = self.label {
            profile.label = label;
        } else if let Some(old) = old {
            profile.label = old.label.clone();
        }
        if let Some(location) = self.location {
            profile.location = location;
        } else if let Some(old) = old {
            profile.location = old.location.clone();
        }
        if let Some(uri) = self.uri {
            profile.uri = uri;
            profile.outbound = None;
            profile.xray_group = None;
        }
        if let Some(outbound) = self.outbound {
            profile.outbound = Some(outbound);
            profile.uri.clear();
            profile.xray_group = None;
        }
        if let Some(name) = self.interface {
            profile.interface = name;
            profile.awg_config.clear();
        }
        if let Some(config) = self.awg_config {
            profile.awg_config = config;
            profile.interface.clear();
        }
        if let Some(version) = self.awg_version {
            profile.awg_version = version;
        }
        Ok(profile)
    }
}

async fn parse_plan_edit(app: &App, request: Request) -> Result<PlanUpdate, Box<Response>> {
    if !app.auth.can_edit()
        || !Auth::same_origin(request.headers())
        || !app.auth.authorized(request.headers())
    {
        return Err(Box::new(error(
            StatusCode::FORBIDDEN,
            "Доступ к редактированию запрещён",
        )));
    }
    let media = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if media.split(';').next().map(str::trim) != Some("application/json") {
        return Err(Box::new(error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Требуется application/json",
        )));
    }
    let body = match body::to_bytes(request.into_body(), 4 << 20).await {
        Ok(body) => body,
        Err(_) => {
            return Err(Box::new(error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Размер конфигурации не должен превышать 4 МиБ",
            )));
        }
    };
    let Ok(update) = serde_json::from_slice::<PlanUpdate>(&body) else {
        return Err(Box::new(error(
            StatusCode::BAD_REQUEST,
            "Укажите ревизию и данные для сохранения",
        )));
    };
    Ok(update)
}

fn merge_plan_update(current: &Plan, update: PlanUpdate) -> Result<(Plan, bool)> {
    let mut next = current.clone();
    let checks_only = update.saved_checks.is_some()
        && update.profiles.is_none()
        && update.rules.is_none()
        && update.default_target.is_none()
        && update.devices.is_none()
        && update.zapret_services.is_none()
        && update.geo_sources.is_none()
        && update.named_sets.is_none()
        && update.games.is_none()
        && update.exit_groups.is_none()
        && update.extra_segments.is_none();
    let games_only = update.games.is_some()
        && update.profiles.is_none()
        && update.rules.is_none()
        && update.default_target.is_none()
        && update.devices.is_none()
        && update.zapret_services.is_none()
        && update.geo_sources.is_none()
        && update.named_sets.is_none()
        && update.saved_checks.is_none()
        && update.exit_groups.is_none()
        && update.extra_segments.is_none();
    let exit_groups_only = update.exit_groups.is_some()
        && update.profiles.is_none()
        && update.rules.is_none()
        && update.default_target.is_none()
        && update.devices.is_none()
        && update.zapret_services.is_none()
        && update.geo_sources.is_none()
        && update.named_sets.is_none()
        && update.games.is_none()
        && update.saved_checks.is_none()
        && update.extra_segments.is_none();
    if let (Some(profiles), Some(rules)) = (update.profiles, update.rules) {
        next.profiles = profiles
            .into_iter()
            .map(|profile| profile.merge(&current.profiles))
            .collect::<Result<Vec<_>>>()?;
        next.rules = rules;
    } else if !checks_only && !games_only && !exit_groups_only {
        anyhow::bail!("Укажите ревизию и данные для сохранения");
    }
    if let Some(value) = update.default_target {
        next.default_target = value;
    }
    if let Some(value) = update.devices {
        next.devices = value;
    }
    if let Some(value) = update.zapret_services {
        next.zapret_services = Some(value);
    }
    if let Some(value) = update.geo_sources {
        next.geo_sources = value;
    }
    if let Some(value) = update.named_sets {
        next.named_sets = value;
    }
    if let Some(value) = update.games {
        next.games = value;
    }
    if let Some(value) = update.saved_checks {
        next.saved_checks = value;
    }
    if let Some(value) = update.exit_groups {
        next.exit_groups = value;
    }
    if let Some(value) = update.extra_segments {
        next.extra_segments = value;
    }
    Ok((next, checks_only))
}

async fn edit_plan(State(app): State<Arc<App>>, request: Request) -> Response {
    let update = match parse_plan_edit(&app, request).await {
        Ok(update) => update,
        Err(response) => return *response,
    };
    if app.has_pending_lan_trial() {
        return error(
            StatusCode::CONFLICT,
            crate::lan_mode_api::TRIAL_LOCK_MESSAGE,
        );
    }
    let current = app.snapshot();
    let revision = update.revision.clone();
    if current.revision != revision {
        return ServerError::conflict().into_response();
    }
    let (next, checks_only) = match merge_plan_update(&current.plan, update) {
        Ok(plan) => plan,
        Err(err) => return error(StatusCode::BAD_REQUEST, &err.to_string()),
    };
    let (_, note, _) = describe_commit(&current.plan, &next);
    match app
        .commit_edit(&revision, next, checks_only, "Панель".into(), note)
        .await
    {
        Ok(_) => public_response(app.snapshot().public.clone()),
        Err(err) => err.into_response(),
    }
}

async fn saved_check_results(State(app): State<Arc<App>>) -> Response {
    let current = app.snapshot();
    let bindings = inventory_for(&app.topology, &current.plan, app.capture_active).await;
    let config = (&current.plan, current.configured.as_ref());
    let (checks, _) = crate::saved_checks::compare(
        config,
        config,
        app.capture_active,
        bindings.as_deref().unwrap_or_default(),
    );
    Json(checks).into_response()
}

fn validate_runtime_references(plan: &Plan, runtime: &Value) -> Result<()> {
    let contains = |id: &str| {
        plan.profiles.iter().any(|profile| profile.id == id)
            || plan.exit_groups.iter().any(|group| group.id == id)
    };
    let selected = runtime["vpn"]["profile"].as_str().unwrap_or_default();
    let boot = runtime["boot"]["profile"].as_str().unwrap_or_default();
    ensure!(
        (runtime["vpn"]["enabled"] != true || contains(selected))
            && (boot.is_empty() || contains(boot)),
        "сначала смените профиль в VPN или в автозапуске"
    );
    ensure!(
        runtime["boot"]["vpn"] != true || !plan.profiles.is_empty() || !plan.exit_groups.is_empty(),
        "для автозапуска VPN нужен хотя бы один профиль"
    );
    Ok(())
}

async fn preview_plan(State(app): State<Arc<App>>, request: Request) -> Response {
    let update = match parse_plan_edit(&app, request).await {
        Ok(update) => update,
        Err(response) => return *response,
    };
    let current = app.snapshot();
    if current.revision != update.revision {
        return ServerError::conflict().into_response();
    }
    let mut result = json!({"errors":[],"warnings":[],"restarts":[]});
    let prepared = merge_plan_update(&current.plan, update).and_then(|(mut plan, checks_only)| {
        let geo = if current.plan.geo_sources == plan.geo_sources {
            current.geo.clone()
        } else {
            Arc::new(GeoCache::load(&app.data_dir, &plan.geo_sources)?)
        };
        plan.normalize(&geo)?;
        validate_runtime_references(&plan, &current.runtime)?;
        Ok((plan, geo, checks_only))
    });
    match prepared {
        Ok((plan, geo, checks_only)) => {
            let inventory = inventory_for(&app.topology, &plan, app.capture_active).await;
            let draft = plan.policy(app.capture_active, inventory.clone(), &geo);
            match draft {
                Ok(policy) => {
                    let (checks, errors) = crate::saved_checks::compare(
                        (&current.plan, &current.configured),
                        (&plan, &policy),
                        app.capture_active,
                        inventory.as_deref().unwrap_or_default(),
                    );
                    result["checks"] = json!(checks);
                    result["errors"] = json!(errors);
                }
                Err(error) => result["errors"] = json!([error.to_string()]),
            }
            if !checks_only {
                let version = current.runtime["xrayVersion"].as_str().unwrap_or_default();
                if !xray::supports_hot_routing(version)
                    || current.plan.profiles != plan.profiles
                    || current.plan.geo_sources != plan.geo_sources
                {
                    result["warnings"] = json!([{"level":"warn","text":"Если параметры ядра изменятся, Xray перезапустится и текущие соединения могут прерваться."}]);
                    result["restarts"] = json!(["Ядро Xray (при изменении параметров)"]);
                } else if !plan.geo_sources.is_empty()
                    || plan.profiles.iter().any(|profile| {
                        profile.catalog_profile
                            || profile.xray_group.is_some()
                            || !profile.awg_config.is_empty()
                    })
                {
                    result["restarts"] = json!([
                        "Ядро Xray, если изменится набор выходов или файлов геоданных либо таблица превысит лимит Xray API"
                    ]);
                }
            }
        }
        Err(err) => result["errors"] = json!([err.to_string()]),
    }
    Json(result).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestoreRequest {
    revision: String,
    base_revision: String,
}

async fn restore_revision(State(app): State<Arc<App>>, request: Request) -> Response {
    let input: RestoreRequest = match authenticated_json(&app, request, 2048).await {
        Ok(input) => input,
        Err(response) => return *response,
    };
    let history = app.data_dir.join("revisions");
    let path = match transaction::resolve_revision_path(&history, &input.revision) {
        Ok(path) if !input.base_revision.is_empty() => path,
        _ => return error(StatusCode::BAD_REQUEST, "Выберите сохранённую ревизию"),
    };
    let current = app.snapshot();
    if current.revision != input.base_revision {
        return ServerError::conflict().into_response();
    }
    let saved = match transaction::read_revision(&path) {
        Ok(Some(plan)) => plan,
        Ok(None) => return error(StatusCode::NOT_FOUND, "Ревизия недоступна"),
        Err(_) => {
            return error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Не удалось прочитать ревизию",
            );
        }
    };
    let target_token = path
        .file_stem()
        .and_then(|v| v.to_str())
        .unwrap_or_default();
    let note = transaction::read_index(&history)
        .ok()
        .flatten()
        .and_then(|index| {
            index
                .entries
                .into_iter()
                .find(|entry| entry.token == target_token)
        })
        .map_or_else(
            || "Восстановление ревизии".into(),
            |entry| format!("Восстановление ревизии r{}", entry.seq),
        );
    let mut next = current.plan.clone();
    next.profiles = saved.profiles;
    next.rules = saved.rules;
    next.devices = saved.devices;
    next.default_target = saved.default_target;
    next.zapret_services = saved.zapret_services;
    next.geo_sources = saved.geo_sources;
    next.saved_checks = saved.saved_checks;
    next.named_sets = saved.named_sets;
    next.games = saved.games;
    next.subscriptions = saved.subscriptions;
    next.exit_groups = saved.exit_groups;
    match app
        .commit_edit(&input.base_revision, next, false, "Панель".into(), note)
        .await
    {
        Ok(_) => public_response(app.snapshot().public.clone()),
        Err(err) => err.into_response(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupRequest {
    scope: String,
    #[serde(default, rename = "deviceMAC")]
    device_mac: String,
}

fn export_rules_json(
    rules: &[routehub_policy::Rule],
    named_sets: &[routehub_policy::NamedSet],
) -> Vec<Value> {
    rules
        .iter()
        .map(|rule| {
            let mut value = serde_json::to_value(rule).unwrap_or_default();
            if let Some(set) = named_sets.iter().find(|entry| entry.id == rule.named_set) {
                if let Some(object) = value.as_object_mut() {
                    object.remove("set");
                    object.remove("namedSet");
                }
                if set.kind == "domains" {
                    value["domain"] = json!(
                        set.entries
                            .iter()
                            .filter_map(|entry| routehub_policy::normalize_routing_domain(entry))
                            .map(|domain| format!("domain:{domain}"))
                            .collect::<Vec<_>>()
                    );
                } else {
                    value["ip"] = json!(set.entries);
                }
            }
            value
        })
        .collect()
}

async fn backup(State(app): State<Arc<App>>, request: Request) -> Response {
    let input: BackupRequest = match authenticated_json(&app, request, 1024).await {
        Ok(input) => input,
        Err(response) => return *response,
    };
    let current = app.snapshot();
    let (disposition, data) = match input.scope.as_str() {
        "rules" => {
            let rules = if input.device_mac.is_empty() {
                &current.plan.rules
            } else {
                let Ok(mac) = routehub_policy::normalize_mac(&input.device_mac) else {
                    return error(StatusCode::BAD_REQUEST, "Некорректный MAC устройства");
                };
                let Some(device) = current.plan.devices.iter().find(|entry| {
                    routehub_policy::normalize_mac(&entry.mac).is_ok_and(|actual| actual == mac)
                }) else {
                    return error(StatusCode::NOT_FOUND, "Устройство не найдено");
                };
                &device.rules
            };
            let exported = export_rules_json(rules, &current.plan.named_sets);
            (
                "attachment; filename=routehub-rules.json",
                serde_json::to_vec_pretty(&json!({"rules":exported})),
            )
        }
        "configuration" if input.device_mac.is_empty() => (
            "attachment; filename=routehub-config.json",
            serde_json::to_vec_pretty(&current.plan),
        ),
        "configuration" => {
            return error(
                StatusCode::BAD_REQUEST,
                "Для экспорта полной конфигурации оставьте выбор устройства пустым",
            );
        }
        _ => {
            return error(
                StatusCode::BAD_REQUEST,
                "Выберите правила или полную конфигурацию",
            );
        }
    };
    let Ok(mut bytes) = data else {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Не удалось подготовить экспорт",
        );
    };
    bytes.push(b'\n');
    (
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        bytes,
    )
        .into_response()
}

async fn authenticated_json<T: serde::de::DeserializeOwned>(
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
        .and_then(|value| value.to_str().ok());
    if media
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        != Some("application/json")
    {
        return Err(Box::new(error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Требуется application/json",
        )));
    }
    body::to_bytes(request.into_body(), limit)
        .await
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or_else(|| {
            Box::new(error(
                StatusCode::BAD_REQUEST,
                "Некорректный запрос управления",
            ))
        })
}

async fn dns_status(State(app): State<Arc<App>>) -> Response {
    Json(app.dns.snapshot().await).into_response()
}

async fn dns_apply(State(app): State<Arc<App>>, request: Request) -> Response {
    let settings = match authenticated_json(&app, request, crate::dns::SETTINGS_LIMIT).await {
        Ok(settings) => settings,
        Err(response) => return *response,
    };
    match tokio::spawn(async move { app.dns.apply(settings).await }).await {
        Ok(Ok(state)) => Json(state).into_response(),
        Ok(Err(err)) => error(
            StatusCode::from_u16(err.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            &err.message,
        ),
        Err(_) => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Не удалось применить DNS",
        ),
    }
}

async fn dns_test(State(app): State<Arc<App>>, request: Request) -> Response {
    let input = match authenticated_json(&app, request, crate::dns::PROBE_LIMIT).await {
        Ok(input) => input,
        Err(response) => return *response,
    };
    match app.dns.test(input).await {
        Ok(result) => Json(json!({"servers":result})).into_response(),
        Err(err) => error(
            StatusCode::from_u16(err.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            &err.message,
        ),
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DnsRefreshRequest {}

async fn dns_blocklist_refresh(State(app): State<Arc<App>>, request: Request) -> Response {
    if !app.auth.can_edit()
        || !Auth::same_origin(request.headers())
        || !app.auth.authorized(request.headers())
    {
        return error(StatusCode::FORBIDDEN, "Доступ к управлению запрещён");
    }
    let bytes = match body::to_bytes(request.into_body(), 1024).await {
        Ok(b) => b,
        Err(_) => return error(StatusCode::BAD_REQUEST, "Некорректный запрос управления"),
    };
    if !bytes.is_empty() && serde_json::from_slice::<DnsRefreshRequest>(&bytes).is_err() {
        return error(StatusCode::BAD_REQUEST, "Некорректный запрос управления");
    }
    match app.dns.refresh_blocklist().await {
        Ok(overview) => Json(overview).into_response(),
        Err(err) => error(
            StatusCode::from_u16(err.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            &err.message,
        ),
    }
}

async fn dns_log(State(app): State<Arc<App>>, uri: Uri) -> Response {
    let mut only_blocked = false;
    let mut q: Option<String> = None;
    let mut client: Option<String> = None;
    let mut limit: usize = 200;

    if let Some(raw_query) = uri.query() {
        for (key, value) in url::form_urlencoded::parse(raw_query.as_bytes()) {
            match key.as_ref() {
                "onlyBlocked" => match value.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" => only_blocked = true,
                    "false" | "0" | "" => only_blocked = false,
                    _ => {
                        return error(StatusCode::BAD_REQUEST, "Некорректный параметр onlyBlocked");
                    }
                },
                "q" => {
                    let trimmed = value.trim();
                    q = (!trimmed.is_empty()).then(|| trimmed.to_owned());
                }
                "client" => {
                    let trimmed = value.trim();
                    client = (!trimmed.is_empty()).then(|| trimmed.to_owned());
                }
                "limit" => {
                    let trimmed = value.trim();
                    if !trimmed.is_empty() {
                        match trimmed.parse::<usize>() {
                            Ok(n) => limit = n.clamp(1, 500),
                            Err(_) => {
                                return error(
                                    StatusCode::BAD_REQUEST,
                                    "Некорректный параметр limit",
                                );
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let search_q = q.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let fetch_limit = if search_q.is_some() { 600 } else { limit };
    let mut log_snapshot =
        app.dns
            .query_log_snapshot(only_blocked, None, client.as_deref(), fetch_limit);
    let active = app.snapshot();
    let neighbors = if app.capture_active {
        app.topology
            .snapshot(&active.plan, true)
            .await
            .neighbors()
            .to_vec()
    } else {
        Vec::new()
    };
    enrich_dns_log_entries(
        &mut log_snapshot.entries,
        &active.plan,
        &active.policy,
        &neighbors,
    );
    if let Some(needle) = search_q {
        filter_dns_log_entries(&mut log_snapshot.entries, needle, limit);
    }
    Json(log_snapshot).into_response()
}

fn filter_dns_log_entries(entries: &mut Vec<crate::dns::DnsLogEntry>, needle: &str, limit: usize) {
    let needle_lower = needle.to_lowercase();
    entries.retain(|entry| {
        entry.domain.to_lowercase().contains(&needle_lower)
            || entry.client.to_lowercase().contains(&needle_lower)
            || entry
                .answer
                .as_deref()
                .is_some_and(|a| a.to_lowercase().contains(&needle_lower))
            || entry
                .device_name
                .as_deref()
                .is_some_and(|n| n.to_lowercase().contains(&needle_lower))
            || entry
                .matched_rule_name
                .as_deref()
                .is_some_and(|r| r.to_lowercase().contains(&needle_lower))
    });
    entries.truncate(limit);
}

fn enrich_dns_log_entries(
    entries: &mut [crate::dns::DnsLogEntry],
    plan: &Plan,
    policy: &routehub_policy::Plan,
    neighbors: &[routehub_policy::Neighbor],
) {
    if entries.is_empty() {
        return;
    }
    let mut device_by_ip: std::collections::HashMap<&str, (Option<String>, Option<String>)> =
        std::collections::HashMap::new();
    for neighbor in neighbors {
        let id = (!neighbor.mac.is_empty()).then(|| neighbor.mac.clone());
        let name = (!neighbor.label.is_empty()).then(|| neighbor.label.clone());
        device_by_ip.insert(neighbor.address.as_str(), (id, name));
    }
    for device in &plan.devices {
        for addr in &device.addresses {
            let slot = device_by_ip
                .entry(addr.as_str())
                .or_insert_with(|| (None, None));
            if !device.mac.is_empty() {
                slot.0 = Some(device.mac.clone());
            }
            if !device.label.is_empty() {
                slot.1 = Some(device.label.clone());
            }
        }
    }

    for entry in entries {
        let canonical_client = entry
            .client
            .parse::<std::net::IpAddr>()
            .ok()
            .map(|ip| ip.to_canonical());
        let lookup_key = canonical_client
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| entry.client.clone());
        let (device_id, device_name) = device_by_ip
            .get(lookup_key.as_str())
            .cloned()
            .unwrap_or((None, None));
        entry.device_id = device_id.clone();
        entry.device_name = device_name;

        if entry.domain.is_empty() {
            continue;
        }
        // Canonicalize to valid LAN IPv4 before passing client_ip into policy.evaluate()
        // so IPv6 or loopback clients never trigger engine.rs IPv4 validation errors.
        let valid_v4 = canonical_client.and_then(|ip| match ip {
            std::net::IpAddr::V4(v4)
                if !v4.is_unspecified()
                    && !v4.is_loopback()
                    && !v4.is_link_local()
                    && !v4.is_multicast()
                    && !v4.is_broadcast() =>
            {
                Some(v4.to_string())
            }
            _ => None,
        });
        let (client_ip, client_mac) = match valid_v4 {
            Some(v4) => (v4, device_id.unwrap_or_default()),
            None => (String::new(), String::new()),
        };
        let dest = routehub_policy::Destination {
            host: entry.domain.clone(),
            network: "tcp".into(),
            port: 443,
            client_ip,
            client_mac,
            ..Default::default()
        };
        if let Ok(decision) = policy.evaluate(&dest) {
            entry.route_action =
                Some(crate::hit_log::classify_action(&decision.target, plan).to_owned());
            entry.matched_rule_name = (!decision.rule.is_empty()).then_some(decision.rule);
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct QuickDomainRequest {
    domain: String,
    action: String,
    #[serde(default)]
    device_mac: Option<String>,
}

fn validate_quick_domain(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('*')
        || trimmed.contains(':')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("Укажите корректный домен без схемы, пути, порта и подстановок");
    }
    let stripped = trimmed.trim_end_matches('.');
    if stripped.is_empty() || stripped.starts_with('.') || stripped.contains("..") {
        return Err("Укажите корректный домен");
    }
    if stripped.parse::<std::net::IpAddr>().is_ok() {
        return Err("Укажите доменное имя, а не IP-адрес");
    }
    let Some(normalized) = routehub_policy::normalize_routing_domain(stripped) else {
        return Err("Некорректное доменное имя");
    };
    if !normalized.contains('.') || normalized.parse::<std::net::IpAddr>().is_ok() {
        return Err("Укажите корректное доменное имя (например, example.com)");
    }
    Ok(normalized)
}

fn is_unscoped_exact_domain_rule(rule: &routehub_policy::Rule, domain: &str) -> bool {
    rule.cidr.trim().is_empty()
        && rule.geo_ip.trim().is_empty()
        && rule.geo_site.trim().is_empty()
        && rule.named_set.trim().is_empty()
        && rule.network.trim().is_empty()
        && rule.port == 0
        && !rule.exact
        && (rule.match_kind.is_empty()
            || rule.match_kind.eq_ignore_ascii_case("auto")
            || rule.match_kind.eq_ignore_ascii_case("suffix"))
        && routehub_policy::normalize_routing_domain(&rule.domain).as_deref() == Some(domain)
}

fn unique_quick_rule_name(
    domain: &str,
    existing_rules: &[routehub_policy::Rule],
    include_synthetic_zapret: bool,
) -> String {
    let mut used: std::collections::HashSet<String> = existing_rules
        .iter()
        .map(|r| r.name.trim().to_owned())
        .collect();
    if include_synthetic_zapret {
        for (title, hosts) in [
            ("YouTube", crate::zapret::YOUTUBE_DOMAINS),
            ("Discord", crate::zapret::DISCORD_DOMAINS),
        ] {
            for host in hosts.split(',') {
                used.insert(format!("Zapret {title} · {host}"));
            }
        }
    }
    if !used.contains(domain) {
        return domain.to_owned();
    }
    let quick = format!("Быстрое · {domain}");
    if !used.contains(&quick) {
        return quick;
    }
    for n in 2..=10_000_usize {
        let candidate = format!("{domain} #{n}");
        if !used.contains(&candidate) {
            return candidate;
        }
    }
    format!("quick-{domain}")
}

fn upsert_quick_domain_rule(
    rules: &mut Vec<routehub_policy::Rule>,
    domain: &str,
    target: &str,
    include_synthetic_zapret: bool,
) -> String {
    if let Some(pos) = rules
        .iter()
        .position(|rule| is_unscoped_exact_domain_rule(rule, domain))
    {
        let mut rule = rules.remove(pos);
        rule.target = target.to_owned();
        rule.disabled = false;
        let name = rule.name.clone();
        rules.insert(0, rule);
        return name;
    }
    let name = unique_quick_rule_name(domain, rules, include_synthetic_zapret);
    rules.insert(
        0,
        routehub_policy::Rule {
            name: name.clone(),
            domain: domain.to_owned(),
            target: target.to_owned(),
            ..Default::default()
        },
    );
    name
}

fn verified_dhcp_addresses_for_mac(bindings: &[Binding], target_mac: &str) -> Vec<String> {
    let mut owners: std::collections::HashMap<
        std::net::Ipv4Addr,
        std::collections::HashMap<String, bool>,
    > = std::collections::HashMap::new();
    for row in bindings {
        let Ok(mac) = routehub_policy::normalize_mac(&row.mac) else {
            continue;
        };
        let Ok(ip) = row.address.parse::<std::net::Ipv4Addr>() else {
            continue;
        };
        if ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_multicast()
            || ip.is_broadcast()
        {
            continue;
        }
        let fixed = owners.entry(ip).or_default().entry(mac).or_default();
        *fixed |= row.fixed;
    }
    let mut verified: Vec<std::net::Ipv4Addr> = owners
        .into_iter()
        .filter_map(|(ip, map)| {
            (map.len() == 1 && map.get(target_mac).copied().unwrap_or(false)).then_some(ip)
        })
        .collect();
    verified.sort_unstable();
    verified.into_iter().map(|ip| ip.to_string()).collect()
}

fn apply_quick_domain_for_device(
    devices: &mut Vec<routehub_policy::Device>,
    mac: &str,
    verified_addresses: Vec<String>,
    fallback_label: String,
    domain: &str,
    target: &str,
) -> Result<String, &'static str> {
    if let Some(device) = devices
        .iter_mut()
        .find(|d| routehub_policy::normalize_mac(&d.mac).ok().as_deref() == Some(mac))
    {
        if device.mode == "fixed" {
            return Err(
                "Устройство использует фиксированный маршрут (fixed): снимите фиксацию перед добавлением правил",
            );
        }
        if device.mode.is_empty() || device.mode == "global" {
            device.mode = "inherit".into();
            device.default_target.clear();
            device.addresses = verified_addresses;
        } else if device.addresses.is_empty() {
            device.addresses = verified_addresses;
        }
        Ok(upsert_quick_domain_rule(
            &mut device.rules,
            domain,
            target,
            false,
        ))
    } else {
        let mut rules = Vec::new();
        let name = upsert_quick_domain_rule(&mut rules, domain, target, false);
        devices.push(routehub_policy::Device {
            mac: mac.to_owned(),
            label: fallback_label,
            addresses: verified_addresses,
            mode: "inherit".into(),
            default_target: String::new(),
            rules,
        });
        Ok(name)
    }
}

async fn quick_domain(State(app): State<Arc<App>>, request: Request) -> Response {
    let input: QuickDomainRequest = match authenticated_json(&app, request, 4096).await {
        Ok(input) => input,
        Err(response) => return *response,
    };
    let domain = match validate_quick_domain(&input.domain) {
        Ok(d) => d,
        Err(msg) => return error(StatusCode::BAD_REQUEST, msg),
    };
    let action = input.action.trim().to_ascii_lowercase();
    let target = match action.as_str() {
        "vpn" => "@vpn",
        "direct" => "direct",
        "zapret" => "zapret",
        "block" => "@block",
        _ => {
            return error(
                StatusCode::BAD_REQUEST,
                "Укажите действие: vpn, direct, zapret или block",
            );
        }
    };
    let requested_mac = match input
        .device_mac
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match routehub_policy::normalize_mac(raw) {
            Ok(mac) => Some(mac),
            Err(msg) => return error(StatusCode::BAD_REQUEST, &msg),
        },
        None => None,
    };
    if app.has_pending_lan_trial() {
        return error(
            StatusCode::CONFLICT,
            crate::lan_mode_api::TRIAL_LOCK_MESSAGE,
        );
    }

    for attempt in 0..3_usize {
        if app.has_pending_lan_trial() {
            return error(
                StatusCode::CONFLICT,
                crate::lan_mode_api::TRIAL_LOCK_MESSAGE,
            );
        }
        let active = app.snapshot();
        if action == "zapret" {
            let zapret_active = active.plan.zapret
                && (active.runtime["zapret"]["youtube"]["enabled"] == true
                    || active.runtime["zapret"]["discord"]["enabled"] == true);
            if !zapret_active {
                return error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Zapret не активен: включите сервис YouTube или Discord перед добавлением правила",
                );
            }
        }

        let mut next = active.plan.clone();
        let rule_name = if let Some(mac) = requested_mac.as_deref() {
            let Some(bindings) =
                inventory_for(&app.topology, &active.plan, app.capture_active).await
            else {
                return error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Для правил отдельных устройств нужен активный перехват LAN и подтверждённая привязка DHCP",
                );
            };
            let verified_addresses = verified_dhcp_addresses_for_mac(&bindings, mac);
            if verified_addresses.is_empty() {
                return error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Устройство не имеет подтверждённой уникальной привязки DHCP",
                );
            }
            let fallback_label = if next
                .devices
                .iter()
                .any(|d| routehub_policy::normalize_mac(&d.mac).ok().as_deref() == Some(mac))
            {
                String::new()
            } else {
                app.topology
                    .snapshot(&active.plan, true)
                    .await
                    .neighbors()
                    .iter()
                    .find(|n| routehub_policy::normalize_mac(&n.mac).ok().as_deref() == Some(mac))
                    .map(|n| n.label.clone())
                    .unwrap_or_default()
            };
            match apply_quick_domain_for_device(
                &mut next.devices,
                mac,
                verified_addresses,
                fallback_label,
                &domain,
                target,
            ) {
                Ok(name) => name,
                Err(msg) => return error(StatusCode::UNPROCESSABLE_ENTITY, msg),
            }
        } else {
            upsert_quick_domain_rule(&mut next.rules, &domain, target, true)
        };

        let note = match requested_mac.as_deref() {
            Some(mac) => format!("Быстрое правило ({mac}): {domain} → {action}"),
            None => format!("Быстрое правило: {domain} → {action}"),
        };
        match app
            .commit_edit_outcome(&active.revision, next, false, "Панель".into(), note)
            .await
        {
            Ok(outcome) => {
                return Json(json!({
                    "ok": true,
                    "domain": domain,
                    "action": action,
                    "ruleName": rule_name,
                    "hotReloaded": outcome.hot_reloaded,
                    "revision": outcome.revision_number,
                }))
                .into_response();
            }
            Err(err)
                if err.status == StatusCode::CONFLICT
                    && !app.has_pending_lan_trial()
                    && attempt < 2 =>
            {
                continue;
            }
            Err(err) => return err.into_response(),
        }
    }
    ServerError::conflict().into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyClearRequest {}

async fn dns_log_clear(
    State(app): State<Arc<App>>,
    request: Request,
) -> Result<Json<Value>, ServerError> {
    let _: EmptyClearRequest = crate::subscriptions_api::read_input(&app, request).await?;
    app.dns.clear_query_log();
    Ok(Json(json!({ "cleared": true })))
}

async fn panel_logs(State(app): State<Arc<App>>, uri: Uri) -> Response {
    let mut source: &'static str = "routehub";
    let mut lines: usize = 200;
    let mut q: Option<String> = None;

    if let Some(raw_query) = uri.query() {
        for (key, value) in url::form_urlencoded::parse(raw_query.as_bytes()) {
            match key.as_ref() {
                "source" => match value.trim() {
                    "" | "routehub" => source = "routehub",
                    "update-helper" => source = "update-helper",
                    _ => {
                        return error(
                            StatusCode::BAD_REQUEST,
                            "Неизвестный источник логов (доступны routehub и update-helper)",
                        );
                    }
                },
                "lines" => {
                    let trimmed = value.trim();
                    if !trimmed.is_empty() {
                        match trimmed.parse::<usize>() {
                            Ok(n) => lines = n.clamp(1, 500),
                            Err(_) => {
                                return error(
                                    StatusCode::BAD_REQUEST,
                                    "Некорректный параметр lines",
                                );
                            }
                        }
                    }
                }
                "q" => {
                    let trimmed = value.trim();
                    q = (!trimmed.is_empty()).then(|| trimmed.to_owned());
                }
                _ => {}
            }
        }
    }

    let path = match source {
        "routehub" => app.log.as_ref().map(|log| log.active_path().to_path_buf()),
        "update-helper" => Some(app.data_dir.join("update-helper.log")),
        _ => None,
    };
    let response = tokio::task::spawn_blocking(move || {
        crate::storage::read_log_tail(source, path.as_deref(), lines, q.as_deref())
    })
    .await
    .unwrap_or_else(|_| crate::storage::PanelLogsResponse {
        source,
        path: String::new(),
        total_bytes: 0,
        truncated: false,
        lines: Vec::new(),
    });
    Json(response).into_response()
}

async fn capabilities(State(app): State<Arc<App>>) -> Json<Value> {
    let availability = |enabled: bool, reason: &str| {
        if enabled {
            json!({"available":true})
        } else {
            json!({"available":false,"reason":reason})
        }
    };
    let coverage_state = |state: &str, note: &str| json!({"state":state,"note":note});
    let lan = app.capture_active;
    let effective_mode = app.effective_lan_mode();
    let mode = if !effective_mode.is_empty() {
        effective_mode.as_str()
    } else {
        app.status["lanMode"].as_str().unwrap_or("socks")
    };
    let trial_pending = app.has_pending_lan_trial();
    let (v4tcp_state, v4udp_state) = match (lan, mode, trial_pending) {
        (true, "tproxy", false) => ("verified", "verified"),
        (true, "tproxy", true) => ("configured", "configured"),
        (true, "redirect-tcp", _) => ("configured", "unsupported"),
        _ => ("unsupported", "unsupported"),
    };
    let label = match mode {
        "redirect-tcp" => "TCP REDIRECT",
        "tproxy" => "TPROXY",
        _ => "Локальный SOCKS",
    };
    let model = std::fs::read_to_string("/proc/device-tree/model")
        .ok()
        .map(|s| {
            s.trim_matches(|c: char| c == '\0' || c.is_whitespace())
                .to_owned()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Keenetic".into());
    let can_write = app.auth.can_edit();
    let snap = app.snapshot();
    let zapret = snap.plan.zapret && app.zapret.capability().await;
    let zapret_action = availability(
        zapret,
        "Zapret не установлен или недоступен в текущем режиме",
    );
    let dns_state = serde_json::to_value(app.dns.snapshot().await).unwrap_or_default();
    let dns_lan = dns_state["lanAvailable"] == true;
    let probe_parallelism = crate::storage::available_probe_concurrency();
    let features = json!({
        "segments":availability(false,"Модуль управляет только настроенной сетью"),
        "devices":availability(lan,"Нужен действующий перехват LAN и закреплённый IPv4-адрес клиента"),
        "deviceGroups":availability(false,"Группы устройств пока не поддерживаются"),
        "namedSets":availability(true,""),
        "activeVpnHealth":availability(app.health.is_some(),"Локальный канал проверки VPN недоступен"),
        "gamePresets":availability(true,""),
        "subscriptions":availability(true,""),
        "exitGroups":availability(true,""),
        "engineSelection":availability(false,"Ядро определяется типом профиля и установкой модуля"),
        "updates":availability(cfg!(all(target_os="linux",target_arch="aarch64")),"Обновление Xray доступно для установленного ядра Linux ARM64"),
        "savedChecks":availability(lan,"Для проверок маршрутов нужен перехват LAN"),
        "dnsVpn":availability(true,""),
        "dnsViaVpn":availability(true,""),
        "dnsCustomBlacklist":availability(true,""),
        "dnsLAN":availability(dns_lan,"Подключение LAN к резолверу недоступно"),
        "bootSettings":availability(true,""),
        "profileMetadata":availability(true,""),
        "profilePause":availability(true,""),
        "awgTuning":availability(true,""),
        "hitLog":availability(true,""),
        "zapretZeroDowntime":availability(true,""),
        "zapretPro":availability(zapret,"Zapret2 Pro недоступен в текущей конфигурации"),
        "lanModeSwitch":availability(lan,"Переключение режима перехвата доступно при активном захвате LAN"),
        "multiSegmentLan":availability(true,""),
        "tproxyProbe":availability(true,""),
        "backup":availability(can_write,"Войдите с правом изменения настроек"),
        "realTest":availability(true,""),
        "revisions":availability(true,"")
    });
    Json(json!({
        "access":if can_write {"write"} else {"read"},
        "profileProbeConcurrency":probe_parallelism,
        "device":{"model":model,"name":model,"firmware":"—","arch":if std::env::consts::ARCH=="aarch64"{"arm64"}else{std::env::consts::ARCH},"entware":"—"},
        "routehub":{"version":env!("CARGO_PKG_VERSION"),"build":"embedded"},
        "interception":{"mode":mode,"label":label,"notes":["Модуль управляет настроенной IPv4-подсетью и дополнительными сегментами LAN"],"coverage":{
            "v4tcp":coverage_state(v4tcp_state,"Зависит от настроенной подсети и правил перехвата"),
            "v4udp":coverage_state(v4udp_state,"Перехват UDP доступен в режиме TPROXY"),
            "v6tcp":coverage_state("unsupported","Перехват IPv6 не реализован"),
            "v6udp":coverage_state("unsupported","Перехват IPv6 не реализован")}},
        "actions":{"keenetic":availability(false,"Выбор отдельной политики Keenetic недоступен"),
            "direct":availability(true,""),"vpn":availability(true,""),"zapret":zapret_action,
            "block":availability(true,""),"inherit":availability(true,"")},
        "perSsidPolicy":availability(false,"Перехват не различает SSID"),
        "perDeviceDns":availability(false,"Резолвер использует единую политику DNS"),
        "zapret":zapret_action,
        "gameRouting":{"routeAtOpen":availability(lan,"Для прямого маршрута новых TCP-соединений нужен действующий перехват LAN"),
            "udpRouteAtOpen":availability(lan && mode == "tproxy","Для прямого маршрута UDP нужен режим TPROXY"),
            "lateSignalPriority":availability(false,"Наблюдение Netfilter показывает совпадения и не управляет открытыми соединениями"),
            "intelliQos":availability(false,"Категорийный приоритет настраивается в KeeneticOS"),
            "strictPriority":availability(false,"Управление сетевым приоритетом отдельных потоков недоступно")},
        "ipv6":availability(false,"Перехват клиентов поддерживает IPv4"),
        "trialApply":availability(false,"Пробный запуск требует изолированного перехвата для клиента"),
        "liveObservation":availability(crate::diagnostics_api::observation_available(&app.snapshot().plan,lan),
            "Для наблюдения нужны активная IPv4-подсеть RouteHub и доступ к таблице соединений Netfilter"),
        "ispUplinks":[{"id":"isp-main","name":"Подключение по умолчанию","iface":""}],
        "features":features
    }))
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct ExtraSegmentsUpdate {
    revision: Option<String>,
    segments: Vec<crate::config::ExtraLanSegment>,
}

async fn current_tproxy_probe(app: &App) -> crate::lan::TproxyProbe {
    if let Some(cached) = app
        .tproxy_probe
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
    {
        return cached;
    }
    let fresh = crate::lan::probe_tproxy(&app.helper_dir).await;
    *app.tproxy_probe
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(fresh.clone());
    fresh
}

async fn get_extra_segments(State(app): State<Arc<App>>) -> Json<Value> {
    let snapshot = app.snapshot();
    let tproxy = current_tproxy_probe(&app).await;
    Json(json!({
        "segments": snapshot.plan.extra_segments,
        "tproxy": tproxy,
    }))
}

async fn put_extra_segments(State(app): State<Arc<App>>, request: Request) -> Response {
    let input: ExtraSegmentsUpdate = match authenticated_json(&app, request, 16 << 10).await {
        Ok(input) => input,
        Err(response) => return *response,
    };
    if app.has_pending_lan_trial() {
        return error(
            StatusCode::CONFLICT,
            crate::lan_mode_api::TRIAL_LOCK_MESSAGE,
        );
    }
    let active = app.snapshot();
    if let Some(rev) = input.revision.as_deref()
        && !rev.is_empty()
        && rev != active.revision
    {
        return ServerError::conflict().into_response();
    }
    if let Err(err) = crate::config::validate_extra_segments(
        &input.segments,
        active
            .plan
            .transparent
            .as_ref()
            .map(|t| t.interface.as_str()),
        active.plan.transparent.as_ref().map(|t| t.source.as_str()),
    ) {
        return error(StatusCode::BAD_REQUEST, &err.to_string());
    }
    let mut next = active.plan.clone();
    next.extra_segments = input.segments;
    match app
        .commit_edit(
            &active.revision,
            next,
            false,
            "Панель".into(),
            "Обновлены дополнительные LAN-сегменты".into(),
        )
        .await
    {
        Ok(revision) => {
            let latest = app.snapshot();
            let tproxy = current_tproxy_probe(&app).await;
            Json(json!({
                "ok": true,
                "revision": revision,
                "segments": latest.plan.extra_segments,
                "tproxy": tproxy,
            }))
            .into_response()
        }
        Err(err) => err.into_response(),
    }
}

async fn post_tproxy_probe(State(app): State<Arc<App>>, request: Request) -> Response {
    if !app.auth.can_edit()
        || !Auth::same_origin(request.headers())
        || !app.auth.authorized(request.headers())
    {
        return error(StatusCode::FORBIDDEN, "Доступ к управлению запрещён");
    }
    let probe = crate::lan::probe_tproxy(&app.helper_dir).await;
    *app.tproxy_probe
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(probe.clone());
    Json(probe).into_response()
}

async fn watch_profile_unpause(app: Arc<App>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(15));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        if app.has_pending_lan_trial() {
            continue;
        }
        let now = Utc::now();
        let active = app.snapshot();
        let expired: Vec<String> = active
            .plan
            .profiles
            .iter()
            .filter(|p| {
                p.disabled
                    && p.paused_until
                        .as_deref()
                        .and_then(|raw| chrono::DateTime::parse_from_rfc3339(raw).ok())
                        .is_some_and(|until| until.with_timezone(&Utc) <= now)
            })
            .map(|p| p.id.clone())
            .collect();
        if expired.is_empty() {
            continue;
        }
        let mut next = active.plan.clone();
        for profile in &mut next.profiles {
            if expired.iter().any(|id| id == &profile.id) {
                profile.disabled = false;
                profile.paused_until = None;
            }
        }
        if app
            .commit_edit(
                &active.revision,
                next,
                false,
                "RouteHub".into(),
                format!(
                    "Автоматическое снятие паузы профилей: {}",
                    expired.join(", ")
                ),
            )
            .await
            .is_ok()
        {
            app.diagnostics.event(
                "profile",
                "info",
                "Профили",
                "Автоматическое снятие паузы",
                expired.join(", "),
            );
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceRequest {
    service: String,
}

async fn zapret_auto(State(app): State<Arc<App>>, request: Request) -> Response {
    let input: ServiceRequest = match authenticated_json(&app, request, 512).await {
        Ok(input) => input,
        Err(response) => return *response,
    };
    if !matches!(input.service.as_str(), "youtube" | "discord") {
        return error(StatusCode::BAD_REQUEST, "Укажите YouTube или Discord");
    }
    let snapshot = app.snapshot();
    if !snapshot.plan.zapret {
        return error(
            StatusCode::CONFLICT,
            "Zapret не разрешён в конфигурации RouteHub",
        );
    }
    let zapret_rt = &snapshot.runtime["zapret"];
    let custom_active = (zapret_rt["youtube"]["enabled"] == true
        && zapret_rt["youtube"]["strategy"] == "custom")
        || (zapret_rt["discord"]["enabled"] == true
            && zapret_rt["discord"]["strategy"] == "custom");
    if custom_active {
        return error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "для проверки отдельных конфигураций отключите общий локальный профиль Zapret",
        );
    }
    // Critic B3: Run 3-stage auto-tune OUTSIDE Worker so ExitGroup failover & panel edits are NEVER starved!
    let test_udp = app.effective_lan_mode() == "tproxy";
    let (checks, recommended) = match app.zapret.auto_probe(&input.service, test_udp).await {
        Ok(res) => res,
        Err(crate::zapret::AutoProbeError::Busy) => {
            return error(
                StatusCode::TOO_MANY_REQUESTS,
                "Дождитесь завершения текущей проверки Zapret",
            );
        }
        Err(crate::zapret::AutoProbeError::BadRequest(msg)) => {
            return error(StatusCode::BAD_REQUEST, &msg);
        }
    };
    let runtime = if let Some(strategy) = recommended.clone() {
        let (result, recv) = oneshot::channel();
        if app
            .updates
            .try_send(WorkerMessage::Runtime(
                RuntimeChange::Zapret(ZapretChange {
                    service: input.service,
                    enabled: true,
                    strategy,
                }),
                result,
            ))
            .is_err()
        {
            return ServerError::unavailable().into_response();
        }
        match recv.await {
            Ok(Ok(rt)) => rt,
            Ok(Err(err)) => return err.into_response(),
            Err(_) => return ServerError::unavailable().into_response(),
        }
    } else {
        app.runtime_view().await
    };
    let mut body = json!({
        "checks": &checks,
        "scores": &checks,
        "zeroInterruption": true,
        "runtime": runtime,
    });
    if let Some(rec) = recommended {
        body["recommendedId"] = json!(rec);
    }
    Json(body).into_response()
}

async fn zapret_test(State(app): State<Arc<App>>, request: Request) -> Response {
    let input: ServiceRequest = match authenticated_json(&app, request, 256).await {
        Ok(input) => input,
        Err(response) => return *response,
    };
    if !matches!(input.service.as_str(), "youtube" | "discord") {
        return error(
            StatusCode::BAD_REQUEST,
            "Укажите сервис YouTube или Discord",
        );
    }
    let current = app.snapshot();
    let state = &current.runtime["zapret"];
    if state[&input.service]["enabled"] != true {
        let message = if state["youtube"]["enabled"] == true || state["discord"]["enabled"] == true
        {
            "Набор Zapret для сервиса выключен в применённой конфигурации."
        } else {
            "Движок Zapret RouteHub выключен."
        };
        return Json(json!({"service":input.service,"status":"disabled","zeroInterruption":true,"message":message}))
            .into_response();
    }
    let Ok(mut result) = app.zapret.test(&input.service).await else {
        return error(
            StatusCode::TOO_MANY_REQUESTS,
            "Дождитесь завершения текущей проверки Zapret",
        );
    };
    let latest = app.snapshot();
    if result["status"] == "verified"
        && (current.revision != latest.revision || state != &latest.runtime["zapret"])
    {
        result["status"] = json!("unverified");
        result["message"] =
            json!("HTTPS ответил, но во время проверки изменилась конфигурация RouteHub.");
    }
    Json(result).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BootCheckRequest {}

async fn boot_check(State(app): State<Arc<App>>, request: Request) -> Response {
    let _: BootCheckRequest = match authenticated_json(&app, request, 2048).await {
        Ok(input) => input,
        Err(response) => return *response,
    };
    let current = app.snapshot();
    let runtime = &current.runtime;
    let mut checks = ["vpn", "youtube", "discord"]
        .map(|id| json!({"id":id,"status":"disabled","message":"Автозапуск выключен."}));
    if runtime["boot"]["vpn"] == true {
        let profile = runtime["boot"]["profile"]
            .as_str()
            .filter(|id| !id.is_empty())
            .or_else(|| current.profile_references()[0]);
        let ready =
            profile.is_some_and(|id| current.plan.profiles.iter().any(|entry| entry.id == id));
        let message = if ready {
            "Профиль выбран. Доступность туннеля здесь не проверяется."
        } else {
            "Профиль отсутствует или имеет некорректные параметры."
        };
        checks[0] =
            json!({"id":"vpn","status":if ready {"ready"} else {"unavailable"},"message":message});
    }
    let boot = Selected {
        youtube: runtime["boot"]["zapretYouTube"] == true,
        discord: runtime["boot"]["zapretDiscord"] == true,
        youtube_strategy: runtime["zapret"]["youtube"]["strategy"]
            .as_str()
            .unwrap_or_default()
            .into(),
        discord_strategy: runtime["zapret"]["discord"]["strategy"]
            .as_str()
            .unwrap_or_default()
            .into(),
        ..Default::default()
    };
    let helper_error = if current.plan.zapret && boot.zapret_active() {
        app.zapret
            .check_ready(&boot)
            .await
            .err()
            .map(|err| err.to_string())
    } else {
        None
    };
    for (i, (id, enabled, strategy)) in [
        ("youtube", boot.youtube, &boot.youtube_strategy),
        ("discord", boot.discord, &boot.discord_strategy),
    ]
    .into_iter()
    .enumerate()
    {
        if !enabled {
            continue;
        }
        let error = helper_error.as_deref().or_else(|| {
            (!current.plan.zapret || !app.zapret.has_strategy(id, strategy))
                .then_some("Проверьте разрешение режима Zapret и наличие выбранной стратегии.")
        });
        checks[i + 1] = json!({"id":id,"status":if error.is_some() {"unavailable"} else {"ready"},
            "message":error.unwrap_or("Стратегия подготовлена для запуска при загрузке.")});
    }
    Json(json!({"checks":checks})).into_response()
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct GeoRequest {
    id: Option<String>,
    all: bool,
    force: bool,
}

async fn geo_update(State(app): State<Arc<App>>, request: Request) -> Response {
    if !app.auth.can_edit()
        || !Auth::same_origin(request.headers())
        || !app.auth.authorized(request.headers())
    {
        return error(StatusCode::FORBIDDEN, "Доступ к управлению запрещён");
    }
    let content_type_is_json = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        == Some("application/json");
    let bytes = match body::to_bytes(request.into_body(), 1024).await {
        Ok(b) => b,
        Err(_) => return error(StatusCode::BAD_REQUEST, "Некорректный запрос управления"),
    };
    let input: GeoRequest = if bytes.iter().all(u8::is_ascii_whitespace) {
        GeoRequest::default()
    } else {
        if !content_type_is_json {
            return error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Требуется application/json",
            );
        }
        match serde_json::from_slice(&bytes) {
            Ok(parsed) => parsed,
            Err(_) => return error(StatusCode::BAD_REQUEST, "Некорректный запрос управления"),
        }
    };
    let id_trimmed = input.id.as_deref().map(str::trim).unwrap_or("");
    let ids = if input.all || id_trimmed.is_empty() || id_trimmed == "*" {
        app.snapshot().geo.source_ids()
    } else {
        vec![id_trimmed.to_owned()]
    };
    let summary = match app.refresh_geo_ids_with_force(ids, input.force).await {
        Ok(summary) => summary,
        Err(err) => return err.into_response(),
    };
    let active = app.snapshot();
    Json(json!({
        "sources": active.geo.status(),
        "revision": active.revision,
        "updated": summary.updated,
        "unchanged": summary.unchanged,
        "failed": summary.failed,
        "reloaded": summary.reloaded,
    }))
    .into_response()
}

async fn watch_geo(app: Arc<App>) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let due = app.snapshot().geo.due_updates(Utc::now());
        if !due.is_empty() {
            let _ = app.refresh_geo_ids(due).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_plan_update_supports_games_only_and_checks_only() {
        let plan = Plan::default();
        let preset = crate::config::GamePreset {
            id: "preset-1".into(),
            name: "Game".into(),
            enabled: true,
            ..Default::default()
        };
        let games_update = PlanUpdate {
            revision: "rev".into(),
            profiles: None,
            rules: None,
            default_target: None,
            devices: None,
            zapret_services: None,
            geo_sources: None,
            named_sets: None,
            games: Some(vec![preset]),
            saved_checks: None,
            exit_groups: None,
            extra_segments: None,
        };
        let (merged, checks_only) = merge_plan_update(&plan, games_update).unwrap();
        assert!(!checks_only);
        assert_eq!(merged.games.len(), 1);
        assert_eq!(merged.games[0].id, "preset-1");

        let empty_update = PlanUpdate {
            revision: "rev".into(),
            profiles: None,
            rules: None,
            default_target: None,
            devices: None,
            zapret_services: None,
            geo_sources: None,
            named_sets: None,
            games: None,
            saved_checks: None,
            exit_groups: None,
            extra_segments: None,
        };
        assert!(merge_plan_update(&plan, empty_update).is_err());
    }

    #[test]
    fn public_plan_exposes_additive_revision_number() {
        let plan = Plan::default();
        let bytes = public_plan(&plan, "0123456789abcdef0123456789abcdef", 7).unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["revision"], "0123456789abcdef0123456789abcdef");
        assert_eq!(value["revisionNumber"], 7);
    }

    #[test]
    fn handoff_validation_requires_private_file_and_matching_pid() {
        let dir = tempfile::Builder::new()
            .prefix("routehub-rust-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = dir.path().join("handoff.json");
        let pid = std::process::id();
        let state = HandoffState {
            version: 1,
            pid,
            start_stamp: process_start_stamp(pid).unwrap_or(1),
            runtime_dir: dir.path().to_path_buf(),
            xray_pid: Some(pid),
            xray_config_path: None,
            xray_assets: None,
            routing_api_dir: None,
            xray_version: "26.11.9".into(),
            capture_active: false,
            dns_lan_active: false,
            zapret_active: false,
            managed_core_path: None,
            system_xray_version: None,
            managed_xray_version: None,
            health_port: 12345,
            health_user: "u".into(),
            health_pass: "p".into(),
            selected: Some(Selected {
                vpn: false,
                profile: "p2".into(),
                ..Default::default()
            }),
            last_profile: "p2".into(),
            sessions: vec![crate::auth::HandoffSession {
                digest: "ab".repeat(32),
                remaining_secs: 600,
            }],
            exit_group_active: std::collections::HashMap::new(),
            access_log_enabled: false,
        };
        transaction::stage(&path, &state)
            .unwrap()
            .persist(&path)
            .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_validated_handoff(&path).is_none());

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let loaded = read_validated_handoff(&path).expect("valid handoff");
        assert_eq!(loaded.pid, pid);
        assert_eq!(loaded.sessions.len(), 1);
        assert_eq!(loaded.sessions[0].remaining_secs, 600);
        assert!(!path.exists());
    }

    #[test]
    fn can_adopt_handoff_xray_requires_empty_awg_live_pid_and_existing_config() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("xray.json");
        std::fs::write(&cfg, b"{}").unwrap();
        let state = HandoffState {
            version: 1,
            pid: 100,
            start_stamp: 1,
            runtime_dir: dir.path().to_path_buf(),
            xray_pid: Some(200),
            xray_config_path: Some(cfg),
            xray_assets: None,
            routing_api_dir: None,
            xray_version: "26.11.9".into(),
            capture_active: false,
            dns_lan_active: false,
            zapret_active: false,
            managed_core_path: None,
            system_xray_version: None,
            managed_xray_version: None,
            health_port: 0,
            health_user: String::new(),
            health_pass: String::new(),
            selected: None,
            last_profile: String::new(),
            sessions: Vec::new(),
            exit_group_active: std::collections::HashMap::new(),
            access_log_enabled: false,
        };
        assert!(can_adopt_handoff_xray(Some(&state), true, |_| true));
        // Active managed AWG disables adoption (must NOT skip pin_catalog_profiles).
        assert!(!can_adopt_handoff_xray(Some(&state), false, |_| true));
        // Dead Xray PID disables adoption.
        assert!(!can_adopt_handoff_xray(Some(&state), true, |_| false));
        // Missing handoff disables adoption.
        assert!(!can_adopt_handoff_xray(None, true, |_| true));
    }

    #[test]
    fn restore_handoff_selection_preserves_live_vpn_and_zapret_state() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let helper_dir = dir.path().join("helpers");
        let strategies_dir = data_dir.join("zapret-strategies");
        std::fs::create_dir_all(&strategies_dir).unwrap();
        let strategy_file = strategies_dir.join("youtube-variant-1.args");
        std::fs::write(&strategy_file, "--filter-tcp=443\n--lua-desync=fake\n").unwrap();
        std::fs::set_permissions(&strategy_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let zapret = Zapret::new(helper_dir, data_dir);

        let mut plan = Plan::default();
        plan.zapret = true;
        plan.profiles = vec![
            routehub_subscriptions::Profile {
                id: "p1".into(),
                protocol: "vless".into(),
                ..Default::default()
            },
            routehub_subscriptions::Profile {
                id: "p2".into(),
                protocol: "vless".into(),
                ..Default::default()
            },
        ];
        let mut settings = Some(Settings {
            boot: crate::runtime::Boot {
                vpn: true,
                profile: "p1".into(),
                zapret_youtube: false,
                zapret_discord: true,
            },
            last_profile: "p1".into(),
            youtube_strategy: "variant-1".into(),
            discord_strategy: "variant-2".into(),
        });
        let handoff = HandoffState {
            version: 1,
            pid: 100,
            start_stamp: 1,
            runtime_dir: dir.path().to_path_buf(),
            xray_pid: None,
            xray_config_path: None,
            xray_assets: None,
            routing_api_dir: None,
            xray_version: String::new(),
            capture_active: false,
            dns_lan_active: false,
            zapret_active: true,
            managed_core_path: None,
            system_xray_version: None,
            managed_xray_version: None,
            health_port: 0,
            health_user: String::new(),
            health_pass: String::new(),
            selected: Some(Selected {
                vpn: false,
                profile: "p2".into(),
                youtube: true,
                discord: true,
                youtube_strategy: "variant-1".into(),
                discord_strategy: "variant-2".into(),
            }),
            last_profile: "p2".into(),
            sessions: Vec::new(),
            exit_group_active: std::collections::HashMap::new(),
            access_log_enabled: false,
        };

        let (restored, zapret_before) =
            restore_handoff_selection(&plan, &mut settings, Some(&handoff), false, &zapret);
        assert!(!restored.vpn);
        assert_eq!(restored.profile, "p2");
        assert!(restored.youtube);
        assert!(!restored.discord);
        assert_eq!(restored.youtube_strategy, "variant-1");
        assert_eq!(settings.as_ref().unwrap().last_profile, "p2");
        assert!(zapret_before.youtube);
        assert!(zapret_before.discord);
        assert!(zapret_before.zapret_differs(&restored));
    }

    #[test]
    fn plan_only_saved_checks_detects_non_dataplane_edits() {
        let mut a = Plan::default();
        let mut b = Plan::default();
        assert!(!plan_only_saved_checks(&a, &b));

        b.saved_checks.push(
            serde_json::from_value(json!({
                "id": "chk-1",
                "name": "Test check",
                "source": { "type": "segment", "segmentId": "br0" },
                "target": "example.com",
                "family": "v4",
                "proto": "tcp",
                "port": 443,
                "expect": "direct",
                "required": false
            }))
            .unwrap(),
        );
        assert!(plan_only_saved_checks(&a, &b));

        b.default_target = "@block".into();
        assert!(!plan_only_saved_checks(&a, &b));
        let (by, note, changes) = describe_commit(&a, &b);
        assert_eq!(by, "Панель");
        assert!(note.contains("маршрут по умолчанию"));
        assert!(changes >= 2);
        a.default_target = "@block".into();
        assert!(plan_only_saved_checks(&a, &b));
    }

    #[test]
    fn sync_plan_zapret_services_updates_public_plan_without_changing_revision_or_boot() {
        let mut plan = Plan::default();
        plan.zapret = true;
        plan.zapret_services = Some(crate::config::ZapretServices {
            youtube: true,
            discord: false,
        });
        let selected = Selected {
            youtube: false,
            discord: true,
            youtube_strategy: "variant-1".into(),
            discord_strategy: "variant-2".into(),
            ..Default::default()
        };
        let synced = sync_plan_zapret_services(&plan, &selected).expect("services changed");
        assert!(sync_plan_zapret_services(&synced, &selected).is_none());

        let boot = crate::runtime::Boot {
            vpn: false,
            profile: String::new(),
            zapret_youtube: false,
            zapret_discord: false,
        };
        let published = publish(
            synced,
            &selected,
            "26.11.9",
            &boot,
            "0123456789abcdef0123456789abcdef".into(),
            3,
            None,
            Arc::new(GeoCache::default()),
            &std::collections::HashMap::new(),
        )
        .unwrap();

        let public_val: Value = serde_json::from_slice(&published.public).unwrap();
        assert_eq!(public_val["revisionNumber"], 3);
        assert_eq!(public_val["zapretServices"]["youtube"], false);
        assert_eq!(public_val["zapretServices"]["discord"], true);
        assert_eq!(published.runtime["zapret"]["youtube"]["enabled"], false);
        assert_eq!(published.runtime["zapret"]["discord"]["enabled"], true);
        assert_eq!(published.runtime["boot"]["zapretYouTube"], false);
        assert_eq!(published.runtime["boot"]["zapretDiscord"], false);
    }

    #[tokio::test]
    async fn zapret_runtime_view_exposes_counters_and_udp_reachability() {
        let dir = tempfile::tempdir().unwrap();
        let helper_dir = dir.path().join("helpers");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&helper_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        let helper = helper_dir.join("routehub-zapret");
        std::fs::write(
            &helper,
            "#!/bin/sh\ncase \"$1\" in\n  counters) echo 'packets=25 bytes=8192 queue_seq=30 diag_packets=5 mode=connbytes' ;;\n  *) exit 1 ;;\nesac\n",
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();

        let zapret = Zapret::new(helper_dir, data_dir);
        let tproxy = crate::config::Transparent {
            interface: "br0".into(),
            source: "192.168.1.0/24".into(),
            port: 12345,
            mode: "tproxy".into(),
        };
        let redirect = crate::config::Transparent {
            mode: "redirect-tcp".into(),
            ..tproxy.clone()
        };

        let tproxy_mode = active_lan_mode(true, Some(&tproxy));
        let redirect_mode = active_lan_mode(true, Some(&redirect));
        let mut counters_tp = None;
        for _ in 0..5 {
            if let Some(c) = zapret.counters(tproxy_mode).await {
                counters_tp = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let counters_tp = counters_tp.expect("zapret counters helper should succeed for tproxy");
        let mut counters_rd = None;
        for _ in 0..5 {
            if let Some(c) = zapret.counters(redirect_mode).await {
                counters_rd = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let counters_rd =
            counters_rd.expect("zapret counters helper should succeed for redirect-tcp");

        let plan = Plan::default();
        let selected = Selected::default();
        let boot = crate::runtime::Boot::default();
        let mut state = selected.state("26.11.9", &plan, &boot, true);
        apply_zapret_runtime_view(
            &mut state,
            vec![],
            true,
            "running",
            Some("v72".into()),
            tproxy_mode,
            Some(&counters_tp),
        );
        assert_eq!(state["zapret"]["packets"], 25);
        assert_eq!(state["zapret"]["bytes"], 8192);
        assert_eq!(state["zapret"]["queueSeq"], 30);
        assert_eq!(state["zapret"]["packetsSeen"], true);
        assert_eq!(state["zapret"]["mode"], "connbytes");
        assert_eq!(state["zapret"]["udpReachable"], true);
        assert_eq!(state["zapret"]["lanMode"], "tproxy");

        apply_zapret_runtime_view(
            &mut state,
            vec![],
            true,
            "running",
            Some("v72".into()),
            redirect_mode,
            Some(&counters_rd),
        );
        assert_eq!(state["zapret"]["udpReachable"], false);
        assert_eq!(state["zapret"]["lanMode"], "redirect-tcp");

        apply_zapret_runtime_view(
            &mut state,
            vec![],
            true,
            "running",
            Some("v72".into()),
            redirect_mode,
            None,
        );
        assert_eq!(state["zapret"]["udpReachable"], false);
        assert_eq!(state["zapret"]["lanMode"], "redirect-tcp");
        assert!(state["zapret"].get("packets").is_none());
        assert!(state["zapret"].get("bytes").is_none());
        assert!(state["zapret"].get("queueSeq").is_none());
        assert!(state["zapret"].get("packetsSeen").is_none());
    }

    #[test]
    fn export_rules_strips_set_key() {
        let named_sets = vec![
            routehub_policy::NamedSet {
                id: "set-domains".into(),
                name: "Streaming".into(),
                kind: "domains".into(),
                entries: vec!["Example.COM".into(), "sub.test.org".into()],
            },
            routehub_policy::NamedSet {
                id: "set-ips".into(),
                name: "Servers".into(),
                kind: "ips".into(),
                entries: vec!["198.51.100.10/32".into(), "203.0.113.0/24".into()],
            },
        ];
        let rules = vec![
            routehub_policy::Rule {
                name: "Domain set rule".into(),
                named_set: "set-domains".into(),
                target: "vpn".into(),
                ..Default::default()
            },
            routehub_policy::Rule {
                name: "IP set rule".into(),
                named_set: "set-ips".into(),
                target: "direct".into(),
                ..Default::default()
            },
            routehub_policy::Rule {
                name: "Plain rule".into(),
                domain: "plain.example".into(),
                target: "direct".into(),
                ..Default::default()
            },
        ];

        let exported = export_rules_json(&rules, &named_sets);
        assert_eq!(exported.len(), 3);

        // Domain NamedSet rule: no "set" or "namedSet", expanded "domain" array present.
        assert!(exported[0].get("set").is_none());
        assert!(exported[0].get("namedSet").is_none());
        assert_eq!(
            exported[0]["domain"],
            json!(["domain:example.com", "domain:sub.test.org"])
        );

        // IP NamedSet rule: no "set" or "namedSet", expanded "ip" array present.
        assert!(exported[1].get("set").is_none());
        assert!(exported[1].get("namedSet").is_none());
        assert_eq!(
            exported[1]["ip"],
            json!(["198.51.100.10/32", "203.0.113.0/24"])
        );

        // Plain rule unaffected.
        assert!(exported[2].get("set").is_none());
        assert_eq!(exported[2]["domain"], "plain.example");
    }

    #[tokio::test]
    async fn panel_logs_tail_filter_and_redaction() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let rt_dir = dir.path().join("rt");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&rt_dir).unwrap();

        let routehub_log_path = data_dir.join("routehub.log");
        let mut big_lines = String::new();
        // Exceed 256 KiB so truncated=true triggers on tail read.
        for i in 0..4000 {
            big_lines.push_str(&format!(
                "2026-12-23T00:00:00Z INFO padding-line-{i:04}-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n"
            ));
        }
        big_lines.push_str(
            "2026-12-23T00:01:00Z WARN proxy socks5h://alice:s3cr3tpass@127.0.0.1:1080 failed\n",
        );
        big_lines.push_str("2026-12-23T00:01:01Z WARN header Authorization: Bearer eyJTopSecretToken123 rejected\n");
        big_lines.push_str(
            "2026-12-23T00:01:02Z WARN header X-RouteHub-Key: panel-secret-key-xyz999 denied\n",
        );
        big_lines.push_str("2026-12-23T00:01:03Z INFO Ошибка подключения к серверу VPN\n");
        std::fs::write(&routehub_log_path, &big_lines).unwrap();

        let helper_log_path = data_dir.join("update-helper.log");
        std::fs::write(
            &helper_log_path,
            "step 1: starting helper\nstep 2: Authorization: Basic dXNlcjpwYXNz\nstep 3: done\n",
        )
        .unwrap();

        let logger = Arc::new(Log::new(routehub_log_path));
        let key = "test-panel-logs-key-1234567890".to_owned();
        let mut app_inner = Arc::try_unwrap(
            App::test_storage_app(data_dir.clone(), rt_dir, Some(logger), Some(key.clone())).await,
        )
        .ok()
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        app_inner.authority = addr.to_string();
        let app = Arc::new(app_inner);

        let routes = Router::new()
            .route("/api/panel/logs", get(panel_logs))
            .route("/api/dns/log", get(dns_log))
            .route("/api/dns/log/clear", post(dns_log_clear))
            .layer(middleware::from_fn_with_state(app.clone(), boundary))
            .with_state(Arc::clone(&app));
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                routes.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        // 1. Auth required via boundary for /api/panel/logs and /api/dns/log
        let unauth_logs = client
            .get(format!("{base}/api/panel/logs"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_logs.status(), reqwest::StatusCode::UNAUTHORIZED);
        let unauth_dns_log = client
            .get(format!("{base}/api/dns/log"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_dns_log.status(), reqwest::StatusCode::UNAUTHORIZED);

        // 2. Unknown source rejected with HTTP 400
        let bad_src = client
            .get(format!("{base}/api/panel/logs?source=etc-passwd"))
            .header("X-RouteHub-Key", &key)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_src.status(), reqwest::StatusCode::BAD_REQUEST);

        // 3. Default source=routehub tail + redaction + truncated=true
        let res = client
            .get(format!("{base}/api/panel/logs?lines=5"))
            .header("X-RouteHub-Key", &key)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK);
        let body: Value = serde_json::from_slice(&res.bytes().await.unwrap()).unwrap();
        assert_eq!(body["source"], "routehub");
        assert_eq!(body["truncated"], true);
        assert!(body["totalBytes"].as_u64().unwrap() > crate::storage::LOG_TAIL_MAX_BYTES);
        let lines = body["lines"].as_array().unwrap();
        assert_eq!(lines.len(), 5);
        assert!(
            lines[1]
                .as_str()
                .unwrap()
                .contains("socks5h://***@127.0.0.1:1080")
        );
        assert!(!lines[1].as_str().unwrap().contains("s3cr3tpass"));
        assert!(
            lines[2]
                .as_str()
                .unwrap()
                .contains("Authorization: [REDACTED] rejected")
        );
        assert!(!lines[2].as_str().unwrap().contains("eyJTopSecretToken123"));
        assert!(
            lines[3]
                .as_str()
                .unwrap()
                .contains("X-RouteHub-Key: [REDACTED] denied")
        );
        assert!(
            !lines[3]
                .as_str()
                .unwrap()
                .contains("panel-secret-key-xyz999")
        );

        // 4. Filter applies AFTER redaction (cannot leak secret via ?q=) and supports case-insensitive Cyrillic
        let probe_secret = client
            .get(format!("{base}/api/panel/logs?q=s3cr3tpass"))
            .header("X-RouteHub-Key", &key)
            .send()
            .await
            .unwrap();
        let probe_body: Value =
            serde_json::from_slice(&probe_secret.bytes().await.unwrap()).unwrap();
        assert_eq!(probe_body["lines"].as_array().unwrap().len(), 0);

        let cyrillic_filter = client
            .get(format!(
                "{base}/api/panel/logs?q=%D0%BE%D1%88%D0%B8%D0%B1%D0%BA%D0%B0"
            ))
            .header("X-RouteHub-Key", &key)
            .send()
            .await
            .unwrap();
        let cyr_body: Value =
            serde_json::from_slice(&cyrillic_filter.bytes().await.unwrap()).unwrap();
        assert_eq!(cyr_body["lines"].as_array().unwrap().len(), 1);
        assert!(
            cyr_body["lines"][0]
                .as_str()
                .unwrap()
                .contains("Ошибка подключения")
        );

        // 5. source=update-helper reads update-helper.log and redacts Basic auth
        let helper_res = client
            .get(format!("{base}/api/panel/logs?source=update-helper"))
            .header("X-RouteHub-Key", &key)
            .send()
            .await
            .unwrap();
        assert_eq!(helper_res.status(), reqwest::StatusCode::OK);
        let helper_body: Value =
            serde_json::from_slice(&helper_res.bytes().await.unwrap()).unwrap();
        assert_eq!(helper_body["source"], "update-helper");
        assert_eq!(helper_body["truncated"], false);
        let hlines = helper_body["lines"].as_array().unwrap();
        assert_eq!(hlines.len(), 3);
        assert_eq!(hlines[1], "step 2: Authorization: [REDACTED]");

        // 6. Missing update-helper.log returns empty cleanly
        std::fs::remove_file(&helper_log_path).unwrap();
        let missing_res = client
            .get(format!("{base}/api/panel/logs?source=update-helper"))
            .header("X-RouteHub-Key", &key)
            .send()
            .await
            .unwrap();
        assert_eq!(missing_res.status(), reqwest::StatusCode::OK);
        let missing_body: Value =
            serde_json::from_slice(&missing_res.bytes().await.unwrap()).unwrap();
        assert_eq!(missing_body["totalBytes"], 0);
        assert_eq!(missing_body["lines"].as_array().unwrap().len(), 0);

        // 7. GET /api/dns/log + POST /api/dns/log/clear auth, CSRF, deny_unknown_fields
        let dns_get = client
            .get(format!("{base}/api/dns/log?limit=50"))
            .header("X-RouteHub-Key", &key)
            .send()
            .await
            .unwrap();
        assert_eq!(dns_get.status(), reqwest::StatusCode::OK);
        let dns_body: Value = serde_json::from_slice(&dns_get.bytes().await.unwrap()).unwrap();
        assert_eq!(dns_body["totalQueries"], 0);
        assert_eq!(dns_body["totalBlocked"], 0);
        assert!(dns_body["entries"].is_array());
        assert!(dns_body["topBlocked"].is_array());

        // Clear rejects missing Origin (403) and unknown fields (400), accepts {} (200)
        let clear_no_origin = client
            .post(format!("{base}/api/dns/log/clear"))
            .header("X-RouteHub-Key", &key)
            .header("Content-Type", "application/json")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(clear_no_origin.status(), reqwest::StatusCode::FORBIDDEN);

        let clear_extra = client
            .post(format!("{base}/api/dns/log/clear"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(r#"{"extra":true}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(clear_extra.status(), reqwest::StatusCode::BAD_REQUEST);

        let clear_ok = client
            .post(format!("{base}/api/dns/log/clear"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(clear_ok.status(), reqwest::StatusCode::OK);
        let clear_body: Value = serde_json::from_slice(&clear_ok.bytes().await.unwrap()).unwrap();
        assert_eq!(clear_body["cleared"], true);

        server.abort();
    }

    #[tokio::test]
    async fn encrypted_backup_restore_reconciles_different_profiles_and_rolls_back_without_recreating_alerts()
     {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("etc");
        let rt_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        let config_path = data_dir.join("config.json");

        // Reserve a free port for the mock SOCKS5 Xray process.
        let sock_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_port = sock_probe.local_addr().unwrap().port();
        drop(sock_probe);

        // Minimal mock Xray executable (handles `run -test` and `run -c` serving SOCKS5 handshake).
        let mock_xray = dir.path().join("mock-xray");
        let py_script = [
            "#!/usr/bin/env python3",
            "import sys, socket, signal",
            "if '-test' in sys.argv:",
            "    sys.exit(0)",
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
            "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)",
            &format!("s.bind(('127.0.0.1', {socks_port}))"),
            "s.listen(8)",
            "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))",
            "while True:",
            "    c, _ = s.accept()",
            "    try:",
            "        c.recv(16)",
            "        c.sendall(b'\\x05\\x00')",
            "    finally:",
            "        c.close()",
            "",
        ]
        .join("\n");
        std::fs::write(&mock_xray, py_script).unwrap();
        std::fs::set_permissions(&mock_xray, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Live state has active & boot profile "old-awg-0" (completely absent from backup!).
        let mut live_plan = Plan {
            panel_host: "127.0.0.1".into(),
            panel_port: 18387,
            socks_port,
            default_target: "old-awg-0".into(),
            profiles: vec![routehub_subscriptions::Profile {
                id: "old-awg-0".into(),
                protocol: "amneziawg".into(),
                interface: "nwg2".into(),
                ..Default::default()
            }],
            ..Plan::default()
        };
        let geo = Arc::new(GeoCache::default());
        live_plan.normalize(&geo).unwrap();
        transaction::stage(&config_path, &live_plan)
            .unwrap()
            .persist(&config_path)
            .unwrap();

        let live_settings = Settings {
            boot: crate::runtime::Boot {
                vpn: true,
                profile: "old-awg-0".into(),
                ..Default::default()
            },
            last_profile: "old-awg-0".into(),
            ..Default::default()
        };
        let rt_path = config_path.with_file_name("runtime.json");
        transaction::stage(&rt_path, &live_settings)
            .unwrap()
            .persist(&rt_path)
            .unwrap();

        let live_selected = Selected {
            vpn: true,
            profile: "old-awg-0".into(),
            ..Default::default()
        };
        let initial_rev = "11111111111111111111111111111111".to_owned();
        let published = publish(
            live_plan.clone(),
            &live_selected,
            "26.11.9",
            &live_settings.boot,
            initial_rev.clone(),
            1,
            None,
            geo.clone(),
            &std::collections::HashMap::new(),
        )
        .unwrap();

        let key = "0123456789abcdef0123456789abcdef".to_owned();
        let auth = Arc::new(Auth::new(
            data_dir.join("panel-password.json"),
            Some(key.clone()),
        ));
        let dns = crate::dns::DnsControl::start(
            data_dir.clone(),
            None,
            "127.0.0.0/8".parse().unwrap(),
            None,
            None,
            false,
            Vec::new(),
        )
        .await
        .unwrap();
        let (updates, receiver) = mpsc::channel(4);
        let (alerts, _alerts_rx) = crate::alerts::AlertDispatcher::load(&data_dir);
        let telemetry = Arc::new(crate::telemetry::Telemetry::with_alerts(
            data_dir.clone(),
            Some(alerts.clone()),
        ));
        let zapret = Arc::new(Zapret::new(data_dir.join("helpers"), data_dir.clone()));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let app = Arc::new(App {
            authority: addr.to_string(),
            allowed: "127.0.0.0/8".parse().unwrap(),
            auth,
            state: RwLock::new(Arc::new(published)),
            status: json!({}),
            log: None,
            config_path: config_path.clone(),
            helper_dir: data_dir.join("helpers"),
            engine_path: mock_xray.clone(),
            data_dir: data_dir.clone(),
            updates,
            topology: crate::topology::TopologyCache::default(),
            capture_active: false,
            effective_lan_mode: RwLock::new(String::new()),
            lan_trial_view: RwLock::new(None),
            telemetry,
            zapret,
            health: None,
            subscriptions: Default::default(),
            core_runtime_dir: rt_dir.path().to_path_buf(),
            cores: Default::default(),
            updater: Default::default(),
            storage: crate::storage::StorageState::load(&data_dir),
            diagnostics: crate::diagnostics_api::Diagnostics::default(),
            hit_log: Arc::new(crate::hit_log::HitLog::new(
                rt_dir.path().join(crate::hit_log::ACCESS_LOG_FILENAME),
                false,
            )),
            tproxy_probe: RwLock::new(None),
            dns,
            xray_core_meta: RwLock::new(crate::core_store::XrayCoreMeta::default()),
            managed_awg_ports: RwLock::new(std::collections::HashMap::new()),
            geo_slot: tokio::sync::Semaphore::new(1),
            exit_groups: Arc::new(crate::exit_groups::ExitGroupManager::new()),
            alerts,
            backup_slot: tokio::sync::Semaphore::new(1),
        });

        let mut worker = Worker {
            app: Arc::clone(&app),
            config: config_path.clone(),
            receiver,
            engine: None,
            last_config: None,
            digest: [0u8; 32],
            selected: live_selected,
            settings: live_settings,
            version: "25.1.1".into(),
            socks: SocketAddr::from(([127, 0, 0, 1], socks_port)),
            capture: None,
            capture_activated: false,
            pending_lan_trial: None,
            awg: crate::managed_awg::Pool::default(),
            managed: None,
            handoff_managed_path: None,
            catalog_pin_pending: false,
            backoff_step: 0,
            _runtime_dir: RuntimeDir::Temp(rt_dir),
        };
        let (_stop_tx, stop_rx) = oneshot::channel::<ShutdownAction>();
        let worker_task = tokio::spawn(async move {
            let _ = run_transactions(&mut worker, stop_rx).await;
            if let Some(engine) = worker.engine.take() {
                let _ = engine.stop().await;
            }
        });

        let routes = Router::new()
            .route(
                "/api/runtime",
                get(|State(a): State<Arc<App>>| async move { Json(a.runtime_view().await) }),
            )
            .merge(crate::backup::router())
            .layer(middleware::from_fn_with_state(app.clone(), boundary))
            .with_state(Arc::clone(&app));
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                routes.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        // Build an encrypted backup with a completely different profile ID ("new-vless-1")!
        let backup_plan = Plan {
            panel_host: "10.99.0.1".into(),
            panel_network: "10.99.0.0/24".into(),
            panel_port: 19999,
            socks_port: 19998,
            default_target: "new-vless-1".into(),
            profiles: vec![routehub_subscriptions::Profile {
                id: "new-vless-1".into(),
                protocol: "vless".into(),
                outbound: Some(json!({
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "203.0.113.20", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}]}]}
                })),
                ..Default::default()
            }],
            ..Plan::default()
        };
        let backup_bundle = crate::backup::BackupBundle {
            schema_version: crate::backup::BUNDLE_SCHEMA_VERSION,
            config: backup_plan,
            dns: Some(crate::dns::Settings::fallback()),
            runtime: Some(Settings {
                boot: crate::runtime::Boot {
                    vpn: true,
                    profile: "new-vless-1".into(),
                    ..Default::default()
                },
                last_profile: "new-vless-1".into(),
                ..Default::default()
            }),
            alerts: None,
        };
        let password = "restore-test-password";
        let envelope = crate::backup::encrypt_bundle(&backup_bundle, password).unwrap();

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        // 1. dryRun: true MUST succeed with 200 OK
        let dry_body = serde_json::to_vec(&json!({
            "backup": envelope,
            "password": password,
            "dryRun": true,
            "baseRevision": initial_rev,
            "preserveNetwork": true
        }))
        .unwrap();
        let dry_res = client
            .post(format!("{base}/api/backup/restore"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(dry_body)
            .send()
            .await
            .unwrap();
        assert_eq!(dry_res.status(), reqwest::StatusCode::OK);
        let dry_json: Value = serde_json::from_slice(&dry_res.bytes().await.unwrap()).unwrap();
        assert_eq!(dry_json["ok"], true);
        assert_eq!(dry_json["dryRun"], true);

        // 2. dryRun: false MUST succeed (200 OK, NOT 422!) and update selected.profile to "new-vless-1"!
        assert!(
            !crate::alerts::alerts_path(&data_dir).exists(),
            "alerts.json should be absent initially"
        );
        let live_body = serde_json::to_vec(&json!({
            "backup": envelope,
            "password": password,
            "dryRun": false,
            "baseRevision": initial_rev,
            "preserveNetwork": true
        }))
        .unwrap();
        let live_res = client
            .post(format!("{base}/api/backup/restore"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(live_body)
            .send()
            .await
            .unwrap();
        let status = live_res.status();
        let bytes = live_res.bytes().await.unwrap();
        assert_eq!(
            status,
            reqwest::StatusCode::OK,
            "cross-profile restore failed: {}",
            String::from_utf8_lossy(&bytes)
        );
        let restored_json: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(restored_json["ok"], true);
        assert_eq!(restored_json["dryRun"], false);

        let rt_res = client
            .get(format!("{base}/api/runtime"))
            .send()
            .await
            .unwrap();
        let rt_json: Value = serde_json::from_slice(&rt_res.bytes().await.unwrap()).unwrap();
        assert_eq!(rt_json["vpn"]["profile"], "new-vless-1");
        assert_eq!(rt_json["vpn"]["enabled"], true);
        assert_eq!(rt_json["boot"]["profile"], "new-vless-1");
        assert_eq!(app.snapshot().plan.panel_host, "127.0.0.1");
        assert_eq!(app.snapshot().plan.socks_port, socks_port);
        assert!(
            !crate::alerts::alerts_path(&data_dir).exists(),
            "alerts.json must remain absent when not in backup"
        );

        server.abort();
        drop(_stop_tx);
        let _ = worker_task.await;
    }

    #[tokio::test]
    async fn wave4_http_endpoints_hit_log_awg_params_pause_extra_segments_tproxy_and_capabilities()
    {
        use base64::{Engine as _, engine::general_purpose::STANDARD};

        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let rt_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();

        // Mock Xray binary that accepts -test and opens a TCP listener on socks_port.
        let socks_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks_probe.local_addr().unwrap().port();
        drop(socks_probe);

        let mock_xray = dir.path().join("mock-xray");
        std::fs::write(
            &mock_xray,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then\n  echo \"Xray 25.1.1\"\n  exit 0\nfi\nfor arg in \"$@\"; do\n  if [ \"$arg\" = \"-test\" ]; then exit 0; fi\ndone\nexec python3 -c \"import socket, signal, sys\ns = socket.socket()\ns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\ns.bind(('127.0.0.1', {socks_port}))\ns.listen(5)\nsignal.signal(signal.SIGTERM, lambda *a: sys.exit(0))\nwhile True:\n    c, _ = s.accept()\n    c.recv(3)\n    c.sendall(b'\\x05\\x00')\n    c.close()\n\"\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock_xray, std::fs::Permissions::from_mode(0o755)).unwrap();

        let key_b64 = STANDARD.encode([9u8; 32]);
        let awg_cfg = format!(
            "[Interface]\nPrivateKey={key_b64}\nAddress=10.7.0.2/32\nMTU=1280\n[Peer]\nPublicKey={key_b64}\nEndpoint=198.51.100.1:51820\nAllowedIPs=0.0.0.0/0\nPersistentKeepalive=20\n"
        );
        let config_path = data_dir.join("config.json");
        let mut live_plan = Plan {
            panel_host: "127.0.0.1".into(),
            panel_port: 18952,
            socks_port,
            profiles: vec![
                routehub_subscriptions::Profile {
                    id: "awg-managed".into(),
                    protocol: "amneziawg".into(),
                    awg_config: awg_cfg,
                    awg_version: "2.0".into(),
                    ..Default::default()
                },
                routehub_subscriptions::Profile {
                    id: "vless-1".into(),
                    protocol: "vless".into(),
                    uri: "vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443".into(),
                    ..Default::default()
                },
            ],
            ..Plan::default()
        };
        let geo = Arc::new(GeoCache::default());
        live_plan.normalize(&geo).unwrap();
        transaction::stage(&config_path, &live_plan)
            .unwrap()
            .persist(&config_path)
            .unwrap();

        let initial_rev = "22222222222222222222222222222222".to_owned();
        let live_selected = Selected::default();
        let live_settings = Settings::default();
        let published = publish(
            live_plan.clone(),
            &live_selected,
            "26.11.9",
            &live_settings.boot,
            initial_rev.clone(),
            1,
            None,
            geo.clone(),
            &std::collections::HashMap::new(),
        )
        .unwrap();

        let key = "0123456789abcdef0123456789abcdef".to_owned();
        let auth = Arc::new(Auth::new(
            data_dir.join("panel-password.json"),
            Some(key.clone()),
        ));
        let dns = crate::dns::DnsControl::start(
            data_dir.clone(),
            None,
            "127.0.0.0/8".parse().unwrap(),
            None,
            None,
            false,
            Vec::new(),
        )
        .await
        .unwrap();
        let (updates, receiver) = mpsc::channel(8);
        let (alerts, _alerts_rx) = crate::alerts::AlertDispatcher::load(&data_dir);
        let telemetry = Arc::new(crate::telemetry::Telemetry::with_alerts(
            data_dir.clone(),
            Some(alerts.clone()),
        ));
        let zapret = Arc::new(Zapret::new(data_dir.join("helpers"), data_dir.clone()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let app = Arc::new(App {
            authority: addr.to_string(),
            allowed: "127.0.0.0/8".parse().unwrap(),
            auth,
            state: RwLock::new(Arc::new(published)),
            status: json!({}),
            log: None,
            config_path: config_path.clone(),
            helper_dir: data_dir.join("helpers"),
            engine_path: mock_xray.clone(),
            data_dir: data_dir.clone(),
            updates,
            topology: crate::topology::TopologyCache::default(),
            capture_active: false,
            effective_lan_mode: RwLock::new(String::new()),
            lan_trial_view: RwLock::new(None),
            telemetry,
            zapret,
            health: None,
            subscriptions: Default::default(),
            core_runtime_dir: rt_dir.path().to_path_buf(),
            cores: Default::default(),
            updater: Default::default(),
            storage: crate::storage::StorageState::load(&data_dir),
            diagnostics: crate::diagnostics_api::Diagnostics::default(),
            hit_log: Arc::new(crate::hit_log::HitLog::new(
                rt_dir.path().join(crate::hit_log::ACCESS_LOG_FILENAME),
                true,
            )),
            tproxy_probe: RwLock::new(None),
            dns,
            xray_core_meta: RwLock::new(crate::core_store::XrayCoreMeta::default()),
            managed_awg_ports: RwLock::new(std::collections::HashMap::new()),
            geo_slot: tokio::sync::Semaphore::new(1),
            exit_groups: Arc::new(crate::exit_groups::ExitGroupManager::new()),
            alerts,
            backup_slot: tokio::sync::Semaphore::new(1),
        });

        let mut worker = Worker {
            app: Arc::clone(&app),
            config: config_path.clone(),
            receiver,
            engine: None,
            last_config: None,
            digest: [0u8; 32],
            selected: live_selected,
            settings: live_settings,
            version: "25.1.1".into(),
            socks: SocketAddr::from(([127, 0, 0, 1], socks_port)),
            capture: None,
            capture_activated: false,
            pending_lan_trial: None,
            awg: crate::managed_awg::Pool::default(),
            managed: None,
            handoff_managed_path: None,
            catalog_pin_pending: false,
            backoff_step: 0,
            _runtime_dir: RuntimeDir::Temp(rt_dir),
        };
        let (_stop_tx, stop_rx) = oneshot::channel::<ShutdownAction>();
        let worker_task = tokio::spawn(async move {
            let _ = run_transactions(&mut worker, stop_rx).await;
            if let Some(engine) = worker.engine.take() {
                let _ = engine.stop().await;
            }
        });

        let routes = Router::new()
            .route("/api/panel/capabilities", get(capabilities))
            .route(
                "/api/network/extra-segments",
                get(get_extra_segments).put(put_extra_segments),
            )
            .route("/api/network/tproxy-probe", post(post_tproxy_probe))
            .merge(crate::subscriptions_api::router())
            .merge(crate::diagnostics_api::router())
            .layer(middleware::from_fn_with_state(app.clone(), boundary))
            .with_state(Arc::clone(&app));

        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                routes.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let base = format!("http://{addr}");
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // 1. Capabilities expose all Wave 4 feature flags
        let cap: Value = serde_json::from_slice(
            &client
                .get(format!("{base}/api/panel/capabilities"))
                .header("X-RouteHub-Key", &key)
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap(),
        )
        .unwrap();
        for feat in [
            "hitLog",
            "zapretZeroDowntime",
            "profilePause",
            "awgTuning",
            "dnsViaVpn",
            "dnsCustomBlacklist",
            "multiSegmentLan",
            "tproxyProbe",
        ] {
            assert_eq!(
                cap["features"][feat]["available"], true,
                "missing capability flag {feat}"
            );
        }

        // 2. Hit-Log GET (requires auth; pendingRestart=true initially) + clear
        let hl_unauth = client
            .get(format!("{base}/api/panel/hit-log?limit=50"))
            .send()
            .await
            .unwrap();
        assert_eq!(hl_unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        let hl: Value = serde_json::from_slice(
            &client
                .get(format!("{base}/api/panel/hit-log?limit=50"))
                .header("X-RouteHub-Key", &key)
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(hl["pendingRestart"], true);
        assert_eq!(hl["enabled"], false);
        assert_eq!(hl["entries"].as_array().unwrap().len(), 0);

        let cleared: Value = serde_json::from_slice(
            &client
                .post(format!("{base}/api/panel/hit-log/clear"))
                .header("X-RouteHub-Key", &key)
                .header("Origin", &base)
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(cleared["cleared"], 0);

        // 3. AWG params update (valid + invalid MTU)
        let bad_mtu = client
            .put(format!("{base}/api/exits/profiles/awg-managed/awg-params"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(r#"{"mtu":400,"keepaliveSec":25}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_mtu.status(), reqwest::StatusCode::BAD_REQUEST);

        let ok_awg = client
            .put(format!("{base}/api/exits/profiles/awg-managed/awg-params"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(r#"{"mtu":1360,"keepaliveSec":30}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(ok_awg.status(), reqwest::StatusCode::OK);
        let awg_json: Value = serde_json::from_slice(&ok_awg.bytes().await.unwrap()).unwrap();
        assert_eq!(awg_json["ok"], true);
        assert_eq!(awg_json["mtu"], 1360);
        assert_eq!(awg_json["keepaliveSec"], 30);

        // 4. Profile pause + unpause
        let until = (Utc::now() + chrono::TimeDelta::hours(1))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let paused = client
            .put(format!("{base}/api/exits/profiles/vless-1/pause"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(&json!({"disabled": true, "pausedUntil": until})).unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(paused.status(), reqwest::StatusCode::OK);
        let paused_json: Value = serde_json::from_slice(&paused.bytes().await.unwrap()).unwrap();
        assert_eq!(paused_json["ok"], true);
        assert_eq!(paused_json["disabled"], true);
        assert_eq!(paused_json["pausedUntil"], until);

        // 5. Extra segments GET + PUT + TPROXY probe POST
        let segs_put = client
            .put(format!("{base}/api/network/extra-segments"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(
                serde_json::to_vec(&json!({
                    "segments": [{
                        "iface": "br2",
                        "cidr": "192.168.2.0/24",
                        "routerIp": "192.168.2.1",
                        "enabled": true
                    }]
                }))
                .unwrap(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(segs_put.status(), reqwest::StatusCode::OK);
        let segs_json: Value = serde_json::from_slice(&segs_put.bytes().await.unwrap()).unwrap();
        assert_eq!(segs_json["ok"], true);
        assert_eq!(segs_json["segments"][0]["iface"], "br2");
        assert_eq!(segs_json["segments"][0]["routerIp"], "192.168.2.1");

        let segs_get: Value = serde_json::from_slice(
            &client
                .get(format!("{base}/api/network/extra-segments"))
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(segs_get["segments"].as_array().unwrap().len(), 1);
        assert!(segs_get["tproxy"]["checkedAt"].is_string());

        let probe_res = client
            .post(format!("{base}/api/network/tproxy-probe"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .send()
            .await
            .unwrap();
        assert_eq!(probe_res.status(), reqwest::StatusCode::OK);
        let probe_json: Value = serde_json::from_slice(&probe_res.bytes().await.unwrap()).unwrap();
        assert!(probe_json["supported"].is_boolean());
        assert!(probe_json["xtTproxy"].is_boolean());
        assert!(probe_json["xtSocket"].is_boolean());

        server.abort();
        drop(_stop_tx);
        let _ = worker_task.await;
    }

    #[test]
    fn merge_plan_update_treats_extra_segments_as_dataplane_and_rejects_in_tproxy_mode() {
        let seg = crate::config::ExtraLanSegment {
            iface: "br2".into(),
            cidr: "192.168.2.0/24".into(),
            router_ip: "192.168.2.1".into(),
            enabled: true,
        };
        let base_redirect = Plan {
            panel_host: "192.168.1.1".into(),
            panel_network: "192.168.1.0/24".into(),
            transparent: Some(crate::config::Transparent {
                interface: "br0".into(),
                source: "192.168.1.0/24".into(),
                port: 18954,
                mode: "redirect-tcp".into(),
            }),
            ..Plan::default()
        };

        // savedChecks + extraSegments without profiles/rules MUST NOT be classified as checks_only
        let err_checks = merge_plan_update(
            &base_redirect,
            PlanUpdate {
                revision: "rev1".into(),
                saved_checks: Some(Vec::new()),
                extra_segments: Some(vec![seg.clone()]),
                ..PlanUpdate::default()
            },
        )
        .err()
        .unwrap();
        assert!(err_checks.to_string().contains("Укажите ревизию"));

        // games + extraSegments without profiles/rules MUST NOT be classified as games_only
        assert!(
            merge_plan_update(
                &base_redirect,
                PlanUpdate {
                    revision: "rev1".into(),
                    games: Some(Vec::new()),
                    extra_segments: Some(vec![seg.clone()]),
                    ..PlanUpdate::default()
                },
            )
            .is_err()
        );

        // exitGroups + extraSegments without profiles/rules MUST NOT be classified as exit_groups_only
        assert!(
            merge_plan_update(
                &base_redirect,
                PlanUpdate {
                    revision: "rev1".into(),
                    exit_groups: Some(Vec::new()),
                    extra_segments: Some(vec![seg.clone()]),
                    ..PlanUpdate::default()
                },
            )
            .is_err()
        );

        // profiles + rules + savedChecks + extraSegments succeeds with non_dataplane == false
        let (merged, non_dataplane) = merge_plan_update(
            &base_redirect,
            PlanUpdate {
                revision: "rev1".into(),
                profiles: Some(Vec::new()),
                rules: Some(Vec::new()),
                saved_checks: Some(Vec::new()),
                extra_segments: Some(vec![seg.clone()]),
                ..PlanUpdate::default()
            },
        )
        .unwrap();
        assert!(!non_dataplane);
        assert_eq!(merged.extra_segments, vec![seg.clone()]);

        // In alpha.10, enabled extraSegments are unlocked in TPROXY mode as well (Critic H5).
        let mut base_tproxy = base_redirect.clone();
        base_tproxy.transparent.as_mut().unwrap().mode = "tproxy".into();
        let (merged_tproxy, tproxy_non_dataplane) = merge_plan_update(
            &base_tproxy,
            PlanUpdate {
                revision: "rev1".into(),
                profiles: Some(Vec::new()),
                rules: Some(Vec::new()),
                extra_segments: Some(vec![seg.clone()]),
                ..PlanUpdate::default()
            },
        )
        .unwrap();
        assert!(!tproxy_non_dataplane);
        assert_eq!(merged_tproxy.extra_segments, vec![seg.clone()]);

        // Disabled extraSegments in tproxy mode are permitted (so users can disable/clear them)
        let mut disabled_seg = seg;
        disabled_seg.enabled = false;
        assert!(
            merge_plan_update(
                &base_tproxy,
                PlanUpdate {
                    revision: "rev1".into(),
                    profiles: Some(Vec::new()),
                    rules: Some(Vec::new()),
                    extra_segments: Some(vec![disabled_seg]),
                    ..PlanUpdate::default()
                },
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn tproxy_mode_rejects_enabled_extra_segments_and_reports_capability_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let rt_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();

        let config_path = data_dir.join("config.json");
        let mut live_plan = Plan {
            panel_host: "192.168.1.1".into(),
            panel_network: "192.168.1.0/24".into(),
            panel_port: 18952,
            socks_port: 18953,
            transparent: Some(crate::config::Transparent {
                interface: "br0".into(),
                source: "192.168.1.0/24".into(),
                port: 18954,
                mode: "tproxy".into(),
            }),
            ..Plan::default()
        };
        let geo = Arc::new(GeoCache::default());
        live_plan.normalize(&geo).unwrap();
        let initial_rev = "33333333333333333333333333333333".to_owned();
        let published = publish(
            live_plan,
            &Selected::default(),
            "26.11.9",
            &Settings::default().boot,
            initial_rev.clone(),
            1,
            None,
            geo,
            &std::collections::HashMap::new(),
        )
        .unwrap();

        let key = "0123456789abcdef0123456789abcdef".to_owned();
        let auth = Arc::new(Auth::new(
            data_dir.join("panel-password.json"),
            Some(key.clone()),
        ));
        let dns = crate::dns::DnsControl::start(
            data_dir.clone(),
            None,
            "127.0.0.0/8".parse().unwrap(),
            None,
            None,
            false,
            Vec::new(),
        )
        .await
        .unwrap();
        let (updates, receiver) = mpsc::channel(8);
        drop(receiver);
        let (alerts, _alerts_rx) = crate::alerts::AlertDispatcher::load(&data_dir);
        let telemetry = Arc::new(crate::telemetry::Telemetry::with_alerts(
            data_dir.clone(),
            Some(alerts.clone()),
        ));
        let zapret = Arc::new(Zapret::new(data_dir.join("helpers"), data_dir.clone()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let app = Arc::new(App {
            authority: addr.to_string(),
            allowed: "127.0.0.0/8".parse().unwrap(),
            auth,
            state: RwLock::new(Arc::new(published)),
            status: json!({"lanMode": "tproxy"}),
            log: None,
            config_path,
            helper_dir: data_dir.join("helpers"),
            engine_path: dir.path().join("xray"),
            data_dir: data_dir.clone(),
            updates,
            topology: crate::topology::TopologyCache::default(),
            capture_active: true,
            effective_lan_mode: RwLock::new("tproxy".into()),
            lan_trial_view: RwLock::new(None),
            telemetry,
            zapret,
            health: None,
            subscriptions: Default::default(),
            core_runtime_dir: rt_dir.path().to_path_buf(),
            cores: Default::default(),
            updater: Default::default(),
            storage: crate::storage::StorageState::load(&data_dir),
            diagnostics: crate::diagnostics_api::Diagnostics::default(),
            hit_log: Arc::new(crate::hit_log::HitLog::new(
                rt_dir.path().join(crate::hit_log::ACCESS_LOG_FILENAME),
                true,
            )),
            tproxy_probe: RwLock::new(None),
            dns,
            xray_core_meta: RwLock::new(crate::core_store::XrayCoreMeta::default()),
            managed_awg_ports: RwLock::new(std::collections::HashMap::new()),
            geo_slot: tokio::sync::Semaphore::new(1),
            exit_groups: Arc::new(crate::exit_groups::ExitGroupManager::new()),
            alerts,
            backup_slot: tokio::sync::Semaphore::new(1),
        });

        let routes = Router::new()
            .route("/api/panel/capabilities", get(capabilities))
            .route("/api/plan", axum::routing::put(edit_plan))
            .route(
                "/api/network/extra-segments",
                get(get_extra_segments).put(put_extra_segments),
            )
            .layer(middleware::from_fn_with_state(app.clone(), boundary))
            .with_state(Arc::clone(&app));

        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                routes.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let base = format!("http://{addr}");
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let cap: Value = serde_json::from_slice(
            &client
                .get(format!("{base}/api/panel/capabilities"))
                .header("X-RouteHub-Key", &key)
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(cap["features"]["multiSegmentLan"]["available"], true);
        assert_eq!(cap["features"]["lanModeSwitch"]["available"], true);
        assert_eq!(
            cap["interception"]["coverage"]["v4tcp"]["state"],
            "verified"
        );
        assert_eq!(
            cap["interception"]["coverage"]["v4udp"]["state"],
            "verified"
        );

        // In v0.1.0-alpha.10, extraSegments are unlocked in TPROXY mode (Critic H5);
        // without a running worker, commit_edit reaches the worker channel (503) instead of 400!
        let put_seg = client
            .put(format!("{base}/api/network/extra-segments"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(
                serde_json::to_vec(&json!({
                    "revision": initial_rev,
                    "segments": [{
                        "iface": "br2",
                        "cidr": "192.168.2.0/24",
                        "routerIp": "192.168.2.1",
                        "enabled": true
                    }]
                }))
                .unwrap(),
            )
            .send()
            .await
            .unwrap();
        assert_ne!(put_seg.status(), reqwest::StatusCode::BAD_REQUEST);

        let put_plan = client
            .put(format!("{base}/api/plan"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(
                serde_json::to_vec(&json!({
                    "revision": initial_rev,
                    "profiles": [],
                    "rules": [],
                    "extraSegments": [{
                        "iface": "br2",
                        "cidr": "192.168.2.0/24",
                        "routerIp": "192.168.2.1",
                        "enabled": true
                    }]
                }))
                .unwrap(),
            )
            .send()
            .await
            .unwrap();
        assert_ne!(put_plan.status(), reqwest::StatusCode::BAD_REQUEST);

        server.abort();
    }

    #[tokio::test]
    async fn commit_edit_rolls_back_plan_when_dns_extra_segments_bind_fails() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let rt_dir = tempfile::tempdir().unwrap();
        let helper_dir = data_dir.join("helpers");
        std::fs::create_dir_all(&helper_dir).unwrap();

        let socks_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks_probe.local_addr().unwrap().port();
        drop(socks_probe);

        let dns_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dns_port = dns_probe.local_addr().unwrap().port();
        drop(dns_probe);

        let mock_xray = dir.path().join("mock-xray");
        std::fs::write(
            &mock_xray,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo \"Xray 25.1.1\"; exit 0; fi\nfor arg in \"$@\"; do if [ \"$arg\" = \"-test\" ]; then exit 0; fi; done\nexec python3 -c \"import socket, signal, sys\ns = socket.socket()\ns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\ns.bind(('127.0.0.1', {socks_port}))\ns.listen(5)\nsignal.signal(signal.SIGTERM, lambda *a: sys.exit(0))\nwhile True:\n    c, _ = s.accept()\n    c.recv(3)\n    c.sendall(b'\\\\x05\\\\x00')\n    c.close()\n\"\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock_xray, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mock_dns_helper = helper_dir.join("routehub-dns");
        std::fs::write(
            &mock_dns_helper,
            "#!/bin/sh\nif [ \"$1\" = \"ipv6-probe\" ]; then echo unavailable; fi\nexit 0\n",
        )
        .unwrap();
        std::fs::set_permissions(&mock_dns_helper, std::fs::Permissions::from_mode(0o755)).unwrap();

        let config_path = data_dir.join("config.json");
        let mut live_plan = Plan {
            panel_host: "127.0.0.1".into(),
            panel_port: 18952,
            socks_port,
            ..Plan::default()
        };
        let geo = Arc::new(GeoCache::default());
        live_plan.normalize(&geo).unwrap();
        transaction::stage(&config_path, &live_plan)
            .unwrap()
            .persist(&config_path)
            .unwrap();

        let initial_rev = "44444444444444444444444444444444".to_owned();
        let live_selected = Selected::default();
        let live_settings = Settings::default();
        let published = publish(
            live_plan.clone(),
            &live_selected,
            "25.1.1",
            &live_settings.boot,
            initial_rev.clone(),
            1,
            None,
            geo,
            &std::collections::HashMap::new(),
        )
        .unwrap();

        let mut dns = crate::dns::DnsControl::start(
            data_dir.clone(),
            Some(SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, dns_port))),
            "127.0.0.0/8".parse().unwrap(),
            None,
            None,
            false,
            Vec::new(),
        )
        .await
        .unwrap();
        dns.attach_test_lan_port(dns_port, &mock_dns_helper);

        let key = "0123456789abcdef0123456789abcdef".to_owned();
        let auth = Arc::new(Auth::new(
            data_dir.join("panel-password.json"),
            Some(key.clone()),
        ));
        let (updates, receiver) = mpsc::channel(8);
        let (alerts, _alerts_rx) = crate::alerts::AlertDispatcher::load(&data_dir);
        let telemetry = Arc::new(crate::telemetry::Telemetry::with_alerts(
            data_dir.clone(),
            Some(alerts.clone()),
        ));
        let zapret = Arc::new(Zapret::new(helper_dir.clone(), data_dir.clone()));

        let app = Arc::new(App {
            authority: "127.0.0.1:18952".into(),
            allowed: "127.0.0.0/8".parse().unwrap(),
            auth,
            state: RwLock::new(Arc::new(published)),
            status: json!({}),
            log: None,
            config_path: config_path.clone(),
            helper_dir,
            engine_path: mock_xray,
            data_dir: data_dir.clone(),
            updates,
            topology: crate::topology::TopologyCache::default(),
            capture_active: false,
            effective_lan_mode: RwLock::new(String::new()),
            lan_trial_view: RwLock::new(None),
            telemetry,
            zapret,
            health: None,
            subscriptions: Default::default(),
            core_runtime_dir: rt_dir.path().to_path_buf(),
            cores: Default::default(),
            updater: Default::default(),
            storage: crate::storage::StorageState::load(&data_dir),
            diagnostics: crate::diagnostics_api::Diagnostics::default(),
            hit_log: Arc::new(crate::hit_log::HitLog::new(
                rt_dir.path().join(crate::hit_log::ACCESS_LOG_FILENAME),
                true,
            )),
            tproxy_probe: RwLock::new(None),
            dns,
            xray_core_meta: RwLock::new(crate::core_store::XrayCoreMeta::default()),
            managed_awg_ports: RwLock::new(std::collections::HashMap::new()),
            geo_slot: tokio::sync::Semaphore::new(1),
            exit_groups: Arc::new(crate::exit_groups::ExitGroupManager::new()),
            alerts,
            backup_slot: tokio::sync::Semaphore::new(1),
        });

        let mut worker = Worker {
            app: Arc::clone(&app),
            config: config_path.clone(),
            receiver,
            engine: None,
            last_config: None,
            digest: [0u8; 32],
            selected: live_selected,
            settings: live_settings,
            version: "25.1.1".into(),
            socks: SocketAddr::from(([127, 0, 0, 1], socks_port)),
            capture: None,
            capture_activated: false,
            pending_lan_trial: None,
            awg: crate::managed_awg::Pool::default(),
            managed: None,
            handoff_managed_path: None,
            catalog_pin_pending: false,
            backoff_step: 0,
            _runtime_dir: RuntimeDir::Temp(rt_dir),
        };
        let (_stop_tx, stop_rx) = oneshot::channel::<ShutdownAction>();
        let worker_task = tokio::spawn(async move {
            let _ = run_transactions(&mut worker, stop_rx).await;
            if let Some(engine) = worker.engine.take() {
                let _ = engine.stop().await;
            }
        });

        let mut next = live_plan.clone();
        next.extra_segments = vec![crate::config::ExtraLanSegment {
            iface: "br9".into(),
            cidr: "192.168.99.0/24".into(),
            router_ip: "192.168.99.1".into(),
            enabled: true,
        }];
        let err = app
            .commit_edit(&initial_rev, next, false, "Test".into(), "Test".into())
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);

        // Both in-memory snapshot and persisted config.json MUST stay rolled back to empty extra_segments!
        assert!(app.snapshot().plan.extra_segments.is_empty());
        let on_disk: Plan = serde_json::from_slice(&std::fs::read(&config_path).unwrap()).unwrap();
        assert!(on_disk.extra_segments.is_empty());

        app.dns.shutdown().await;
        drop(_stop_tx);
        let _ = worker_task.await;
    }

    #[tokio::test]
    async fn lan_mode_tproxy_trial_confirm_rollback_409_and_sigusr2_auto_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let rt_dir = tempfile::tempdir().unwrap();
        let helper_dir = data_dir.join("helpers");
        std::fs::create_dir_all(&helper_dir).unwrap();

        let socks_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks_probe.local_addr().unwrap().port();
        drop(socks_probe);

        let lan_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lan_port = lan_probe.local_addr().unwrap().port();
        drop(lan_probe);

        let mock_xray = dir.path().join("mock-xray");
        std::fs::write(
            &mock_xray,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo \"Xray 25.1.1\"; exit 0; fi\nfor arg in \"$@\"; do if [ \"$arg\" = \"-test\" ]; then exit 0; fi; done\nexec python3 -c \"import socket, signal, sys\ns = socket.socket()\ns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\ns.bind(('127.0.0.1', {socks_port}))\ns.listen(5)\nsignal.signal(signal.SIGTERM, lambda *a: sys.exit(0))\nwhile True:\n    c, _ = s.accept()\n    c.recv(3)\n    c.sendall(b'\\\\x05\\\\x00')\n    c.close()\n\"\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock_xray, std::fs::Permissions::from_mode(0o755)).unwrap();

        let helper_log = dir.path().join("lan-helpers.log");
        for name in ["routehub-redirect-tcp", "routehub-transparent"] {
            let h = helper_dir.join(name);
            std::fs::write(
                &h,
                format!(
                    "#!/bin/sh\nprintf '%s|%s\\n' '{name}' \"$1\" >> '{}'\nif [ \"$1\" = \"status\" ]; then echo active; exit 0; fi\nexit 0\n",
                    helper_log.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&h, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let config_path = data_dir.join("config.json");
        let mut live_plan = Plan {
            panel_host: "192.168.10.1".into(),
            panel_network: "192.168.10.0/24".into(),
            panel_port: 18952,
            socks_port,
            transparent: Some(crate::config::Transparent {
                interface: "br0".into(),
                source: "192.168.10.0/24".into(),
                port: lan_port,
                mode: "tproxy".into(),
            }),
            ..Plan::default()
        };
        let geo = Arc::new(GeoCache::default());
        live_plan.normalize(&geo).unwrap();
        // Start with redirect-tcp in effective capture + config for realistic upgrade test
        live_plan.transparent.as_mut().unwrap().mode = "redirect-tcp".into();
        transaction::stage(&config_path, &live_plan)
            .unwrap()
            .persist(&config_path)
            .unwrap();

        let initial_rev = "55555555555555555555555555555555".to_owned();
        let live_selected = Selected::default();
        let live_settings = Settings::default();
        let published = publish(
            live_plan.clone(),
            &live_selected,
            "25.1.1",
            &live_settings.boot,
            initial_rev.clone(),
            1,
            None,
            geo,
            &std::collections::HashMap::new(),
        )
        .unwrap();

        let dns = crate::dns::DnsControl::start(
            data_dir.clone(),
            None,
            "127.0.0.0/8".parse().unwrap(),
            None,
            None,
            false,
            Vec::new(),
        )
        .await
        .unwrap();

        let key = "0123456789abcdef0123456789abcdef".to_owned();
        let auth = Arc::new(Auth::new(
            data_dir.join("panel-password.json"),
            Some(key.clone()),
        ));
        let (updates, receiver) = mpsc::channel(8);
        let (alerts, _alerts_rx) = crate::alerts::AlertDispatcher::load(&data_dir);
        let telemetry = Arc::new(crate::telemetry::Telemetry::with_alerts(
            data_dir.clone(),
            Some(alerts.clone()),
        ));
        let zapret = Arc::new(Zapret::new(helper_dir.clone(), data_dir.clone()));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let app = Arc::new(App {
            authority: addr.to_string(),
            allowed: "127.0.0.0/8".parse().unwrap(),
            auth,
            state: RwLock::new(Arc::new(published)),
            status: json!({"lan": true, "lanMode": "redirect-tcp"}),
            log: None,
            config_path: config_path.clone(),
            helper_dir: helper_dir.clone(),
            engine_path: mock_xray,
            data_dir: data_dir.clone(),
            updates,
            topology: crate::topology::TopologyCache::default(),
            capture_active: true,
            effective_lan_mode: RwLock::new("redirect-tcp".into()),
            lan_trial_view: RwLock::new(None),
            telemetry,
            zapret,
            health: None,
            subscriptions: Default::default(),
            core_runtime_dir: rt_dir.path().to_path_buf(),
            cores: Default::default(),
            updater: Default::default(),
            storage: crate::storage::StorageState::load(&data_dir),
            diagnostics: crate::diagnostics_api::Diagnostics::default(),
            hit_log: Arc::new(crate::hit_log::HitLog::new(
                rt_dir.path().join(crate::hit_log::ACCESS_LOG_FILENAME),
                true,
            )),
            tproxy_probe: RwLock::new(Some(crate::lan::TproxyProbe {
                supported: true,
                xt_tproxy: true,
                xt_socket: true,
                ip_rule: true,
                detail: "ok".into(),
                checked_at: "2026-01-01T00:00:00Z".into(),
            })),
            dns,
            xray_core_meta: RwLock::new(crate::core_store::XrayCoreMeta::default()),
            managed_awg_ports: RwLock::new(std::collections::HashMap::new()),
            geo_slot: tokio::sync::Semaphore::new(1),
            exit_groups: Arc::new(crate::exit_groups::ExitGroupManager::new()),
            alerts,
            backup_slot: tokio::sync::Semaphore::new(1),
        });

        let initial_capture =
            crate::lan::Capture::for_mode_test(&live_plan, &helper_dir, "redirect-tcp", false)
                .unwrap();

        let mut worker = Worker {
            app: Arc::clone(&app),
            config: config_path.clone(),
            receiver,
            engine: None,
            last_config: None,
            digest: [0u8; 32],
            selected: live_selected,
            settings: live_settings,
            version: "25.1.1".into(),
            socks: SocketAddr::from(([127, 0, 0, 1], socks_port)),
            capture: Some(initial_capture),
            capture_activated: true,
            pending_lan_trial: None,
            awg: crate::managed_awg::Pool::default(),
            managed: None,
            handoff_managed_path: None,
            catalog_pin_pending: false,
            backoff_step: 0,
            _runtime_dir: RuntimeDir::Temp(rt_dir),
        };
        let (stop_tx, stop_rx) = oneshot::channel::<ShutdownAction>();
        let worker_task = tokio::spawn(async move {
            let outcome = run_transactions(&mut worker, stop_rx).await;
            if worker.pending_lan_trial.is_some() {
                let _ = worker
                    .rollback_lan_mode_internal("SIGUSR2 auto-rollback")
                    .await;
            }
            if let Some(engine) = worker.engine.take() {
                let _ = engine.stop().await;
            }
            outcome.is_ok()
        });

        let routes = Router::new()
            .route(
                "/api/status",
                get(|State(app): State<Arc<App>>| async move {
                    let mut st = app.status.clone();
                    let eff = app.effective_lan_mode();
                    if !eff.is_empty() {
                        st["lanMode"] = json!(eff);
                    }
                    Json(st)
                }),
            )
            .route("/api/panel/capabilities", get(capabilities))
            .route("/api/plan", axum::routing::put(edit_plan))
            .route(
                "/api/network/extra-segments",
                get(get_extra_segments).put(put_extra_segments),
            )
            .merge(crate::lan_mode_api::router())
            .merge(crate::updater::router())
            .layer(middleware::from_fn_with_state(app.clone(), boundary))
            .with_state(Arc::clone(&app));

        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                routes.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let base = format!("http://{addr}");
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        async fn resp_json(resp: reqwest::Response) -> Value {
            serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap()
        }

        // 1. Initial GET /api/network/lan-mode
        let state0 = resp_json(
            client
                .get(format!("{base}/api/network/lan-mode"))
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(state0["mode"], "redirect-tcp");
        assert_eq!(state0["configuredMode"], "redirect-tcp");
        assert!(state0["trial"].is_null());

        // 2. PUT /api/network/lan-mode -> tproxy enters unconfirmed trial WITHOUT writing config.json!
        let sw1 = client
            .put(format!("{base}/api/network/lan-mode"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(&json!({"mode": "tproxy", "trialSeconds": 45})).unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(sw1.status(), reqwest::StatusCode::OK);
        let st1 = resp_json(sw1).await;
        assert_eq!(st1["mode"], "tproxy");
        assert_eq!(st1["configuredMode"], "redirect-tcp");
        assert_eq!(st1["trial"]["pending"], true);
        assert_eq!(st1["trial"]["targetMode"], "tproxy");
        assert_eq!(st1["trial"]["previousMode"], "redirect-tcp");

        // config.json MUST NOT be persisted to tproxy yet!
        let disk_trial: Plan =
            serde_json::from_slice(&std::fs::read(&config_path).unwrap()).unwrap();
        assert_eq!(disk_trial.transparent.unwrap().mode, "redirect-tcp");

        // /api/status reflects effective mode "tproxy"; /api/panel/capabilities shows configured (unconfirmed trial)
        let status_trial = resp_json(
            client
                .get(format!("{base}/api/status"))
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status_trial["lanMode"], "tproxy");

        let cap_trial = resp_json(
            client
                .get(format!("{base}/api/panel/capabilities"))
                .header("X-RouteHub-Key", &key)
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            cap_trial["interception"]["coverage"]["v4tcp"]["state"],
            "configured"
        );
        assert_eq!(
            cap_trial["interception"]["coverage"]["v4udp"]["state"],
            "configured"
        );

        // 3. While trial pending, PUT /api/plan, PUT /api/network/extra-segments, and updater apply MUST return 409!
        let plan_409 = client
            .put(format!("{base}/api/plan"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(
                serde_json::to_vec(&json!({"revision": initial_rev, "profiles": [], "rules": []}))
                    .unwrap(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(plan_409.status(), reqwest::StatusCode::CONFLICT);
        assert!(
            plan_409
                .text()
                .await
                .unwrap()
                .contains("Подтвердите или отмените")
        );

        let seg_409 = client
            .put(format!("{base}/api/network/extra-segments"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(&json!({"revision": initial_rev, "segments": []})).unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(seg_409.status(), reqwest::StatusCode::CONFLICT);

        let upd_409 = client
            .post(format!("{base}/api/system/update/apply"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(b"{}".to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(upd_409.status(), reqwest::StatusCode::CONFLICT);

        // 4. POST /api/network/lan-mode/rollback reverts to redirect-tcp & clears trial
        let rb = client
            .post(format!("{base}/api/network/lan-mode/rollback"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .send()
            .await
            .unwrap();
        assert_eq!(rb.status(), reqwest::StatusCode::OK);
        let rb_json = resp_json(rb).await;
        assert_eq!(rb_json["mode"], "redirect-tcp");
        assert!(rb_json["trial"].is_null());

        // 5. Re-enter trial and POST /api/network/lan-mode/confirm -> persists tproxy to config.json & capabilities become verified!
        let sw2 = client
            .put(format!("{base}/api/network/lan-mode"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(&json!({"mode": "tproxy"})).unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(sw2.status(), reqwest::StatusCode::OK);

        let conf = client
            .post(format!("{base}/api/network/lan-mode/confirm"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .send()
            .await
            .unwrap();
        assert_eq!(conf.status(), reqwest::StatusCode::OK);
        let conf_json = resp_json(conf).await;
        assert_eq!(conf_json["mode"], "tproxy");
        assert_eq!(conf_json["configuredMode"], "tproxy");
        assert!(conf_json["trial"].is_null());
        assert!(
            conf_json["revision"]
                .as_str()
                .is_some_and(|r| !r.is_empty())
        );

        let disk_confirmed: Plan =
            serde_json::from_slice(&std::fs::read(&config_path).unwrap()).unwrap();
        assert_eq!(disk_confirmed.transparent.unwrap().mode, "tproxy");

        let cap_verified = resp_json(
            client
                .get(format!("{base}/api/panel/capabilities"))
                .header("X-RouteHub-Key", &key)
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            cap_verified["interception"]["coverage"]["v4tcp"]["state"],
            "verified"
        );
        assert_eq!(
            cap_verified["interception"]["coverage"]["v4udp"]["state"],
            "verified"
        );

        // 6. Switch back to redirect-tcp -> persists immediately (no trial)
        {
            let mut snap = app.snapshot().as_ref().clone();
            snap.plan.panel_host = "192.168.10.1".into();
            snap.plan.panel_network = "192.168.10.0/24".into();
            *app.state.write().unwrap() = Arc::new(snap);
        }
        let sw_back = client
            .put(format!("{base}/api/network/lan-mode"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(&json!({"mode": "redirect-tcp"})).unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(sw_back.status(), reqwest::StatusCode::OK);
        let sw_back_json = resp_json(sw_back).await;
        assert_eq!(sw_back_json["mode"], "redirect-tcp");
        assert!(sw_back_json["trial"].is_null());

        // Enter a fresh unconfirmed TPROXY trial, then send SIGUSR2 (ShutdownAction::Handoff) -> MUST auto-rollback!
        let sw3 = client
            .put(format!("{base}/api/network/lan-mode"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(&json!({"mode": "tproxy"})).unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(sw3.status(), reqwest::StatusCode::OK);
        assert_eq!(app.effective_lan_mode(), "tproxy");
        assert!(app.has_pending_lan_trial());

        let _ = stop_tx.send(ShutdownAction::Handoff);
        assert!(worker_task.await.unwrap());
        assert_eq!(
            app.effective_lan_mode(),
            "redirect-tcp",
            "SIGUSR2 handoff MUST auto-rollback unconfirmed TPROXY trial"
        );
        assert!(!app.has_pending_lan_trial());

        app.dns.shutdown().await;
        server.abort();
    }

    #[test]
    fn handoff_rejects_alpha11_single_inbound_tproxy_config_and_accepts_hybrid_tproxy() {
        let dir = tempfile::tempdir().unwrap();
        let alpha11_path = dir.path().join("alpha11.json");
        let alpha12_path = dir.path().join("alpha12.json");

        // Legacy alpha.11 TPROXY config: single TCP+UDP inbound on 127.0.0.1, no lan-transparent-udp.
        let alpha11_cfg = json!({
            "inbounds": [
                {"tag": "local-socks", "listen": "127.0.0.1", "port": 18388, "protocol": "socks"},
                {
                    "tag": "lan-transparent",
                    "listen": "127.0.0.1",
                    "port": 18954,
                    "protocol": "dokodemo-door",
                    "settings": {"network": "tcp,udp", "followRedirect": true},
                    "streamSettings": {"sockopt": {"tproxy": "tproxy"}}
                }
            ]
        });
        std::fs::write(&alpha11_path, serde_json::to_vec(&alpha11_cfg).unwrap()).unwrap();

        // New alpha.12 Hybrid TPROXY expected config (with a freshly picked ephemeral health port).
        let expected_cfg = json!({
            "inbounds": [
                {"tag": "local-socks", "listen": "127.0.0.1", "port": 18388, "protocol": "socks"},
                {
                    "tag": "lan-transparent",
                    "listen": "192.168.10.1",
                    "port": 18954,
                    "protocol": "dokodemo-door",
                    "settings": {"network": "tcp", "followRedirect": true},
                    "streamSettings": {"sockopt": {"tproxy": "redirect"}}
                },
                {
                    "tag": "lan-transparent-udp",
                    "listen": "127.0.0.1",
                    "port": 18954,
                    "protocol": "dokodemo-door",
                    "settings": {"network": "udp", "followRedirect": true},
                    "streamSettings": {"sockopt": {"tproxy": "tproxy"}}
                },
                {"tag": "routehub-vpn-health", "listen": "127.0.0.1", "port": 40111, "protocol": "socks"}
            ]
        });

        // Upgrading from alpha.11 -> alpha.12 MUST reject adoption so Xray restarts with Hybrid TPROXY inbounds.
        assert!(!handoff_xray_inbounds_compatible(
            &alpha11_path,
            &expected_cfg,
            Some("tproxy")
        ));

        // Same-version alpha.12 -> alpha.12 handoff (even with a different ephemeral health port) MUST adopt cleanly.
        let mut adopted_alpha12 = expected_cfg.clone();
        adopted_alpha12["inbounds"][3]["port"] = json!(40222);
        std::fs::write(&alpha12_path, serde_json::to_vec(&adopted_alpha12).unwrap()).unwrap();
        assert!(handoff_xray_inbounds_compatible(
            &alpha12_path,
            &expected_cfg,
            Some("tproxy")
        ));

        // Even if expected_cfg somehow matched alpha11_cfg, tproxy mode still rejects any config missing lan-transparent-udp.
        assert!(!handoff_xray_inbounds_compatible(
            &alpha11_path,
            &alpha11_cfg,
            Some("tproxy")
        ));
    }

    #[tokio::test]
    async fn zapret_pro_http_endpoints_crud_validate_logs_and_probe_domain_ssrf() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let rt_dir = tempfile::tempdir().unwrap();
        let helper_dir = data_dir.join("helpers");
        let lua_dir = helper_dir.join("zapret2/lua");
        let fake_dir = helper_dir.join("zapret2/fake");
        let presets_dir = data_dir.join("zapret-strategies");
        std::fs::create_dir_all(&lua_dir).unwrap();
        std::fs::create_dir_all(&fake_dir).unwrap();
        std::fs::create_dir_all(&presets_dir).unwrap();

        std::fs::write(lua_dir.join("zapret-lib.lua"), b"-- lib").unwrap();
        std::fs::write(fake_dir.join("tls_google.bin"), b"\x16\x03\x01\x00").unwrap();
        std::fs::write(
            helper_dir.join("zapret2/bundle.json"),
            r#"{"bundledVersion":"v1.0.9","luaBundleVersion":"2026.04","blobCount":1}"#,
        )
        .unwrap();
        let preset_path = presets_dir.join("youtube-variant-1.args");
        std::fs::write(
            &preset_path,
            "--lua-init=@/opt/lib/routehub/zapret2/lua/zapret-lib.lua\n--filter-tcp=443\n--filter-l7=tls\n--payload=tls_client_hello\n--lua-desync=multisplit:pos=midsld\n",
        )
        .unwrap();
        std::fs::set_permissions(&preset_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let key = "0123456789abcdef0123456789abcdef".to_owned();
        let app = App::test_storage_app(
            data_dir.clone(),
            rt_dir.path().to_path_buf(),
            None,
            Some(key.clone()),
        )
        .await;
        {
            let mut snap = app.snapshot().as_ref().clone();
            snap.plan.zapret = true;
            *app.state.write().unwrap() = Arc::new(snap);
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut app_inner = Arc::try_unwrap(app).ok().unwrap();
        app_inner.authority = addr.to_string();
        let app = Arc::new(app_inner);

        let routes = Router::new()
            .merge(crate::zapret_api::router())
            .layer(middleware::from_fn_with_state(app.clone(), boundary))
            .with_state(Arc::clone(&app));
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                routes.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let base = format!("http://{addr}");
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        async fn resp_json(resp: reqwest::Response) -> Value {
            serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap()
        }

        // 1. GET /api/zapret/strategies exposes built-in preset + bundle.json metadata + Pro contract fields
        let list = resp_json(
            client
                .get(format!("{base}/api/zapret/strategies"))
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(list["bundledVersion"], "v1.0.9");
        assert_eq!(list["luaBundleVersion"], "2026.04");
        assert_eq!(list["blobCount"], 1);
        assert_eq!(list["strategies"][0]["id"], "variant-1");
        assert_eq!(list["strategies"][0]["builtIn"], true);
        assert_eq!(list["strategies"][0]["editable"], false);
        assert_eq!(list["strategies"][0]["protos"], json!(["tcp"]));
        assert_eq!(list["strategies"][0]["requiresConnbytes"], false);
        assert_eq!(list["strategies"][0]["inUseBy"], json!([]));

        // 2. POST /api/zapret/strategies/validate: valid multi-block vs RCE rejection
        let valid_args = "\
--lua-init=@zapret-lib.lua
--blob=tls_g:@tls_google.bin
--filter-tcp=443
--filter-l7=tls
--payload=tls_client_hello
--lua-desync=multisplit:pos=1,midsld
--new
--filter-udp=443
--filter-l7=quic
--payload=quic_initial
--lua-desync=fake:repeats=2
";
        let val_ok = resp_json(
            client
                .post(format!("{base}/api/zapret/strategies/validate"))
                .header("X-RouteHub-Key", &key)
                .header("Origin", &base)
                .header("Content-Type", "application/json")
                .body(serde_json::to_vec(&json!({"args": valid_args})).unwrap())
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(val_ok["valid"], true);
        assert_eq!(val_ok["blocks"], 2);

        let val_rce = resp_json(
            client
                .post(format!("{base}/api/zapret/strategies/validate"))
                .header("X-RouteHub-Key", &key)
                .header("Origin", &base)
                .header("Content-Type", "application/json")
                .body(
                    serde_json::to_vec(
                        &json!({"args": "--lua-init=os.execute('id')\n--lua-desync=fake\n"}),
                    )
                    .unwrap(),
                )
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(val_rce["valid"], false);
        assert!(val_rce["error"].as_str().is_some_and(|e| !e.is_empty()));

        // 3. POST /api/zapret/strategies creates custom strategy WITHOUT id & with optional protos/requiresConnbytes
        let create_auto = client
            .post(format!("{base}/api/zapret/strategies"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(
                serde_json::to_vec(&json!({
                    "name": "Авто Стратегия 2026",
                    "description": "Multi-block TLS + QUIC",
                    "services": ["youtube", "discord"],
                    "protos": ["tcp", "udp"],
                    "requiresConnbytes": false,
                    "args": valid_args
                }))
                .unwrap(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(create_auto.status(), reqwest::StatusCode::CREATED);
        let created_auto = resp_json(create_auto).await;
        assert_eq!(created_auto["id"], "avto-strategiya-2026");
        assert_eq!(created_auto["blocks"], 2);
        assert_eq!(created_auto["builtIn"], false);
        assert_eq!(created_auto["editable"], true);
        assert_eq!(created_auto["protos"], json!(["tcp", "udp"]));
        assert_eq!(created_auto["requiresConnbytes"], false);

        // 3b. POST /api/zapret/strategies with explicit id
        let create = client
            .post(format!("{base}/api/zapret/strategies"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(
                serde_json::to_vec(&json!({
                    "id": "my-pro-1",
                    "name": "My Pro Strategy",
                    "description": "Multi-block TLS + QUIC",
                    "services": ["youtube", "discord"],
                    "args": valid_args
                }))
                .unwrap(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(create.status(), reqwest::StatusCode::CREATED);
        let created = resp_json(create).await;
        assert_eq!(created["id"], "my-pro-1");
        assert_eq!(created["blocks"], 2);
        assert_eq!(created["builtIn"], false);
        assert_eq!(created["editable"], true);
        assert_eq!(created["protos"], json!(["tcp", "udp"]));

        // 4. PUT /api/zapret/strategies/my-pro-1 accepts optional protos/requiresConnbytes
        let update = client
            .put(format!("{base}/api/zapret/strategies/my-pro-1"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(
                serde_json::to_vec(&json!({
                    "name": "My Pro Strategy v2",
                    "protos": ["tcp", "udp"],
                    "requiresConnbytes": true,
                    "args": format!("{valid_args}--in-range=-n6\n")
                }))
                .unwrap(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(update.status(), reqwest::StatusCode::OK);
        let updated = resp_json(update).await;
        assert_eq!(updated["name"], "My Pro Strategy v2");
        assert_eq!(updated["requiresConnbytes"], true);

        // 5. GET /api/zapret/strategies populates inUseBy and DELETE returns 409 Conflict when active on a service
        {
            let mut snap = app.snapshot().as_ref().clone();
            snap.runtime["zapret"]["youtube"]["enabled"] = json!(true);
            snap.runtime["zapret"]["youtube"]["strategy"] = json!("my-pro-1");
            *app.state.write().unwrap() = Arc::new(snap);
        }
        let list_in_use = resp_json(
            client
                .get(format!("{base}/api/zapret/strategies"))
                .send()
                .await
                .unwrap(),
        )
        .await;
        let my_pro = list_in_use["strategies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == "my-pro-1")
            .unwrap();
        assert_eq!(my_pro["inUseBy"], json!(["youtube"]));

        let del_409 = client
            .delete(format!("{base}/api/zapret/strategies/my-pro-1"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .send()
            .await
            .unwrap();
        assert_eq!(del_409.status(), reqwest::StatusCode::CONFLICT);

        // Disable active reference -> DELETE succeeds with {ok: true, deleted: true, id: ...}
        {
            let mut snap = app.snapshot().as_ref().clone();
            snap.runtime["zapret"]["youtube"]["enabled"] = json!(false);
            *app.state.write().unwrap() = Arc::new(snap);
        }
        let del_ok = client
            .delete(format!("{base}/api/zapret/strategies/my-pro-1"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .send()
            .await
            .unwrap();
        assert_eq!(del_ok.status(), reqwest::StatusCode::OK);
        let del_body = resp_json(del_ok).await;
        assert_eq!(
            del_body,
            json!({"ok": true, "deleted": true, "id": "my-pro-1"})
        );

        // 6. POST /api/zapret/probe-domain accepts includeUdp alias and rejects SSRF domains with 400
        for bad_domain in ["localhost", "127.0.0.1", "router.local", "192.168.1.1"] {
            let probe = client
                .post(format!("{base}/api/zapret/probe-domain"))
                .header("X-RouteHub-Key", &key)
                .header("Origin", &base)
                .header("Content-Type", "application/json")
                .body(
                    serde_json::to_vec(&json!({"domain": bad_domain, "includeUdp": true})).unwrap(),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(
                probe.status(),
                reqwest::StatusCode::BAD_REQUEST,
                "probe-domain must reject SSRF domain {bad_domain}"
            );
            let probe_body = resp_json(probe).await;
            let err_msg = probe_body["error"].as_str().unwrap_or("");
            assert!(
                !err_msg.contains("Некорректный JSON-запрос"),
                "probe-domain must accept includeUdp alias, got: {err_msg}"
            );
        }

        // 7. GET /api/zapret/logs requires auth (401 without key, 200 with key)
        let logs_unauth = client
            .get(format!("{base}/api/zapret/logs?lines=10"))
            .send()
            .await
            .unwrap();
        assert_eq!(logs_unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        let logs_ok = client
            .get(format!("{base}/api/zapret/logs?lines=10"))
            .header("X-RouteHub-Key", &key)
            .send()
            .await
            .unwrap();
        assert_eq!(logs_ok.status(), reqwest::StatusCode::OK);
        let logs_json = resp_json(logs_ok).await;
        assert!(logs_json["lines"].is_array());
        assert!(logs_json["sizeBytes"].is_number());

        app.dns.shutdown().await;
        server.abort();
    }

    #[tokio::test]
    async fn cold_boot_lan_fallback_recovers_from_tproxy_to_redirect_tcp_and_no_capture() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let helper_dir = dir.path().join("helpers");
        let runtime_dir = dir.path().join("rt");
        std::fs::create_dir_all(&helper_dir).unwrap();
        std::fs::create_dir_all(&runtime_dir).unwrap();

        let socks_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks_probe.local_addr().unwrap().port();
        drop(socks_probe);
        let lan_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lan_port = lan_probe.local_addr().unwrap().port();
        drop(lan_probe);

        let mock_xray = dir.path().join("mock-xray");
        std::fs::write(
            &mock_xray,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo \"Xray 25.1.1\"; exit 0; fi\nfor arg in \"$@\"; do if [ \"$arg\" = \"-test\" ]; then exit 0; fi; done\nexec python3 -c \"import socket, signal, sys\ns = socket.socket()\ns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\ns.bind(('127.0.0.1', {socks_port}))\ns.listen(5)\nsignal.signal(signal.SIGTERM, lambda *a: sys.exit(0))\nwhile True:\n    c, _ = s.accept()\n    c.recv(3)\n    c.sendall(b'\\\\x05\\\\x00')\n    c.close()\n\"\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock_xray, std::fs::Permissions::from_mode(0o755)).unwrap();

        let write_helper = |name: &str, fail_start: bool| {
            let p = helper_dir.join(name);
            let script = if fail_start {
                "#!/bin/sh\ncase \"$1\" in\n  stop|cleanup) exit 0 ;;\n  *) echo 'simulated kernel TPROXY failure' >&2; exit 1 ;;\nesac\n"
            } else {
                "#!/bin/sh\nexit 0\n"
            };
            std::fs::write(&p, script).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        };

        let mut plan = Plan {
            panel_host: "192.168.50.1".into(),
            panel_port: 18952,
            panel_network: "192.168.50.0/24".into(),
            socks_port,
            default_target: "direct".into(),
            transparent: Some(crate::config::Transparent {
                mode: "tproxy".into(),
                interface: "br0".into(),
                source: "192.168.50.0/24".into(),
                port: lan_port,
            }),
            ..Plan::default()
        };
        let geo = Arc::new(GeoCache::default());
        plan.normalize(&geo).unwrap();
        let selected = Selected::default();
        let active_groups = std::collections::HashMap::new();
        let awg_ports = std::collections::HashMap::new();
        let published = publish(
            plan.clone(),
            &selected,
            "25.1.1",
            &Settings::default().boot,
            "11111111111111111111111111111111".to_owned(),
            1,
            None,
            geo,
            &active_groups,
        )
        .unwrap();
        let socks: SocketAddr = format!("127.0.0.1:{socks_port}").parse().unwrap();
        let access_log_path = runtime_dir.join("xray-access.log");

        // Case 1: tproxy fails on cold boot -> automatically falls back to redirect-tcp.
        write_helper("routehub-transparent", true);
        write_helper("routehub-redirect-tcp", false);
        let tproxy_cap =
            crate::lan::Capture::for_mode_test(&plan, &helper_dir, "tproxy", false).unwrap();
        assert_eq!(tproxy_cap.name(), "tproxy");
        let (res1, cap1, _, warn1) = boot_lan_fallback(
            Err(anyhow::anyhow!("tproxy kernel module missing")),
            Some(tproxy_cap),
            [0u8; 32],
            &published,
            &selected,
            &active_groups,
            &awg_ports,
            &helper_dir,
            &mock_xray,
            &runtime_dir,
            &access_log_path,
            None,
            socks,
            "25.1.1",
            None,
        )
        .await;
        let engine1 = res1.expect("fallback to redirect-tcp must succeed");
        assert_eq!(cap1.as_ref().map(|c| c.name()), Some("redirect-tcp"));
        assert!(
            warn1.as_deref().is_some_and(|w| w.contains("redirect-tcp")),
            "expected redirect-tcp fallback warning, got: {warn1:?}"
        );
        let _ = engine1.stop().await;

        // Case 2: both tproxy AND redirect-tcp fail -> falls back to no-capture panel-only mode!
        write_helper("routehub-transparent", true);
        write_helper("routehub-redirect-tcp", true);
        let tproxy_cap2 =
            crate::lan::Capture::for_mode_test(&plan, &helper_dir, "tproxy", false).unwrap();
        let (res2, cap2, _, warn2) = boot_lan_fallback(
            Err(anyhow::anyhow!("tproxy unavailable")),
            Some(tproxy_cap2),
            [0u8; 32],
            &published,
            &selected,
            &active_groups,
            &awg_ports,
            &helper_dir,
            &mock_xray,
            &runtime_dir,
            &access_log_path,
            None,
            socks,
            "25.1.1",
            None,
        )
        .await;
        let engine2 = res2.expect("no-capture fallback must succeed so panel always boots");
        assert!(
            cap2.is_none(),
            "capture must be None after no-capture fallback"
        );
        assert!(
            warn2
                .as_deref()
                .is_some_and(|w| w.contains("без перехвата LAN")),
            "expected no-capture warning, got: {warn2:?}"
        );
        let _ = engine2.stop().await;

        // Case 3: direct redirect-tcp failure -> falls back to no-capture panel-only mode!
        let rtcp_cap =
            crate::lan::Capture::for_mode_test(&plan, &helper_dir, "redirect-tcp", false).unwrap();
        let (res3, cap3, _, warn3) = boot_lan_fallback(
            Err(anyhow::anyhow!("iptables lock failed")),
            Some(rtcp_cap),
            [0u8; 32],
            &published,
            &selected,
            &active_groups,
            &awg_ports,
            &helper_dir,
            &mock_xray,
            &runtime_dir,
            &access_log_path,
            None,
            socks,
            "25.1.1",
            None,
        )
        .await;
        let engine3 = res3.expect("redirect-tcp failure must fall back to no-capture");
        assert!(cap3.is_none());
        assert!(
            warn3
                .as_deref()
                .is_some_and(|w| w.contains("без перехвата LAN"))
        );
        let _ = engine3.stop().await;
    }

    #[test]
    fn dns_log_enrichment_handles_ipv4_ipv6_canonicalization_devices_and_at_vpn() {
        let plan = Plan {
            profiles: vec![routehub_subscriptions::Profile {
                id: "vpn-nl".into(),
                protocol: "vless".into(),
                uri: "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443".into(),
                ..Default::default()
            }],
            rules: vec![
                routehub_policy::Rule {
                    name: "Quick VPN".into(),
                    domain: "blocked-by-isp.example".into(),
                    target: "@vpn".into(),
                    ..Default::default()
                },
                routehub_policy::Rule {
                    name: "Block Ads".into(),
                    domain: "ads.example".into(),
                    target: "@block".into(),
                    ..Default::default()
                },
            ],
            devices: vec![routehub_policy::Device {
                mac: "aa:bb:cc:dd:ee:01".into(),
                label: "Desktop".into(),
                addresses: vec!["192.168.1.42".into()],
                mode: "inherit".into(),
                ..Default::default()
            }],
            ..Plan::default()
        };
        let policy = plan.policy(false, None, &GeoCache::default()).unwrap();
        let make_entry = |id, client: &str, domain: &str| crate::dns::DnsLogEntry {
            id,
            at: "2026-12-24T10:00:00.000Z".into(),
            client: client.into(),
            domain: domain.into(),
            qtype: "A".into(),
            outcome: "allowed",
            latency_ms: 5,
            upstream: Some("1.1.1.1".into()),
            answer: Some("93.184.216.34".into()),
            device_id: None,
            device_name: None,
            route_action: None,
            matched_rule_name: None,
        };
        let mut entries = vec![
            // IPv4-mapped IPv6 client must canonicalize to 192.168.1.42 and match Desktop + @vpn!
            make_entry(1, "::ffff:192.168.1.42", "sub.blocked-by-isp.example"),
            // Pure IPv6 client must NOT fail policy.evaluate()!
            make_entry(2, "fe80::1", "ads.example"),
            // Loopback client must NOT fail policy.evaluate()!
            make_entry(3, "127.0.0.1", "direct.example"),
        ];
        enrich_dns_log_entries(&mut entries, &plan, &policy, &[]);

        assert_eq!(entries[0].device_id.as_deref(), Some("aa:bb:cc:dd:ee:01"));
        assert_eq!(entries[0].device_name.as_deref(), Some("Desktop"));
        assert_eq!(entries[0].route_action.as_deref(), Some("vpn"));
        assert_eq!(entries[0].matched_rule_name.as_deref(), Some("Quick VPN"));

        assert_eq!(entries[1].device_id, None);
        assert_eq!(entries[1].route_action.as_deref(), Some("block"));
        assert_eq!(entries[1].matched_rule_name.as_deref(), Some("Block Ads"));

        assert_eq!(entries[2].route_action.as_deref(), Some("direct"));
        assert_eq!(entries[2].matched_rule_name, None);
    }

    #[tokio::test]
    async fn quick_domain_auth_validation_dedup_zapret_guard_fixed_device_and_hot_reload() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let data_dir = dir.path().join("data");
        let rt_dir = dir.path().join("rt");
        let helper_dir = data_dir.join("helpers");
        std::fs::create_dir_all(&helper_dir).unwrap();
        std::fs::create_dir_all(&rt_dir).unwrap();
        let access_log_path = rt_dir.join(crate::hit_log::ACCESS_LOG_FILENAME);

        let socks_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks_probe.local_addr().unwrap().port();
        drop(socks_probe);

        // Mock xray supporting version, -test, run (SOCKS5 + routing API unix socket), AND `api adrules` hot-reload!
        let mock_xray = dir.path().join("mock-xray");
        std::fs::write(
            &mock_xray,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo \"Xray 26.11.9\"; exit 0; fi\nif [ \"$1\" = \"api\" ]; then exit 0; fi\nfor arg in \"$@\"; do if [ \"$arg\" = \"-test\" ]; then exit 0; fi; done\nexec python3 -c \"import json, socket, signal, sys\nfor i, a in enumerate(sys.argv):\n    if a == '-c' and i + 1 < len(sys.argv):\n        try:\n            d = json.load(open(sys.argv[i + 1]))\n            p = d.get('api', {{}}).get('listen')\n            if p:\n                u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n                u.bind(p)\n                u.listen(1)\n        except Exception:\n            pass\ns = socket.socket()\ns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\ns.bind(('127.0.0.1', {socks_port}))\ns.listen(5)\nsignal.signal(signal.SIGTERM, lambda *a: sys.exit(0))\nwhile True:\n    c, _ = s.accept()\n    c.recv(3)\n    c.sendall(b'\\\\x05\\\\x00')\n    c.close()\n\" \"$@\"\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock_xray, std::fs::Permissions::from_mode(0o755)).unwrap();

        let config_path = data_dir.join("config.json");
        let mut live_plan = Plan {
            panel_host: "127.0.0.1".into(),
            panel_port: 18952,
            socks_port,
            profiles: vec![routehub_subscriptions::Profile {
                id: "vpn-nl".into(),
                protocol: "vless".into(),
                uri: "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443".into(),
                ..Default::default()
            }],
            rules: vec![routehub_policy::Rule {
                name: "Existing Rule".into(),
                domain: "keep.example".into(),
                target: "direct".into(),
                ..Default::default()
            }],
            devices: vec![routehub_policy::Device {
                mac: "aa:bb:cc:dd:ee:ff".into(),
                label: "Fixed TV".into(),
                addresses: vec!["192.168.1.90".into()],
                mode: "fixed".into(),
                default_target: "direct".into(),
                ..Default::default()
            }],
            ..Plan::default()
        };
        let geo = Arc::new(GeoCache::default());
        live_plan.normalize(&geo).unwrap();
        transaction::stage(&config_path, &live_plan)
            .unwrap()
            .persist(&config_path)
            .unwrap();

        let live_selected = Selected {
            vpn: true,
            profile: "vpn-nl".into(),
            ..Default::default()
        };
        let live_settings = Settings::default();
        let published = publish(
            live_plan.clone(),
            &live_selected,
            "26.11.9",
            &live_settings.boot,
            "55555555555555555555555555555555".into(),
            1,
            None,
            geo,
            &std::collections::HashMap::new(),
        )
        .unwrap();

        let prepared = live_selected
            .apply_with_groups(published.plan.clone(), &std::collections::HashMap::new());
        let mut initial_compiled = xray::compile_runtime(
            &prepared,
            false,
            &published.policy,
            &std::collections::HashMap::new(),
            &published.geo,
        )
        .unwrap();
        xray::set_access_log(&mut initial_compiled.json, &access_log_path);
        let initial_cfg = initial_compiled
            .write(&rt_dir, &published.geo, None)
            .unwrap();
        let initial_digest = initial_cfg.fingerprint().unwrap();
        let engine = xray::Engine::start(
            mock_xray.clone(),
            initial_cfg,
            SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, socks_port)),
            "26.11.9",
        )
        .await
        .unwrap();

        let key = "0123456789abcdef0123456789abcdef".to_owned();
        let auth = Arc::new(Auth::new(
            data_dir.join("panel-password.json"),
            Some(key.clone()),
        ));
        let dns = crate::dns::DnsControl::start(
            data_dir.clone(),
            None,
            "127.0.0.0/8".parse().unwrap(),
            None,
            None,
            false,
            Vec::new(),
        )
        .await
        .unwrap();
        let (updates, receiver) = mpsc::channel(8);
        let (alerts, _alerts_rx) = crate::alerts::AlertDispatcher::load(&data_dir);
        let telemetry = Arc::new(crate::telemetry::Telemetry::with_alerts(
            data_dir.clone(),
            Some(alerts.clone()),
        ));
        let zapret = Arc::new(Zapret::new(helper_dir.clone(), data_dir.clone()));

        let app = Arc::new(App {
            authority: "127.0.0.1:18952".into(),
            allowed: "127.0.0.0/8".parse().unwrap(),
            auth,
            state: RwLock::new(Arc::new(published)),
            status: json!({}),
            log: None,
            config_path: config_path.clone(),
            helper_dir,
            engine_path: mock_xray,
            data_dir: data_dir.clone(),
            updates,
            topology: crate::topology::TopologyCache::default(),
            capture_active: false,
            effective_lan_mode: RwLock::new(String::new()),
            lan_trial_view: RwLock::new(None),
            telemetry,
            zapret,
            health: None,
            subscriptions: Default::default(),
            core_runtime_dir: rt_dir.clone(),
            cores: Default::default(),
            updater: Default::default(),
            storage: crate::storage::StorageState::load(&data_dir),
            diagnostics: crate::diagnostics_api::Diagnostics::default(),
            hit_log: Arc::new(crate::hit_log::HitLog::new(
                rt_dir.join(crate::hit_log::ACCESS_LOG_FILENAME),
                false,
            )),
            tproxy_probe: RwLock::new(None),
            dns,
            xray_core_meta: RwLock::new(crate::core_store::XrayCoreMeta::default()),
            managed_awg_ports: RwLock::new(std::collections::HashMap::new()),
            geo_slot: tokio::sync::Semaphore::new(1),
            exit_groups: Arc::new(crate::exit_groups::ExitGroupManager::new()),
            alerts,
            backup_slot: tokio::sync::Semaphore::new(1),
        });

        let mut worker = Worker {
            app: Arc::clone(&app),
            config: config_path,
            receiver,
            engine: Some(engine),
            last_config: None,
            digest: initial_digest,
            selected: live_selected,
            settings: live_settings,
            version: "26.11.9".into(),
            socks: SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, socks_port)),
            capture: None,
            capture_activated: false,
            pending_lan_trial: None,
            awg: crate::managed_awg::Pool::default(),
            managed: None,
            handoff_managed_path: None,
            catalog_pin_pending: false,
            backoff_step: 0,
            _runtime_dir: RuntimeDir::Adopted(rt_dir),
        };
        let (stop_tx, stop_rx) = oneshot::channel::<ShutdownAction>();
        let worker_task = tokio::spawn(async move {
            let _ = run_transactions(&mut worker, stop_rx).await;
            if let Some(engine) = worker.engine.take() {
                let _ = engine.stop().await;
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new()
            .route("/api/panel/rules/quick-domain", post(quick_domain))
            .route("/api/geoip/update", post(geo_update))
            .with_state(Arc::clone(&app));
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");
        let origin = base.as_str();
        let post_json = |path: &str, authed: bool, payload: Value| {
            let mut req = client
                .post(format!("{base}{path}"))
                .header("Origin", origin)
                .header("Content-Type", "application/json")
                .body(serde_json::to_vec(&payload).unwrap());
            if authed {
                req = req.header("X-RouteHub-Key", &key);
            }
            req
        };

        // 1. Unauthenticated request -> 403
        let r_unauth = post_json(
            "/api/panel/rules/quick-domain",
            false,
            json!({"domain": "video.example", "action": "vpn"}),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(r_unauth.status(), reqwest::StatusCode::FORBIDDEN);

        // 2. Bad domain / IP / wildcard / bad action -> 400
        for bad in [
            json!({"domain": "https://bad.example/path", "action": "vpn"}),
            json!({"domain": "*.bad.example", "action": "vpn"}),
            json!({"domain": "1.2.3.4", "action": "vpn"}),
            json!({"domain": "good.example", "action": "invalid"}),
        ] {
            let r = post_json("/api/panel/rules/quick-domain", true, bad.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                reqwest::StatusCode::BAD_REQUEST,
                "payload: {bad}"
            );
        }

        // 3. Zapret inactive -> 422
        let r_zap = post_json(
            "/api/panel/rules/quick-domain",
            true,
            json!({"domain": "youtube.com", "action": "zapret"}),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(r_zap.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);

        // 4. deviceMac without active LAN capture / confirmed DHCP -> 422
        let r_dev = post_json(
            "/api/panel/rules/quick-domain",
            true,
            json!({
                "domain": "tv.example",
                "action": "direct",
                "deviceMac": "aa:bb:cc:dd:ee:ff"
            }),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(r_dev.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);

        // 5. Valid quick-domain vpn -> 200, target="@vpn", inserted at index 0, hotReloaded=true!
        let r_ok = post_json(
            "/api/panel/rules/quick-domain",
            true,
            json!({"domain": "  Video.Example. ", "action": "vpn"}),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(r_ok.status(), reqwest::StatusCode::OK);
        let body: Value = serde_json::from_slice(&r_ok.bytes().await.unwrap()).unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["domain"], "video.example");
        assert_eq!(body["action"], "vpn");
        assert_eq!(body["hotReloaded"], true);
        assert!(body["revision"].as_u64().unwrap() >= 2);
        let snap1 = app.snapshot();
        assert_eq!(snap1.plan.rules[0].domain, "video.example");
        assert_eq!(snap1.plan.rules[0].target, "@vpn");

        // 6. Deduplicate existing unscoped rule (keep.example -> block => target="@block", moved to index 0!)
        let r_dedup = post_json(
            "/api/panel/rules/quick-domain",
            true,
            json!({"domain": "keep.example", "action": "block"}),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(r_dedup.status(), reqwest::StatusCode::OK);
        let dedup_body: Value = serde_json::from_slice(&r_dedup.bytes().await.unwrap()).unwrap();
        assert_eq!(dedup_body["ruleName"], "Existing Rule");
        assert_eq!(dedup_body["action"], "block");
        let snap2 = app.snapshot();
        assert_eq!(snap2.plan.rules.len(), 2);
        assert_eq!(snap2.plan.rules[0].name, "Existing Rule");
        assert_eq!(snap2.plan.rules[0].target, "@block");

        // 7. POST /api/geoip/update accepts BOTH empty body and {} cleanly (200 with 0 sources)
        let r_geo_empty = client
            .post(format!("{base}/api/geoip/update"))
            .header("Origin", origin)
            .header("X-RouteHub-Key", &key)
            .send()
            .await
            .unwrap();
        assert_eq!(r_geo_empty.status(), reqwest::StatusCode::OK);
        let r_geo_obj = post_json("/api/geoip/update", true, json!({"force": true}))
            .send()
            .await
            .unwrap();
        assert_eq!(r_geo_obj.status(), reqwest::StatusCode::OK);

        // 8. Verified DHCP helper rejects conflicting/unconfirmed bindings and picks unique fixed bindings
        let bindings = vec![
            Binding {
                mac: "aa:bb:cc:dd:ee:01".into(),
                address: "192.168.1.50".into(),
                fixed: true,
            },
            Binding {
                mac: "aa:bb:cc:dd:ee:01".into(),
                address: "192.168.1.51".into(),
                fixed: false,
            },
            Binding {
                mac: "aa:bb:cc:dd:ee:01".into(),
                address: "192.168.1.52".into(),
                fixed: true,
            },
            Binding {
                mac: "aa:bb:cc:dd:ee:02".into(),
                address: "192.168.1.52".into(),
                fixed: false,
            },
        ];
        assert_eq!(
            verified_dhcp_addresses_for_mac(&bindings, "aa:bb:cc:dd:ee:01"),
            vec!["192.168.1.50".to_owned()]
        );

        // 9. Device-scoped quick-domain: rejects fixed device (422), promotes global->inherit, creates new device
        let mut test_devices = vec![
            routehub_policy::Device {
                mac: "aa:bb:cc:dd:ee:ff".into(),
                label: "Fixed TV".into(),
                addresses: vec!["192.168.1.90".into()],
                mode: "fixed".into(),
                default_target: "direct".into(),
                ..Default::default()
            },
            routehub_policy::Device {
                mac: "aa:bb:cc:dd:ee:01".into(),
                label: "Laptop".into(),
                addresses: Vec::new(),
                mode: "global".into(),
                ..Default::default()
            },
        ];
        assert!(
            apply_quick_domain_for_device(
                &mut test_devices,
                "aa:bb:cc:dd:ee:ff",
                vec!["192.168.1.90".into()],
                String::new(),
                "tv.example",
                "@vpn",
            )
            .is_err()
        );
        let promoted_rule = apply_quick_domain_for_device(
            &mut test_devices,
            "aa:bb:cc:dd:ee:01",
            vec!["192.168.1.50".into()],
            String::new(),
            "work.example",
            "@vpn",
        )
        .unwrap();
        assert_eq!(promoted_rule, "work.example");
        assert_eq!(test_devices[1].mode, "inherit");
        assert_eq!(test_devices[1].addresses, vec!["192.168.1.50".to_owned()]);
        assert_eq!(test_devices[1].rules[0].target, "@vpn");

        let created_rule = apply_quick_domain_for_device(
            &mut test_devices,
            "aa:bb:cc:dd:ee:09",
            vec!["192.168.1.59".into()],
            "Phone".into(),
            "app.example",
            "direct",
        )
        .unwrap();
        assert_eq!(created_rule, "app.example");
        assert_eq!(test_devices.len(), 3);
        assert_eq!(test_devices[2].mode, "inherit");
        assert_eq!(test_devices[2].label, "Phone");

        // 10. Pending LAN trial blocks quick-domain with 409 TRIAL_LOCK_MESSAGE
        let now_utc = Utc::now();
        app.set_lan_trial_view(Some(crate::lan_mode_api::LanModeTrialView {
            pending: true,
            previous_mode: "redirect-tcp".into(),
            target_mode: "tproxy".into(),
            started_at: now_utc.to_rfc3339(),
            expires_at: (now_utc + chrono::TimeDelta::seconds(60)).to_rfc3339(),
            remaining_sec: 60,
        }));
        let r_trial = post_json(
            "/api/panel/rules/quick-domain",
            true,
            json!({"domain": "locked.example", "action": "vpn"}),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(r_trial.status(), reqwest::StatusCode::CONFLICT);
        app.set_lan_trial_view(None);

        server.abort();
        app.dns.shutdown().await;
        drop(stop_tx);
        let _ = worker_task.await;
    }

    #[test]
    fn dns_log_search_matches_enriched_cyrillic_device_name_and_rule_name() {
        let mut plan = Plan::default();
        plan.devices.push(routehub_policy::Device {
            mac: "aa:bb:cc:dd:ee:11".into(),
            label: "Ноутбук Рабочий".into(),
            addresses: vec!["192.168.10.42".into()],
            mode: "inherit".into(),
            ..Default::default()
        });
        plan.rules.push(routehub_policy::Rule {
            name: "AI Сервисы".into(),
            domain: "openai.com".into(),
            target: "@vpn".into(),
            ..Default::default()
        });
        let geo = Arc::new(GeoCache::default());
        plan.normalize(&geo).unwrap();
        let policy = plan.policy(true, None, &geo).unwrap();

        let mk =
            |id: u64, client: &str, domain: &str, answer: Option<&str>| crate::dns::DnsLogEntry {
                id,
                at: "2026-12-24T10:00:00Z".into(),
                client: client.into(),
                domain: domain.into(),
                qtype: "A".into(),
                outcome: "forwarded",
                latency_ms: 12,
                upstream: Some("primary".into()),
                answer: answer.map(str::to_owned),
                device_id: None,
                device_name: None,
                route_action: None,
                matched_rule_name: None,
            };

        let base = vec![
            mk(1, "192.168.10.42", "api.openai.com", Some("1.2.3.4")),
            mk(2, "192.168.10.99", "example.org", Some("93.184.216.34")),
        ];

        // Case-insensitive Cyrillic device_name search
        let mut by_device = base.clone();
        enrich_dns_log_entries(&mut by_device, &plan, &policy, &[]);
        filter_dns_log_entries(&mut by_device, "ноутбук", 50);
        assert_eq!(by_device.len(), 1);
        assert_eq!(by_device[0].id, 1);
        assert_eq!(by_device[0].device_name.as_deref(), Some("Ноутбук Рабочий"));

        // Case-insensitive Cyrillic matched_rule_name search
        let mut by_rule = base;
        enrich_dns_log_entries(&mut by_rule, &plan, &policy, &[]);
        filter_dns_log_entries(&mut by_rule, "сервисы", 50);
        assert_eq!(by_rule.len(), 1);
        assert_eq!(by_rule[0].id, 1);
        assert_eq!(by_rule[0].matched_rule_name.as_deref(), Some("AI Сервисы"));
    }

    #[test]
    fn handoff_xray_inbounds_compatible_rejects_policy_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("adopted.json");

        let base_inbounds = json!([
            {"tag": "socks-in", "protocol": "socks", "port": 18953},
            {"tag": "lan-transparent-tcp", "protocol": "dokodemo-door", "port": 18954},
            {"tag": "lan-transparent-udp", "protocol": "dokodemo-door", "port": 18954}
        ]);
        let policy_v2 = json!({
            "levels": {
                "0": {
                    "connIdle": 600,
                    "uplinkOnly": 2,
                    "downlinkOnly": 5
                }
            }
        });

        // Adopted config WITHOUT policy vs expected config WITH policy -> incompatible in all modes.
        std::fs::write(&cfg_path, json!({"inbounds": base_inbounds}).to_string()).unwrap();
        let expected_with_policy = json!({"inbounds": base_inbounds, "policy": policy_v2});
        assert!(!handoff_xray_inbounds_compatible(
            &cfg_path,
            &expected_with_policy,
            Some("tproxy")
        ));
        assert!(!handoff_xray_inbounds_compatible(
            &cfg_path,
            &expected_with_policy,
            Some("redirect-tcp")
        ));
        assert!(!handoff_xray_inbounds_compatible(
            &cfg_path,
            &expected_with_policy,
            None
        ));

        // Different policy value -> incompatible.
        let adopted_old_policy = json!({
            "inbounds": base_inbounds,
            "policy": {"levels": {"0": {"connIdle": 300}}}
        });
        std::fs::write(&cfg_path, adopted_old_policy.to_string()).unwrap();
        assert!(!handoff_xray_inbounds_compatible(
            &cfg_path,
            &expected_with_policy,
            Some("tproxy")
        ));

        // Identical inbounds + identical policy -> compatible.
        std::fs::write(&cfg_path, expected_with_policy.to_string()).unwrap();
        assert!(handoff_xray_inbounds_compatible(
            &cfg_path,
            &expected_with_policy,
            Some("tproxy")
        ));
        assert!(handoff_xray_inbounds_compatible(
            &cfg_path,
            &expected_with_policy,
            Some("redirect-tcp")
        ));
    }

    #[tokio::test]
    async fn handoff_startup_reloads_active_zapret_and_migrates_legacy_voice_ports() {
        let dir = tempfile::tempdir().unwrap();
        let helper_dir = dir.path().join("helpers");
        let data_dir = dir.path().join("data");
        let strategies_dir = data_dir.join("zapret-strategies");
        std::fs::create_dir_all(&helper_dir).unwrap();
        std::fs::create_dir_all(&strategies_dir).unwrap();

        let actions_log = dir.path().join("actions.log");
        let helper = helper_dir.join("routehub-zapret");
        std::fs::write(
            &helper,
            format!(
                "#!/bin/sh\necho \"$1\" >> '{}'\nexit 0\n",
                actions_log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();

        let strat = strategies_dir.join("discord-variant-2.args");
        std::fs::write(&strat, "--filter-tcp=443\n--lua-desync=fake\n").unwrap();
        std::fs::set_permissions(&strat, std::fs::Permissions::from_mode(0o600)).unwrap();

        let conf = data_dir.join("zapret.conf");
        std::fs::write(
            &conf,
            "ENABLED=1\nUDP_VOICE_PORTS=19294:19344,50000:50100\nQUEUE=314\n",
        )
        .unwrap();
        std::fs::set_permissions(&conf, std::fs::Permissions::from_mode(0o600)).unwrap();

        let zapret = Zapret::new(helper_dir, data_dir.clone());
        let active_sel = Selected {
            vpn: true,
            profile: "p1".into(),
            youtube: false,
            discord: true,
            youtube_strategy: "variant-1".into(),
            discord_strategy: "variant-2".into(),
        };

        // Even when before == after, SIGUSR2 handoff MUST run check -> stop -> start (reload).
        apply_startup_zapret(&zapret, true, &active_sel, &active_sel)
            .await
            .unwrap();
        let logged = std::fs::read_to_string(&actions_log).unwrap();
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(lines, vec!["check", "stop", "start"]);

        let migrated = std::fs::read_to_string(&conf).unwrap();
        assert!(migrated.contains("UDP_VOICE_PORTS=19294:19344,50000:65535"));
        assert!(!migrated.contains("50000:50100"));

        // Custom user value must NEVER be overwritten.
        std::fs::write(
            &conf,
            "ENABLED=1\nUDP_VOICE_PORTS=19294:19344,55000:56000\nQUEUE=314\n",
        )
        .unwrap();
        assert!(!zapret.migrate_legacy_voice_ports());
        assert!(
            std::fs::read_to_string(&conf)
                .unwrap()
                .contains("UDP_VOICE_PORTS=19294:19344,55000:56000")
        );
    }
}
