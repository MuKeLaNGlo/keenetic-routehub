use axum::{
    Json, Router,
    extract::{Request, State},
    http::StatusCode,
    routing::{get, post, put},
};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use crate::{
    server::{App, ServerError},
    subscriptions_api::read_input,
};

pub const LIMIT: usize = 256 << 10;
pub const FILES: usize = 3;
pub const RESERVE: u64 = 8 << 20;

#[derive(Clone, Serialize)]
pub struct Capacity {
    pub used: u64,
    pub total: u64,
    pub available: u64,
}

#[cfg(target_os = "linux")]
pub fn disk(path: &Path) -> Option<Capacity> {
    let path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: path is NUL-terminated and stats points to writable statfs storage.
    if unsafe { libc::statfs(path.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: a successful statfs populated the structure.
    let stats = unsafe { stats.assume_init() };
    if stats.f_bsize <= 0
        || stats.f_blocks == 0
        || stats.f_bavail > stats.f_bfree
        || stats.f_bfree > stats.f_blocks
    {
        return None;
    }
    let block = stats.f_bsize as u64;
    Some(Capacity {
        used: (stats.f_blocks - stats.f_bfree) as u64 * block,
        total: stats.f_blocks as u64 * block,
        available: stats.f_bavail as u64 * block,
    })
}

#[cfg(not(target_os = "linux"))]
pub fn disk(path: &Path) -> Option<Capacity> {
    let path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: path is NUL-terminated and stats points to writable statvfs storage.
    if unsafe { libc::statvfs(path.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: a successful statvfs populated the structure.
    let stats = unsafe { stats.assume_init() };
    let block = stats.f_bsize;
    Some(Capacity {
        used: (stats.f_blocks - stats.f_bfree) as u64 * block,
        total: stats.f_blocks as u64 * block,
        available: stats.f_bavail as u64 * block,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogStorage {
    state: &'static str,
    bytes: u64,
    files: usize,
    max_file_bytes: usize,
    max_files: usize,
    reserve_bytes: u64,
}

impl LogStorage {
    pub fn disabled() -> Self {
        Self {
            state: "disabled",
            bytes: 0,
            files: 0,
            max_file_bytes: 0,
            max_files: 0,
            reserve_bytes: 0,
        }
    }
}

pub struct Log {
    path: PathBuf,
    error: Mutex<bool>,
}

impl Log {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            error: Mutex::new(false),
        }
    }

    pub fn active_path(&self) -> &Path {
        &self.path
    }

    fn file(&self, index: usize) -> PathBuf {
        let mut path = self.path.as_os_str().to_owned();
        if index != 0 {
            path.push(format!(".{index}"));
        }
        path.into()
    }

    fn lengths(&self) -> std::io::Result<[Option<u64>; FILES]> {
        let mut lengths = [None; FILES];
        for (index, result) in lengths.iter_mut().enumerate() {
            match fs::symlink_metadata(self.file(index)) {
                Ok(info) if info.is_file() => *result = Some(info.len()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
                _ => {
                    return Err(std::io::Error::other(
                        "путь журнала не является обычным файлом",
                    ));
                }
            }
        }
        Ok(lengths)
    }

    fn free(&self, length: usize) -> bool {
        disk(self.path.parent().unwrap_or(Path::new(".")))
            .is_some_and(|s| s.available >= RESERVE + length as u64)
    }

    pub fn status(&self) -> LogStorage {
        let guard = self.error.lock();
        let failed = guard.as_ref().map_or(true, |x| **x);
        let lengths = self.lengths();
        let state = if failed || lengths.is_err() {
            "error"
        } else if !self.free(0) {
            "paused"
        } else {
            "active"
        };
        let lengths = lengths.unwrap_or_default();
        LogStorage {
            state,
            bytes: lengths.into_iter().flatten().sum(),
            files: lengths.iter().flatten().count(),
            max_file_bytes: LIMIT,
            max_files: FILES,
            reserve_bytes: RESERVE,
        }
    }

    pub fn append(&self, message: &str) -> std::io::Result<()> {
        let mut error = self
            .error
            .lock()
            .map_err(|_| std::io::Error::other("журнал заблокирован"))?;
        let result = self.write(message);
        *error = result.is_err();
        result
    }

    pub fn total_bytes(&self) -> u64 {
        self.lengths()
            .unwrap_or_default()
            .into_iter()
            .flatten()
            .sum()
    }

    pub fn rotated_bytes(&self) -> u64 {
        self.lengths()
            .unwrap_or_default()
            .into_iter()
            .skip(1)
            .flatten()
            .sum()
    }

    pub fn clean_rotated(&self) -> u64 {
        let _guard = self
            .error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut freed = 0_u64;
        for index in 1..FILES {
            let path = self.file(index);
            if let Ok(meta) = fs::symlink_metadata(&path)
                && meta.is_file()
                && fs::remove_file(&path).is_ok()
            {
                freed = freed.saturating_add(meta.len());
            }
        }
        freed
    }

    fn write(&self, message: &str) -> std::io::Result<()> {
        let line = format!("{} {}\n", Utc::now().to_rfc3339(), message);
        let line = line.as_bytes();
        let line = &line[line.len().saturating_sub(LIMIT)..];
        let mut lengths = self.lengths()?;
        for (index, length) in lengths.iter_mut().enumerate() {
            if let Some(size) = *length
                && size > LIMIT as u64
            {
                let mut file = File::options()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(self.file(index))?;
                let mut recent = vec![0; LIMIT];
                file.seek(SeekFrom::Start(size - LIMIT as u64))?;
                file.read_exact(&mut recent)?;
                file.seek(SeekFrom::Start(0))?;
                file.write_all(&recent)?;
                file.set_len(LIMIT as u64)?;
                *length = Some(LIMIT as u64);
            }
        }
        if !self.free(line.len()) {
            return Ok(());
        }
        if lengths[0].is_some_and(|size| size + line.len() as u64 > LIMIT as u64) {
            for index in (0..FILES - 1).rev() {
                if lengths[index].is_some() {
                    fs::rename(self.file(index), self.file(index + 1))?;
                }
            }
        }
        File::options()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)?
            .write_all(line)
    }
}

pub const EXTRA_PROBE_MEMORY_BYTES: u64 = 72 * 1024 * 1024;

pub fn read_proc_kib(data: &str, key: &str) -> Option<u64> {
    let value = data.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        (key == name).then_some(value)
    })?;
    let mut words = value.split_whitespace();
    let number = words.next()?.parse::<u64>().ok()?;
    (words.next()? == "kB").then_some(number.checked_mul(1024)?)
}

pub fn probe_concurrency_from_meminfo(data: &str) -> usize {
    read_proc_kib(data, "MemAvailable")
        .filter(|bytes| *bytes >= EXTRA_PROBE_MEMORY_BYTES)
        .map_or(2, |_| 4)
}

pub fn available_probe_concurrency() -> usize {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .map_or(2, |info| probe_concurrency_from_meminfo(&info))
}

const TEMP_ORPHAN_AGE: Duration = Duration::from_secs(600);
const ZAPRET_BACKUP_MANUAL_AGE: Duration = Duration::from_secs(600);
const ZAPRET_BACKUP_AUTO_AGE: Duration = Duration::from_secs(24 * 3600);
const KEEP_REVISIONS_ON_CLEANUP: usize = 3;
const AUTO_CLEANUP_SETTLE_DELAY: Duration = Duration::from_secs(90);
const AUTO_CLEANUP_RETRY_DELAY: Duration = Duration::from_secs(300);
const DEFAULT_AUTO_CLEANUP_ENABLED: bool = true;
const DEFAULT_AUTO_CLEANUP_INTERVAL_HOURS: u32 = 6;
const MIN_AUTO_CLEANUP_INTERVAL_HOURS: u32 = 1;
const MAX_AUTO_CLEANUP_INTERVAL_HOURS: u32 = 168;
const POLICY_FILE: &str = "storage-policy.json";
const MAX_POLICY_BYTES: u64 = 16 * 1024;
const PROTECTED_PARENT_NAMES: &[&str] = &[
    "opt",
    "service.sh",
    "panel.key",
    "allow-lan",
    "native-routing.sh",
    "opkg.conf",
];

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageMount {
    pub id: &'static str,
    pub label: &'static str,
    pub path: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageBreakdown {
    pub binary_bytes: u64,
    pub rollback_bytes: u64,
    pub geoip_bytes: u64,
    pub dns_blocklist_bytes: u64,
    pub revisions_bytes: u64,
    pub xray_core_bytes: u64,
    pub logs_bytes: u64,
    pub temp_bytes: u64,
    pub backups_bytes: u64,
    pub other_bytes: u64,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StorageReclaimableBreakdown {
    pub revisions_bytes: u64,
    pub logs_bytes: u64,
    pub temp_bytes: u64,
    pub backups_bytes: u64,
    pub xray_core_bytes: u64,
    pub rollback_bytes: u64,
}

impl StorageReclaimableBreakdown {
    pub fn safe_total(&self) -> u64 {
        self.revisions_bytes
            .saturating_add(self.logs_bytes)
            .saturating_add(self.temp_bytes)
            .saturating_add(self.backups_bytes)
            .saturating_add(self.xray_core_bytes)
    }

    pub fn total(&self) -> u64 {
        self.safe_total().saturating_add(self.rollback_bytes)
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct XrayStorageInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed_version: Option<String>,
    pub managed_active: bool,
    pub managed_archive_bytes: u64,
    pub managed_tmp_bytes: u64,
    pub managed_redundant: bool,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StorageAutoCleanup {
    pub enabled: bool,
    pub interval_hours: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_run_at: Option<String>,
    pub last_freed_bytes: u64,
    pub total_freed_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl Default for StorageAutoCleanup {
    fn default() -> Self {
        Self {
            enabled: DEFAULT_AUTO_CLEANUP_ENABLED,
            interval_hours: DEFAULT_AUTO_CLEANUP_INTERVAL_HOURS,
            last_run_at: None,
            next_run_at: None,
            last_freed_bytes: 0,
            total_freed_bytes: 0,
            last_error: None,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageReport {
    pub mounts: Vec<StorageMount>,
    pub breakdown: StorageBreakdown,
    pub rollback_available: bool,
    pub reclaimable_bytes: u64,
    pub safe_reclaimable_bytes: u64,
    pub reclaimable_by_category: StorageReclaimableBreakdown,
    pub auto_cleanup: StorageAutoCleanup,
    pub update_busy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xray_core: Option<XrayStorageInfo>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct StorageCleanupRequest {
    pub discard_rollback: bool,
    pub discard_managed_xray: bool,
    pub prune_revisions: bool,
    pub clean_logs: bool,
    pub clean_temp: bool,
    pub clean_backups: bool,
    pub all_safe: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StorageSettingsRequest {
    pub enabled: bool,
    pub interval_hours: Option<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageCleanupResponse {
    pub freed_bytes: u64,
    pub storage: StorageReport,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
struct PersistedStoragePolicy {
    enabled: bool,
    interval_hours: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_run_at: Option<String>,
    last_freed_bytes: u64,
    total_freed_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_error: Option<String>,
}

impl Default for PersistedStoragePolicy {
    fn default() -> Self {
        Self {
            enabled: DEFAULT_AUTO_CLEANUP_ENABLED,
            interval_hours: DEFAULT_AUTO_CLEANUP_INTERVAL_HOURS,
            last_run_at: None,
            last_freed_bytes: 0,
            total_freed_bytes: 0,
            last_error: None,
        }
    }
}

#[derive(Clone, Debug)]
struct StoragePolicyState {
    enabled: bool,
    interval_hours: u32,
    last_run_at: Option<String>,
    next_run_at: Option<DateTime<Utc>>,
    last_freed_bytes: u64,
    total_freed_bytes: u64,
    last_error: Option<String>,
}

impl StoragePolicyState {
    fn from_persisted(mut persisted: PersistedStoragePolicy, now: DateTime<Utc>) -> Self {
        if !(MIN_AUTO_CLEANUP_INTERVAL_HOURS..=MAX_AUTO_CLEANUP_INTERVAL_HOURS)
            .contains(&persisted.interval_hours)
        {
            persisted.interval_hours = DEFAULT_AUTO_CLEANUP_INTERVAL_HOURS;
        }
        let settle_at = now + TimeDelta::seconds(AUTO_CLEANUP_SETTLE_DELAY.as_secs() as i64);
        let next_run_at = if persisted.enabled {
            let parsed_last = persisted
                .last_run_at
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc));
            let candidate = match parsed_last {
                Some(last) => last + TimeDelta::hours(persisted.interval_hours as i64),
                None => settle_at,
            };
            Some(candidate.max(settle_at))
        } else {
            None
        };
        Self {
            enabled: persisted.enabled,
            interval_hours: persisted.interval_hours,
            last_run_at: persisted.last_run_at,
            next_run_at,
            last_freed_bytes: persisted.last_freed_bytes,
            total_freed_bytes: persisted.total_freed_bytes,
            last_error: persisted.last_error,
        }
    }

    fn to_persisted(&self) -> PersistedStoragePolicy {
        PersistedStoragePolicy {
            enabled: self.enabled,
            interval_hours: self.interval_hours,
            last_run_at: self.last_run_at.clone(),
            last_freed_bytes: self.last_freed_bytes,
            total_freed_bytes: self.total_freed_bytes,
            last_error: self.last_error.clone(),
        }
    }

    fn to_public(&self) -> StorageAutoCleanup {
        StorageAutoCleanup {
            enabled: self.enabled,
            interval_hours: self.interval_hours,
            last_run_at: self.last_run_at.clone(),
            next_run_at: self
                .next_run_at
                .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
            last_freed_bytes: self.last_freed_bytes,
            total_freed_bytes: self.total_freed_bytes,
            last_error: self.last_error.clone(),
        }
    }
}

pub(crate) struct StorageState {
    policy: RwLock<StoragePolicyState>,
    notify: tokio::sync::Notify,
    pub(crate) cleanup_lock: tokio::sync::Mutex<()>,
    settings_lock: tokio::sync::Mutex<()>,
}

impl StorageState {
    pub(crate) fn load(data_dir: &Path) -> Self {
        let persisted = read_storage_policy(data_dir).unwrap_or_default();
        let state = StoragePolicyState::from_persisted(persisted, Utc::now());
        Self {
            policy: RwLock::new(state),
            notify: tokio::sync::Notify::new(),
            cleanup_lock: tokio::sync::Mutex::new(()),
            settings_lock: tokio::sync::Mutex::new(()),
        }
    }

    pub(crate) fn snapshot(&self) -> StorageAutoCleanup {
        self.policy
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .to_public()
    }

    fn is_enabled(&self) -> bool {
        self.policy
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .enabled
    }

    fn schedule_snapshot(&self) -> (bool, Option<DateTime<Utc>>) {
        let state = self
            .policy
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.enabled, state.next_run_at)
    }

    fn defer_next_run(&self, delay: Duration) {
        let mut state = self
            .policy
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.enabled {
            state.next_run_at = Some(Utc::now() + TimeDelta::seconds(delay.as_secs() as i64));
        }
    }
}

fn read_storage_policy(data_dir: &Path) -> Option<PersistedStoragePolicy> {
    let path = data_dir.join(POLICY_FILE);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_POLICY_BYTES {
        return None;
    }
    serde_json::from_reader(file.take(MAX_POLICY_BYTES + 1)).ok()
}

fn save_storage_policy(data_dir: &Path, policy: &PersistedStoragePolicy) -> anyhow::Result<()> {
    fs::create_dir_all(data_dir)?;
    let path = data_dir.join(POLICY_FILE);
    let mut bytes = serde_json::to_vec_pretty(policy)?;
    bytes.push(b'\n');
    let mut pending = tempfile::Builder::new()
        .prefix(".storage-policy-")
        .tempfile_in(data_dir)?;
    pending.as_file_mut().write_all(&bytes)?;
    pending
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    pending.as_file().sync_all()?;
    pending.persist(&path).map_err(|err| err.error)?;
    Ok(())
}

pub(crate) fn router() -> Router<Arc<App>> {
    Router::new()
        .route("/api/system/storage", get(get_storage))
        .route("/api/system/storage/cleanup", post(post_cleanup))
        .route("/api/system/storage/settings", put(put_settings))
}

fn fallback_storage_report(app: &App) -> StorageReport {
    StorageReport {
        mounts: Vec::new(),
        breakdown: StorageBreakdown::default(),
        rollback_available: false,
        reclaimable_bytes: 0,
        safe_reclaimable_bytes: 0,
        reclaimable_by_category: StorageReclaimableBreakdown::default(),
        auto_cleanup: app.storage.snapshot(),
        update_busy: app.updater.is_busy(),
        xray_core: None,
    }
}

async fn get_storage(State(app): State<Arc<App>>) -> Json<StorageReport> {
    let app_clone = Arc::clone(&app);
    let report = tokio::task::spawn_blocking(move || inspect_storage(&app_clone))
        .await
        .unwrap_or_else(|_| fallback_storage_report(&app));
    Json(report)
}

async fn put_settings(
    State(app): State<Arc<App>>,
    req: Request,
) -> Result<Json<StorageReport>, ServerError> {
    let input: StorageSettingsRequest = read_input(&app, req).await?;
    if let Some(hours) = input.interval_hours
        && !(MIN_AUTO_CLEANUP_INTERVAL_HOURS..=MAX_AUTO_CLEANUP_INTERVAL_HOURS).contains(&hours)
    {
        return Err(ServerError {
            status: StatusCode::BAD_REQUEST,
            message: format!(
                "Интервал автоочистки должен быть от {MIN_AUTO_CLEANUP_INTERVAL_HOURS} до {MAX_AUTO_CLEANUP_INTERVAL_HOURS} часов"
            ),
        });
    }

    let _settings_guard = app.storage.settings_lock.lock().await;
    let now = Utc::now();
    let (next_persisted, next_run_at) = {
        let state = app
            .storage
            .policy
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let interval_hours = input.interval_hours.unwrap_or(state.interval_hours);
        let next_run_at = if input.enabled {
            let parsed_last = state
                .last_run_at
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc));
            let target = match parsed_last {
                Some(last) => (last + TimeDelta::hours(interval_hours as i64)).max(now),
                None => now + TimeDelta::hours(interval_hours as i64),
            };
            Some(target)
        } else {
            None
        };
        let mut persisted = state.to_persisted();
        persisted.enabled = input.enabled;
        persisted.interval_hours = interval_hours;
        (persisted, next_run_at)
    };

    let data_dir = app.data_dir.clone();
    let to_save = next_persisted.clone();
    tokio::task::spawn_blocking(move || save_storage_policy(&data_dir, &to_save))
        .await
        .map_err(|_| ServerError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "Не удалось сохранить настройки автоочистки".into(),
        })?
        .map_err(|err| ServerError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: err.to_string(),
        })?;

    {
        let mut state = app
            .storage
            .policy
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.enabled = next_persisted.enabled;
        state.interval_hours = next_persisted.interval_hours;
        state.next_run_at = next_run_at;
    }
    app.storage.notify.notify_one();

    let app_clone = Arc::clone(&app);
    let report = tokio::task::spawn_blocking(move || inspect_storage(&app_clone))
        .await
        .unwrap_or_else(|_| fallback_storage_report(&app));
    Ok(Json(report))
}

async fn post_cleanup(
    State(app): State<Arc<App>>,
    req: Request,
) -> Result<Json<StorageCleanupResponse>, ServerError> {
    let input: StorageCleanupRequest = read_input(&app, req).await?;
    let prune_revisions = input.prune_revisions || input.all_safe;
    let clean_logs = input.clean_logs || input.all_safe;
    let clean_temp = input.clean_temp || input.all_safe;
    let clean_backups = input.clean_backups || input.all_safe;

    let _cleanup_guard = app.storage.cleanup_lock.lock().await;
    let mut freed_bytes: u64 = 0;

    if input.discard_rollback {
        let _guard = app.updater.try_lock()?;
        if app.updater.is_in_flight() || crate::updater::helper_lock_active() {
            return Err(ServerError {
                status: StatusCode::CONFLICT,
                message: "Операция обновления уже выполняется".into(),
            });
        }
        let data_dir = app.data_dir.clone();
        let freed = tokio::task::spawn_blocking(move || discard_rollback_files(&data_dir))
            .await
            .map_err(|_| ServerError {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: "Не удалось удалить резервную копию обновления".into(),
            })?
            .map_err(|err| ServerError {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: err.to_string(),
            })?;
        freed_bytes = freed_bytes.saturating_add(freed);
    }

    if input.discard_managed_xray {
        let _guard = app.updater.try_lock()?;
        if app.updater.is_in_flight() || crate::updater::helper_lock_active() || app.cores.is_busy()
        {
            return Err(ServerError {
                status: StatusCode::CONFLICT,
                message: "Операция обновления уже выполняется".into(),
            });
        }
        let data_dir = app.data_dir.clone();
        let freed = tokio::task::spawn_blocking(move || discard_managed_xray_file(&data_dir))
            .await
            .unwrap_or(0);
        app.mark_managed_xray_archive_discarded();
        freed_bytes = freed_bytes.saturating_add(freed);
    } else if input.all_safe && !app.xray_core_meta().managed_active {
        let updater_idle_guard = app.updater.try_lock().ok().filter(|_| {
            !app.updater.is_in_flight()
                && !crate::updater::helper_lock_active()
                && !app.cores.is_busy()
        });
        if updater_idle_guard.is_some() {
            let data_dir = app.data_dir.clone();
            let freed = tokio::task::spawn_blocking(move || discard_managed_xray_file(&data_dir))
                .await
                .unwrap_or(0);
            if freed > 0 {
                app.mark_managed_xray_archive_discarded();
                freed_bytes = freed_bytes.saturating_add(freed);
            }
        }
        drop(updater_idle_guard);
    }

    if prune_revisions {
        let freed = app.prune_revisions(KEEP_REVISIONS_ON_CLEANUP).await?;
        freed_bytes = freed_bytes.saturating_add(freed);
    }

    if clean_logs {
        let log = app.log.clone();
        let data_dir = app.data_dir.clone();
        let freed = tokio::task::spawn_blocking(move || {
            let mut total = log.as_ref().map_or(0, |l| l.clean_rotated());
            total = total.saturating_add(clean_rotated_helper_logs(&data_dir));
            total
        })
        .await
        .unwrap_or(0);
        freed_bytes = freed_bytes.saturating_add(freed);
    }

    if clean_temp {
        let runtime_dir = app.core_runtime_dir.clone();
        let freed = tokio::task::spawn_blocking(move || clean_orphaned_temp(&runtime_dir))
            .await
            .unwrap_or(0);
        freed_bytes = freed_bytes.saturating_add(freed);
    }

    if clean_backups {
        let updater_idle_guard = app
            .updater
            .try_lock()
            .ok()
            .filter(|_| !app.updater.is_in_flight() && !crate::updater::helper_lock_active());
        let clean_stale_rollback_temps = updater_idle_guard.is_some();
        let data_dir = app.data_dir.clone();
        let active_dns = app.active_dns_blocklist_id();
        let freed = tokio::task::spawn_blocking(move || {
            let install_root = crate::updater::detect_install_root_path(&data_dir);
            clean_backups_at(
                &data_dir,
                install_root.as_deref(),
                active_dns.as_deref(),
                ZAPRET_BACKUP_MANUAL_AGE,
                clean_stale_rollback_temps,
            )
        })
        .await
        .unwrap_or(0);
        drop(updater_idle_guard);
        freed_bytes = freed_bytes.saturating_add(freed);
    }

    let app_clone = Arc::clone(&app);
    let storage = tokio::task::spawn_blocking(move || inspect_storage(&app_clone))
        .await
        .unwrap_or_else(|_| fallback_storage_report(&app));

    if freed_bytes > 0 {
        app.diagnostics.event(
            "storage",
            "info",
            "Хранилище",
            "Очистка памяти RouteHub",
            format!("Освобождено {} КБ", freed_bytes.div_ceil(1024)),
        );
    }

    Ok(Json(StorageCleanupResponse {
        freed_bytes,
        storage,
    }))
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AutoCleanupOutcome {
    SkippedDisabled,
    SkippedBusy,
    Completed {
        freed_bytes: u64,
        persisted: bool,
        error: Option<String>,
    },
}

pub(crate) async fn run_auto_cleanup(app: &App) -> AutoCleanupOutcome {
    if !app.storage.is_enabled() {
        return AutoCleanupOutcome::SkippedDisabled;
    }
    if app.updater.is_busy() || crate::updater::helper_lock_active() {
        app.storage.defer_next_run(AUTO_CLEANUP_RETRY_DELAY);
        return AutoCleanupOutcome::SkippedBusy;
    }
    let Ok(_cleanup_guard) = app.storage.cleanup_lock.try_lock() else {
        app.storage.defer_next_run(AUTO_CLEANUP_RETRY_DELAY);
        return AutoCleanupOutcome::SkippedBusy;
    };
    if app.updater.is_busy() || crate::updater::helper_lock_active() {
        app.storage.defer_next_run(AUTO_CLEANUP_RETRY_DELAY);
        return AutoCleanupOutcome::SkippedBusy;
    }

    let mut freed_bytes: u64 = 0;
    let mut errors: Vec<String> = Vec::new();

    match app.prune_revisions(KEEP_REVISIONS_ON_CLEANUP).await {
        Ok(freed) => freed_bytes = freed_bytes.saturating_add(freed),
        Err(err) => errors.push(err.message),
    }

    let updater_idle_guard = app
        .updater
        .try_lock()
        .ok()
        .filter(|_| !app.updater.is_in_flight() && !crate::updater::helper_lock_active());
    let clean_stale_rollback_temps = updater_idle_guard.is_some();
    let clean_redundant_xray = updater_idle_guard.is_some()
        && !app.cores.is_busy()
        && !app.xray_core_meta().managed_active;
    let log = app.log.clone();
    let data_dir = app.data_dir.clone();
    let runtime_dir = app.core_runtime_dir.clone();
    let active_dns = app.active_dns_blocklist_id();

    let (fs_freed, xray_discarded) = tokio::task::spawn_blocking(move || {
        let mut total = log.as_ref().map_or(0, |l| l.clean_rotated());
        total = total.saturating_add(clean_rotated_helper_logs(&data_dir));
        total = total.saturating_add(clean_orphaned_temp(&runtime_dir));
        let install_root = crate::updater::detect_install_root_path(&data_dir);
        total = total.saturating_add(clean_backups_at(
            &data_dir,
            install_root.as_deref(),
            active_dns.as_deref(),
            ZAPRET_BACKUP_AUTO_AGE,
            clean_stale_rollback_temps,
        ));
        let xray_freed = if clean_redundant_xray {
            discard_managed_xray_file(&data_dir)
        } else {
            0
        };
        total = total.saturating_add(xray_freed);
        (total, xray_freed > 0)
    })
    .await
    .unwrap_or((0, false));
    drop(updater_idle_guard);
    if xray_discarded {
        app.mark_managed_xray_archive_discarded();
    }
    freed_bytes = freed_bytes.saturating_add(fs_freed);

    let next_error = (!errors.is_empty()).then(|| errors.join("; "));
    let now = Utc::now();
    let now_str = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    let _settings_guard = app.storage.settings_lock.lock().await;
    let (should_persist, persisted_policy) = {
        let mut state = app
            .storage
            .policy
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let was_first_run = state.last_run_at.is_none();
        let error_changed = state.last_error != next_error;
        state.last_run_at = Some(now_str);
        state.last_freed_bytes = freed_bytes;
        state.total_freed_bytes = state.total_freed_bytes.saturating_add(freed_bytes);
        state.last_error = next_error.clone();
        state.next_run_at = state
            .enabled
            .then(|| now + TimeDelta::hours(state.interval_hours as i64));
        let should_persist = freed_bytes > 0 || error_changed || was_first_run;
        (should_persist, state.to_persisted())
    };

    let mut persisted = false;
    if should_persist {
        let data_dir = app.data_dir.clone();
        if let Ok(Ok(())) =
            tokio::task::spawn_blocking(move || save_storage_policy(&data_dir, &persisted_policy))
                .await
        {
            persisted = true;
        }
    }

    if freed_bytes > 0 {
        app.diagnostics.event(
            "storage",
            "info",
            "Хранилище",
            "Автоочистка памяти RouteHub",
            format!("Освобождено {} КБ", freed_bytes.div_ceil(1024)),
        );
    }

    AutoCleanupOutcome::Completed {
        freed_bytes,
        persisted,
        error: next_error,
    }
}

pub(crate) async fn watch_storage_cleanup(app: Arc<App>) {
    // Initial settle delay so background cleanup never interferes with SIGUSR2 startup or DNS handoff.
    tokio::time::sleep(AUTO_CLEANUP_SETTLE_DELAY).await;

    loop {
        let (enabled, next_run_dt) = app.storage.schedule_snapshot();
        if !enabled {
            app.storage.notify.notified().await;
            continue;
        }
        let now = Utc::now();
        if let Some(target) = next_run_dt
            && target > now
        {
            let wait = (target - now)
                .to_std()
                .unwrap_or(Duration::from_secs(1))
                .min(Duration::from_secs(3600));
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = app.storage.notify.notified() => {}
            }
            continue;
        }
        let _ = run_auto_cleanup(&app).await;
    }
}

fn dir_size_unique(path: &Path, filter_dev: Option<u64>, exclude_ino: Option<(u64, u64)>) -> u64 {
    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    dir_size_walk(path, filter_dev, exclude_ino, &mut seen)
}

fn dir_size_walk(
    path: &Path,
    filter_dev: Option<u64>,
    exclude_ino: Option<(u64, u64)>,
    seen: &mut HashSet<(u64, u64)>,
) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        let dev = meta.dev();
        let ino = meta.ino();
        if filter_dev.is_some_and(|expected| expected != dev) {
            return 0;
        }
        if exclude_ino == Some((dev, ino)) {
            return 0;
        }
        if !seen.insert((dev, ino)) {
            return 0;
        }
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0_u64;
    for entry in entries.flatten() {
        total = total.saturating_add(dir_size_walk(&entry.path(), filter_dev, exclude_ino, seen));
    }
    total
}

pub(crate) fn dir_bytes_on_same_dev(path: &Path, reference: &Path) -> u64 {
    let Ok(ref_meta) = fs::metadata(reference) else {
        return 0;
    };
    dir_size_unique(path, Some(ref_meta.dev()), None)
}

pub(crate) fn reclaimable_rollback_bytes(install_root: &Path, live_bin: &Path) -> u64 {
    let Ok(root_meta) = fs::metadata(install_root) else {
        return 0;
    };
    let live_ino = fs::symlink_metadata(live_bin)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| (m.dev(), m.ino()));
    let backup_dir = install_root.join(".rollback-prev");
    dir_size_unique(&backup_dir, Some(root_meta.dev()), live_ino)
}

fn rotated_helper_log_files(data_dir: &Path) -> Vec<(PathBuf, u64)> {
    let Ok(entries) = fs::read_dir(data_dir) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(suffix) = name.strip_prefix("update-helper.log.")
            && !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_digit())
            && let Ok(meta) = fs::symlink_metadata(&path)
            && meta.is_file()
        {
            files.push((path, meta.len()));
        }
    }
    files
}

fn helper_logs_total_bytes(data_dir: &Path) -> u64 {
    let active = fs::symlink_metadata(data_dir.join("update-helper.log"))
        .ok()
        .filter(|m| m.is_file())
        .map_or(0, |m| m.len());
    let rotated: u64 = rotated_helper_log_files(data_dir)
        .into_iter()
        .map(|(_, len)| len)
        .sum();
    active.saturating_add(rotated)
}

fn clean_rotated_helper_logs(data_dir: &Path) -> u64 {
    let mut freed = 0_u64;
    for (path, len) in rotated_helper_log_files(data_dir) {
        if fs::remove_file(&path).is_ok() {
            freed = freed.saturating_add(len);
        }
    }
    freed
}

fn dns_blocklist_files(data_dir: &Path, active_id: Option<&str>) -> (u64, Vec<(PathBuf, u64)>) {
    let active_txt = active_id.map(|id| format!("dns-hagezi-{id}.txt"));
    let active_meta = active_id.map(|id| format!("dns-hagezi-{id}.meta.json"));
    let Ok(entries) = fs::read_dir(data_dir) else {
        return (0, Vec::new());
    };
    let mut active_bytes = 0_u64;
    let mut orphaned = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !(name.starts_with("dns-hagezi-")
            && (name.ends_with(".txt") || name.ends_with(".meta.json")))
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let is_active = active_txt.as_deref() == Some(name) || active_meta.as_deref() == Some(name);
        if is_active {
            active_bytes = active_bytes.saturating_add(meta.len());
        } else {
            orphaned.push((path, meta.len()));
        }
    }
    (active_bytes, orphaned)
}

fn stale_zapret_backup_entries(install_root: &Path, min_age: Duration) -> Vec<(PathBuf, u64)> {
    let Some(parent) = install_root.parent() else {
        return Vec::new();
    };
    // Never scan the filesystem root `/`.
    if parent.parent().is_none() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut result = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if PROTECTED_PARENT_NAMES.contains(&name) {
            continue;
        }
        if !name.starts_with("zapret-backup-") || name.len() <= "zapret-backup-".len() {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if !min_age.is_zero() {
            let old_enough = meta
                .modified()
                .ok()
                .and_then(|mtime| mtime.elapsed().ok())
                .is_some_and(|age| age >= min_age);
            if !old_enough {
                continue;
            }
        }
        let bytes = dir_size_unique(&path, None, None);
        result.push((path, bytes));
    }
    result
}

fn stale_rollback_temp_entries(install_root: &Path) -> Vec<(PathBuf, bool, bool, u64)> {
    let mut result = Vec::new();
    for name in [".rollback-prev.tmp", ".rollback-prev.old"] {
        let path = install_root.join(name);
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            result.push((path, false, true, 0));
        } else if meta.is_dir() {
            let bytes = dir_size_unique(&path, None, None);
            result.push((path, true, false, bytes));
        } else if meta.is_file() {
            result.push((path, false, false, meta.len()));
        }
    }
    result
}

fn clean_backups_at(
    data_dir: &Path,
    install_root: Option<&Path>,
    active_dns_id: Option<&str>,
    zapret_min_age: Duration,
    clean_stale_rollback_temps: bool,
) -> u64 {
    let mut freed = 0_u64;

    let (_, orphaned_dns) = dns_blocklist_files(data_dir, active_dns_id);
    for (path, len) in orphaned_dns {
        if let Ok(meta) = fs::symlink_metadata(&path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && fs::remove_file(&path).is_ok()
        {
            freed = freed.saturating_add(len);
        }
    }

    if let Some(root) = install_root {
        for (path, bytes) in stale_zapret_backup_entries(root, zapret_min_age) {
            if let Ok(meta) = fs::symlink_metadata(&path)
                && !meta.file_type().is_symlink()
                && meta.is_dir()
                && fs::remove_dir_all(&path).is_ok()
            {
                freed = freed.saturating_add(bytes);
            }
        }

        if clean_stale_rollback_temps {
            for (path, is_dir, is_symlink, bytes) in stale_rollback_temp_entries(root) {
                let removed = if is_dir && !is_symlink {
                    fs::remove_dir_all(&path).is_ok()
                } else {
                    fs::remove_file(&path).is_ok()
                };
                if removed {
                    freed = freed.saturating_add(bytes);
                }
            }
        }
    }

    freed
}

fn compute_other_bytes(
    install_used_bytes: u64,
    breakdown: &StorageBreakdown,
    tmp_same_dev: bool,
) -> u64 {
    let mut resident = breakdown
        .binary_bytes
        .saturating_add(breakdown.rollback_bytes)
        .saturating_add(breakdown.geoip_bytes)
        .saturating_add(breakdown.dns_blocklist_bytes)
        .saturating_add(breakdown.revisions_bytes)
        .saturating_add(breakdown.xray_core_bytes)
        .saturating_add(breakdown.logs_bytes)
        .saturating_add(breakdown.backups_bytes);
    if tmp_same_dev {
        resident = resident.saturating_add(breakdown.temp_bytes);
    }
    install_used_bytes.saturating_sub(resident)
}

fn managed_xray_archive_bytes(data_dir: &Path) -> u64 {
    fs::symlink_metadata(data_dir.join(crate::core_store::STORE_NAME))
        .ok()
        .filter(|m| !m.file_type().is_symlink() && m.is_file())
        .map_or(0, |m| m.len())
}

fn discard_managed_xray_file(data_dir: &Path) -> u64 {
    let path = data_dir.join(crate::core_store::STORE_NAME);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return 0;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return 0;
    }
    let len = meta.len();
    if fs::remove_file(&path).is_ok() {
        len
    } else {
        0
    }
}

fn xray_core_bytes(data_dir: &Path) -> u64 {
    let mut total = managed_xray_archive_bytes(data_dir);
    if let Ok(entries) = fs::read_dir(data_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && name.starts_with(".xray-pending-")
                && let Ok(meta) = fs::symlink_metadata(&path)
                && meta.is_file()
            {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

fn orphaned_temp_entries(
    tmp_dir: &Path,
    core_runtime_dir: &Path,
    live_dir: &Path,
    lock_dir: &Path,
    stage_dir: &Path,
    min_age: Duration,
) -> Vec<(PathBuf, bool, u64)> {
    let Ok(entries) = fs::read_dir(tmp_dir) else {
        return Vec::new();
    };
    let canonical_or = |p: &Path| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let protected = [
        canonical_or(core_runtime_dir),
        canonical_or(live_dir),
        canonical_or(lock_dir),
        canonical_or(stage_dir),
    ];
    let mut result = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("routehub-") {
            continue;
        }
        if name == "routehub-live"
            || name == "routehub-update.lock"
            || name == "routehub-update-stage"
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let canon = canonical_or(&path);
        if protected.iter().any(|p| p == &canon || p == &path) {
            continue;
        }
        let old_enough = meta
            .modified()
            .ok()
            .and_then(|mtime| mtime.elapsed().ok())
            .is_some_and(|age| age >= min_age);
        if !old_enough {
            continue;
        }
        let is_dir = meta.is_dir();
        let bytes = if is_dir {
            dir_size_unique(&path, None, None)
        } else if meta.is_file() {
            meta.len()
        } else {
            continue;
        };
        result.push((path, is_dir, bytes));
    }
    result
}

fn clean_orphaned_temp(core_runtime_dir: &Path) -> u64 {
    let tmp_dir = std::env::temp_dir();
    let live_dir = std::env::var_os("ROUTEHUB_LIVE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/routehub-live"));
    let lock_dir = crate::updater::lock_root_dir();
    let stage_dir = crate::updater::stage_root_dir();
    clean_orphaned_temp_in(
        &tmp_dir,
        core_runtime_dir,
        &live_dir,
        &lock_dir,
        &stage_dir,
        TEMP_ORPHAN_AGE,
    )
}

fn clean_orphaned_temp_in(
    tmp_dir: &Path,
    core_runtime_dir: &Path,
    live_dir: &Path,
    lock_dir: &Path,
    stage_dir: &Path,
    min_age: Duration,
) -> u64 {
    let mut freed = 0_u64;
    for (path, is_dir, bytes) in orphaned_temp_entries(
        tmp_dir,
        core_runtime_dir,
        live_dir,
        lock_dir,
        stage_dir,
        min_age,
    ) {
        let removed = if is_dir {
            fs::remove_dir_all(&path).is_ok()
        } else {
            fs::remove_file(&path).is_ok()
        };
        if removed {
            freed = freed.saturating_add(bytes);
        }
    }
    freed
}

fn remove_rollback_paths(install_root: &Path) -> anyhow::Result<()> {
    for name in [".rollback-prev", ".rollback-prev.tmp", ".rollback-prev.old"] {
        let path = install_root.join(name);
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                fs::remove_dir_all(&path)?;
            } else {
                fs::remove_file(&path)?;
            }
        }
    }
    Ok(())
}

fn discard_rollback_files(data_dir: &Path) -> anyhow::Result<u64> {
    let Some(install_root) = crate::updater::detect_install_root_path(data_dir) else {
        crate::updater::sync_state_after_rollback_discard(data_dir)?;
        return Ok(0);
    };
    let live_bin = install_root.join("sbin/routehub");
    let reclaimable = reclaimable_rollback_bytes(&install_root, &live_bin);
    remove_rollback_paths(&install_root)?;
    crate::updater::sync_state_after_rollback_discard(data_dir)?;
    Ok(reclaimable)
}

fn inspect_storage(app: &App) -> StorageReport {
    let install_root = crate::updater::detect_install_root_path(&app.data_dir);
    let active_dns = app.active_dns_blocklist_id();
    let rollback_available = crate::updater::rollback_available(&app.data_dir);
    let update_busy = app.updater.is_busy() || app.cores.is_busy();
    let auto_cleanup = app.storage.snapshot();
    let xray_meta = app.xray_core_meta();
    inspect_storage_with(
        &app.data_dir,
        install_root.as_deref(),
        app.log.as_deref(),
        &app.core_runtime_dir,
        active_dns.as_deref(),
        rollback_available,
        update_busy,
        auto_cleanup,
        Some(&xray_meta),
    )
}

#[allow(clippy::too_many_arguments)]
fn inspect_storage_with(
    data_dir: &Path,
    install_root: Option<&Path>,
    app_log: Option<&Log>,
    core_runtime_dir: &Path,
    active_dns_id: Option<&str>,
    rollback_available: bool,
    update_busy: bool,
    auto_cleanup: StorageAutoCleanup,
    xray_meta: Option<&crate::core_store::XrayCoreMeta>,
) -> StorageReport {
    let install_mount_path = install_root
        .map(Path::to_path_buf)
        .unwrap_or_else(|| data_dir.to_path_buf());
    let tmp_path = std::env::temp_dir();

    let mut mounts = Vec::new();
    let mut seen_devs: HashSet<u64> = HashSet::new();
    let mut install_used_bytes = 0_u64;
    if let Some(cap) = disk(&install_mount_path) {
        if let Ok(meta) = fs::metadata(&install_mount_path) {
            seen_devs.insert(meta.dev());
        }
        install_used_bytes = cap.used;
        mounts.push(StorageMount {
            id: "install",
            label: "Хранилище RouteHub",
            path: install_mount_path.display().to_string(),
            total_bytes: cap.total,
            available_bytes: cap.available,
            used_bytes: cap.used,
        });
    }
    let tmp_same_dev = fs::metadata(&tmp_path)
        .ok()
        .is_some_and(|meta| seen_devs.contains(&meta.dev()));
    if !tmp_same_dev && let Some(cap) = disk(&tmp_path) {
        mounts.push(StorageMount {
            id: "tmp",
            label: "Временная память (/tmp)",
            path: tmp_path.display().to_string(),
            total_bytes: cap.total,
            available_bytes: cap.available,
            used_bytes: cap.used,
        });
    }

    let binary_path = install_root
        .map(|root| root.join("sbin/routehub"))
        .filter(|p| p.is_file())
        .or_else(|| std::env::current_exe().ok());
    let binary_bytes = binary_path
        .as_deref()
        .and_then(|p| fs::symlink_metadata(p).ok())
        .filter(|m| m.is_file())
        .map_or(0, |m| m.len());

    let rollback_bytes = install_root
        .map(|root| {
            let backup_dir = root.join(".rollback-prev");
            dir_size_unique(&backup_dir, None, None)
        })
        .unwrap_or(0);
    let rollback_reclaimable = if rollback_available {
        install_root
            .map(|root| reclaimable_rollback_bytes(root, &root.join("sbin/routehub")))
            .unwrap_or(0)
    } else {
        0
    };

    let geoip_bytes = dir_size_unique(&data_dir.join("geoip"), None, None);
    let (dns_blocklist_bytes, orphaned_dns) = dns_blocklist_files(data_dir, active_dns_id);
    let orphaned_dns_bytes: u64 = orphaned_dns.iter().map(|(_, len)| *len).sum();

    let all_zapret_backups_bytes: u64 = install_root
        .map(|root| {
            stale_zapret_backup_entries(root, Duration::ZERO)
                .into_iter()
                .map(|(_, bytes)| bytes)
                .sum()
        })
        .unwrap_or(0);
    let reclaimable_zapret_backups_bytes: u64 = install_root
        .map(|root| {
            stale_zapret_backup_entries(root, ZAPRET_BACKUP_MANUAL_AGE)
                .into_iter()
                .map(|(_, bytes)| bytes)
                .sum()
        })
        .unwrap_or(0);
    let stale_rollback_temps_bytes: u64 = install_root
        .map(|root| {
            stale_rollback_temp_entries(root)
                .into_iter()
                .map(|(_, _, _, bytes)| bytes)
                .sum()
        })
        .unwrap_or(0);
    let backups_bytes = all_zapret_backups_bytes
        .saturating_add(stale_rollback_temps_bytes)
        .saturating_add(orphaned_dns_bytes);
    let backups_reclaimable = reclaimable_zapret_backups_bytes
        .saturating_add(if update_busy {
            0
        } else {
            stale_rollback_temps_bytes
        })
        .saturating_add(orphaned_dns_bytes);

    let revisions_dir = data_dir.join("revisions");
    let revisions_bytes = dir_size_unique(&revisions_dir, None, None);
    let revisions_reclaimable =
        crate::transaction::prunable_bytes(&revisions_dir, KEEP_REVISIONS_ON_CLEANUP);
    let managed_archive_bytes = managed_xray_archive_bytes(data_dir);
    let xray_core_bytes = xray_core_bytes(data_dir);
    let (xray_core, xray_core_reclaimable) = match xray_meta {
        Some(meta) => {
            let managed_redundant = managed_archive_bytes > 0 && !meta.managed_active;
            let reclaimable = if managed_redundant {
                managed_archive_bytes
            } else {
                0
            };
            (
                Some(XrayStorageInfo {
                    system_version: meta.system_version.clone(),
                    managed_version: meta.managed_version.clone(),
                    managed_active: meta.managed_active,
                    managed_archive_bytes,
                    managed_tmp_bytes: meta.managed_tmp_bytes,
                    managed_redundant,
                }),
                reclaimable,
            )
        }
        None => (None, 0),
    };

    let app_log_bytes = app_log.map_or(0, Log::total_bytes);
    let app_log_rotated = app_log.map_or(0, Log::rotated_bytes);
    let helper_log_bytes = helper_logs_total_bytes(data_dir);
    let helper_log_rotated: u64 = rotated_helper_log_files(data_dir)
        .into_iter()
        .map(|(_, len)| len)
        .sum();
    let logs_bytes = app_log_bytes.saturating_add(helper_log_bytes);
    let logs_reclaimable = app_log_rotated.saturating_add(helper_log_rotated);

    let live_dir = std::env::var_os("ROUTEHUB_LIVE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/routehub-live"));
    let lock_dir = crate::updater::lock_root_dir();
    let stage_dir = crate::updater::stage_root_dir();
    let temp_bytes: u64 = orphaned_temp_entries(
        &tmp_path,
        core_runtime_dir,
        &live_dir,
        &lock_dir,
        &stage_dir,
        TEMP_ORPHAN_AGE,
    )
    .into_iter()
    .map(|(_, _, bytes)| bytes)
    .sum();

    let reclaimable_by_category = StorageReclaimableBreakdown {
        revisions_bytes: revisions_reclaimable,
        logs_bytes: logs_reclaimable,
        temp_bytes,
        backups_bytes: backups_reclaimable,
        xray_core_bytes: xray_core_reclaimable,
        rollback_bytes: rollback_reclaimable,
    };
    let safe_reclaimable_bytes = reclaimable_by_category.safe_total();
    let reclaimable_bytes = reclaimable_by_category.total();

    let mut breakdown = StorageBreakdown {
        binary_bytes,
        rollback_bytes,
        geoip_bytes,
        dns_blocklist_bytes,
        revisions_bytes,
        xray_core_bytes,
        logs_bytes,
        temp_bytes,
        backups_bytes,
        other_bytes: 0,
    };
    breakdown.other_bytes = compute_other_bytes(install_used_bytes, &breakdown, tmp_same_dev);

    StorageReport {
        mounts,
        breakdown,
        rollback_available,
        reclaimable_bytes,
        safe_reclaimable_bytes,
        reclaimable_by_category,
        auto_cleanup,
        update_busy,
        xray_core,
    }
}

pub(crate) const LOG_TAIL_MAX_BYTES: u64 = 256 << 10;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PanelLogsResponse {
    pub source: &'static str,
    pub path: String,
    pub total_bytes: u64,
    pub truncated: bool,
    pub lines: Vec<String>,
}

pub(crate) fn redact_log_line(line: &str) -> String {
    let step1 = redact_url_userinfo(line);
    redact_auth_headers(&step1)
}

fn redact_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find("://") {
        let after_scheme = idx + 3;
        out.push_str(&rest[..after_scheme]);
        rest = &rest[after_scheme..];
        let auth_end = rest
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '/' | '?' | '#' | '"' | '\'' | ',' | ')' | ']' | '>' | ';'
                    )
            })
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("***");
            out.push_str(&authority[at_pos..]);
        } else {
            out.push_str(authority);
        }
        rest = &rest[auth_end..];
    }
    out.push_str(rest);
    out
}

fn is_header_boundary(bytes: &[u8], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = bytes[idx - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'-' || prev == b'_')
}

fn is_value_delim(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b',' | b';' | b')' | b']' | b'}' | b'"' | b'\'')
}

fn redact_auth_headers(input: &str) -> String {
    // (header_name, two_part_scheme, consume_semicolon_list)
    const HEADERS: &[(&str, bool, bool)] = &[
        ("proxy-authorization", true, false),
        ("authorization", true, false),
        ("x-routehub-key", false, false),
        ("set-cookie", false, true),
        ("cookie", false, true),
    ];
    let lower = input.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0;

    while pos < input.len() {
        let mut best: Option<(usize, usize, bool, bool)> = None;
        for &(name, two_part, cookie_list) in HEADERS {
            let mut search_from = pos;
            while let Some(rel) = lower[search_from..].find(name) {
                let start = search_from + rel;
                if is_header_boundary(lower_bytes, start) {
                    let mut end = start + name.len();
                    if end < lower_bytes.len() && matches!(lower_bytes[end], b'"' | b'\'') {
                        end += 1;
                    }
                    if end < lower_bytes.len() && lower_bytes[end] == b':' {
                        end += 1;
                        if best.is_none_or(|(best_start, _, _, _)| start < best_start) {
                            best = Some((start, end, two_part, cookie_list));
                        }
                        break;
                    }
                }
                search_from = start + 1;
            }
        }
        let Some((_match_start, match_end, two_part, cookie_list)) = best else {
            out.push_str(&input[pos..]);
            break;
        };
        out.push_str(&input[pos..match_end]);
        let mut cursor = match_end;
        while cursor < lower_bytes.len() && matches!(lower_bytes[cursor], b' ' | b'\t') {
            out.push(input.as_bytes()[cursor] as char);
            cursor += 1;
        }
        if cursor >= lower_bytes.len() {
            break;
        }
        if matches!(lower_bytes[cursor], b'"' | b'\'') {
            let quote = lower_bytes[cursor];
            out.push(quote as char);
            cursor += 1;
            while cursor < lower_bytes.len() && lower_bytes[cursor] != quote {
                cursor += 1;
            }
            out.push_str("[REDACTED]");
            if cursor < lower_bytes.len() && lower_bytes[cursor] == quote {
                out.push(quote as char);
                cursor += 1;
            }
            pos = cursor;
            continue;
        }
        if cookie_list {
            // Consume full Cookie / Set-Cookie header value (including all ';'-separated pairs)
            while cursor < lower_bytes.len()
                && !matches!(
                    lower_bytes[cursor],
                    b'\r' | b'\n' | b')' | b']' | b'}' | b'"' | b'\''
                )
            {
                cursor += 1;
            }
            out.push_str("[REDACTED]");
            pos = cursor;
            continue;
        }
        let token_start = cursor;
        while cursor < lower_bytes.len() && !is_value_delim(lower_bytes[cursor]) {
            cursor += 1;
        }
        let first_token = &lower[token_start..cursor];
        if two_part
            && matches!(first_token, "bearer" | "basic" | "digest" | "token")
            && cursor < lower_bytes.len()
            && matches!(lower_bytes[cursor], b' ' | b'\t')
        {
            let ws_start = cursor;
            while cursor < lower_bytes.len() && matches!(lower_bytes[cursor], b' ' | b'\t') {
                cursor += 1;
            }
            if cursor < lower_bytes.len() && !is_value_delim(lower_bytes[cursor]) {
                while cursor < lower_bytes.len() && !is_value_delim(lower_bytes[cursor]) {
                    cursor += 1;
                }
            } else {
                cursor = ws_start;
            }
        }
        out.push_str("[REDACTED]");
        pos = cursor;
    }
    out
}

pub(crate) fn read_log_tail(
    source: &'static str,
    path: Option<&Path>,
    max_lines: usize,
    filter_q: Option<&str>,
) -> PanelLogsResponse {
    let max_lines = max_lines.clamp(1, 500);
    let Some(path) = path else {
        return PanelLogsResponse {
            source,
            path: String::new(),
            total_bytes: 0,
            truncated: false,
            lines: Vec::new(),
        };
    };
    let path_str = path.display().to_string();
    let Ok(mut file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return PanelLogsResponse {
            source,
            path: path_str,
            total_bytes: 0,
            truncated: false,
            lines: Vec::new(),
        };
    };
    let Ok(meta) = file.metadata() else {
        return PanelLogsResponse {
            source,
            path: path_str,
            total_bytes: 0,
            truncated: false,
            lines: Vec::new(),
        };
    };
    if !meta.is_file() {
        return PanelLogsResponse {
            source,
            path: path_str,
            total_bytes: 0,
            truncated: false,
            lines: Vec::new(),
        };
    }
    let total_bytes = meta.len();
    let mut truncated = total_bytes > LOG_TAIL_MAX_BYTES;
    if truncated
        && file
            .seek(SeekFrom::Start(total_bytes - LOG_TAIL_MAX_BYTES))
            .is_err()
    {
        return PanelLogsResponse {
            source,
            path: path_str,
            total_bytes,
            truncated: false,
            lines: Vec::new(),
        };
    }
    let mut buf = Vec::with_capacity(total_bytes.min(LOG_TAIL_MAX_BYTES) as usize);
    if file.take(LOG_TAIL_MAX_BYTES).read_to_end(&mut buf).is_err() {
        return PanelLogsResponse {
            source,
            path: path_str,
            total_bytes,
            truncated: false,
            lines: Vec::new(),
        };
    }
    let text = String::from_utf8_lossy(&buf);
    let body = if truncated {
        match text.find('\n') {
            Some(idx) => &text[idx + 1..],
            None => text.as_ref(),
        }
    } else {
        text.as_ref()
    };
    let q_lower = filter_q
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);
    let mut matched: Vec<String> = body
        .lines()
        .map(redact_log_line)
        .filter(|line| {
            q_lower
                .as_deref()
                .is_none_or(|needle| line.to_lowercase().contains(needle))
        })
        .collect();
    if matched.len() > max_lines {
        truncated = true;
        let drain_count = matched.len() - max_lines;
        matched.drain(..drain_count);
    }
    PanelLogsResponse {
        source,
        path: path_str,
        total_bytes,
        truncated,
        lines: matched,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn available_probe_concurrency_uses_72_mib_threshold() {
        assert_eq!(
            probe_concurrency_from_meminfo("MemAvailable:   73727 kB\n"),
            2
        );
        assert_eq!(
            probe_concurrency_from_meminfo("MemAvailable:   73728 kB\n"),
            4
        );
        assert_eq!(
            probe_concurrency_from_meminfo("MemAvailable:  131072 kB\n"),
            4
        );
        assert_eq!(
            probe_concurrency_from_meminfo("MemTotal:      262144 kB\n"),
            2
        );
        assert_eq!(probe_concurrency_from_meminfo(""), 2);
    }

    #[test]
    fn storage_cleanup_whitelists_temp_logs_and_reclaimable_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let install_root = dir.path().join("opt");
        let data_dir = install_root.join("etc/routehub");
        fs::create_dir_all(install_root.join("sbin")).unwrap();
        fs::create_dir_all(install_root.join(".rollback-prev/sbin")).unwrap();
        fs::create_dir_all(&data_dir).unwrap();

        let live = install_root.join("sbin/routehub");
        let backup = install_root.join(".rollback-prev/sbin/routehub");
        fs::write(&live, vec![1u8; 4096]).unwrap();
        // Same inode hard-link -> 0 reclaimable bytes until replaced
        fs::hard_link(&live, &backup).unwrap();
        assert_eq!(reclaimable_rollback_bytes(&install_root, &live), 0);
        // Distinct inode -> full backup size reclaimable
        fs::remove_file(&backup).unwrap();
        fs::write(&backup, vec![2u8; 3072]).unwrap();
        assert_eq!(reclaimable_rollback_bytes(&install_root, &live), 3072);

        // Rotated logs cleanup preserves active log files
        let active_log = data_dir.join("routehub.log");
        let rot1 = data_dir.join("routehub.log.1");
        let rot2 = data_dir.join("routehub.log.2");
        fs::write(&active_log, b"active-log").unwrap();
        fs::write(&rot1, b"rotated-1").unwrap();
        fs::write(&rot2, b"rotated-22").unwrap();
        let logger = Log::new(active_log.clone());
        let freed_app = logger.clean_rotated();
        assert_eq!(freed_app, (b"rotated-1".len() + b"rotated-22".len()) as u64);
        assert!(active_log.exists());
        assert!(!rot1.exists() && !rot2.exists());

        let helper_active = data_dir.join("update-helper.log");
        let helper_rot = data_dir.join("update-helper.log.1");
        fs::write(&helper_active, b"helper-active").unwrap();
        fs::write(&helper_rot, b"helper-old").unwrap();
        assert_eq!(
            clean_rotated_helper_logs(&data_dir),
            b"helper-old".len() as u64
        );
        assert!(helper_active.exists());
        assert!(!helper_rot.exists());

        // Temp cleanup strictly whitelists orphaned routehub-* older than min_age
        let tmp = dir.path().join("tmp");
        let runtime_dir = tmp.join("routehub-rust-active");
        let live_dir = tmp.join("routehub-live");
        let lock_dir = tmp.join("routehub-update.lock");
        let stage_dir = tmp.join("routehub-update-stage");
        let orphan_dir = tmp.join("routehub-rust-orphan");
        let orphan_file = tmp.join("routehub-preflight-old");
        let unrelated = tmp.join("other-app-file");
        for d in [&runtime_dir, &live_dir, &lock_dir, &stage_dir, &orphan_dir] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(orphan_dir.join("x"), vec![0u8; 500]).unwrap();
        fs::write(&orphan_file, vec![0u8; 250]).unwrap();
        fs::write(&unrelated, vec![0u8; 100]).unwrap();

        // With 10m min_age, fresh files are NOT deleted.
        assert_eq!(
            clean_orphaned_temp_in(
                &tmp,
                &runtime_dir,
                &live_dir,
                &lock_dir,
                &stage_dir,
                Duration::from_secs(600),
            ),
            0
        );
        assert!(orphan_dir.exists() && orphan_file.exists());

        // With 0s min_age, ONLY orphan_dir and orphan_file are removed.
        let freed_tmp = clean_orphaned_temp_in(
            &tmp,
            &runtime_dir,
            &live_dir,
            &lock_dir,
            &stage_dir,
            Duration::ZERO,
        );
        assert_eq!(freed_tmp, 750);
        assert!(!orphan_dir.exists() && !orphan_file.exists());
        assert!(runtime_dir.exists());
        assert!(live_dir.exists());
        assert!(lock_dir.exists());
        assert!(stage_dir.exists());
        assert!(unrelated.exists());
    }

    #[test]
    fn discard_rollback_does_not_follow_symlink_and_safe_reclaimable_excludes_rollback() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let install_root = dir.path().join("opt");
        let target_dir = dir.path().join("do-not-delete");
        fs::create_dir_all(&install_root).unwrap();
        fs::create_dir_all(&target_dir).unwrap();
        let sentinel = target_dir.join("keep.txt");
        fs::write(&sentinel, b"precious").unwrap();

        let sym_backup = install_root.join(".rollback-prev");
        symlink(&target_dir, &sym_backup).unwrap();

        remove_rollback_paths(&install_root).unwrap();
        assert!(!sym_backup.exists());
        assert!(sentinel.exists(), "symlink target must never be deleted");

        // Verify StorageReport JSON includes camelCase safeReclaimableBytes distinct from reclaimableBytes.
        let report = StorageReport {
            mounts: Vec::new(),
            breakdown: StorageBreakdown {
                rollback_bytes: 1000,
                logs_bytes: 200,
                ..Default::default()
            },
            rollback_available: true,
            reclaimable_bytes: 1200,
            safe_reclaimable_bytes: 200,
            reclaimable_by_category: StorageReclaimableBreakdown {
                logs_bytes: 200,
                rollback_bytes: 1000,
                ..Default::default()
            },
            auto_cleanup: StorageAutoCleanup::default(),
            update_busy: false,
            xray_core: None,
        };
        let v = serde_json::to_value(&report).unwrap();
        assert_eq!(v["reclaimableBytes"], 1200);
        assert_eq!(v["safeReclaimableBytes"], 200);
        assert_eq!(v["reclaimableByCategory"]["logsBytes"], 200);
        assert_eq!(v["reclaimableByCategory"]["rollbackBytes"], 1000);
        assert_eq!(v["autoCleanup"]["enabled"], true);
        assert_eq!(v["autoCleanup"]["intervalHours"], 6);
        assert!(v["autoCleanup"].get("lastRunAt").is_none());
        assert!(v["autoCleanup"].get("nextRunAt").is_none());
        assert!(v["autoCleanup"].get("lastError").is_none());
    }

    fn set_mtime_secs_ago(path: &Path, secs_ago: u64) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let target = now.saturating_sub(secs_ago) as libc::time_t;
        let times = [
            libc::timespec {
                tv_sec: target,
                tv_nsec: 0,
            },
            libc::timespec {
                tv_sec: target,
                tv_nsec: 0,
            },
        ];
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: c_path is NUL-terminated and times points to a valid 2-element timespec array.
        let rc = unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                c_path.as_ptr(),
                times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        assert_eq!(rc, 0, "utimensat failed for {}", path.display());
    }

    #[test]
    fn breakdown_other_bytes_respects_tmp_device_and_reclaimable_sum_invariants() {
        let bd = StorageBreakdown {
            binary_bytes: 1000,
            rollback_bytes: 500,
            geoip_bytes: 400,
            dns_blocklist_bytes: 300,
            revisions_bytes: 200,
            xray_core_bytes: 150,
            logs_bytes: 100,
            temp_bytes: 75,
            backups_bytes: 50,
            other_bytes: 0,
        };
        // Different st_dev for /tmp -> temp_bytes excluded from install resident sum (2700)
        assert_eq!(compute_other_bytes(5000, &bd, false), 2300);
        // Same st_dev for /tmp -> temp_bytes included (2775)
        assert_eq!(compute_other_bytes(5000, &bd, true), 2225);
        // Saturating subtraction never underflows
        assert_eq!(compute_other_bytes(100, &bd, true), 0);

        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("storage/routehub");
        let install_root = parent.join("opt");
        let data_dir = install_root.join("etc/routehub");
        let revisions_dir = data_dir.join("revisions");
        fs::create_dir_all(install_root.join("sbin")).unwrap();
        fs::create_dir_all(install_root.join(".rollback-prev/sbin")).unwrap();
        fs::create_dir_all(install_root.join(".rollback-prev.tmp")).unwrap();
        fs::create_dir_all(&revisions_dir).unwrap();

        let live = install_root.join("sbin/routehub");
        let rb = install_root.join(".rollback-prev/sbin/routehub");
        fs::write(&live, vec![1u8; 4000]).unwrap();
        fs::write(&rb, vec![2u8; 3000]).unwrap();
        fs::write(install_root.join(".rollback-prev.tmp/part"), vec![3u8; 250]).unwrap();

        // Active vs orphaned DNS blocklist files
        fs::write(data_dir.join("dns-hagezi-pro.txt"), vec![4u8; 600]).unwrap();
        fs::write(data_dir.join("dns-hagezi-pro.meta.json"), vec![4u8; 40]).unwrap();
        fs::write(data_dir.join("dns-hagezi-normal.txt"), vec![5u8; 700]).unwrap();
        fs::write(data_dir.join("dns-hagezi-normal.meta.json"), vec![5u8; 50]).unwrap();

        // Stale (>24h) and recent (<24h) zapret-backup-* dirs under install_root.parent()
        let old_zapret = parent.join("zapret-backup-20260101");
        let recent_zapret = parent.join("zapret-backup-20261223");
        fs::create_dir_all(&old_zapret).unwrap();
        fs::create_dir_all(&recent_zapret).unwrap();
        fs::write(old_zapret.join("bin"), vec![6u8; 900]).unwrap();
        fs::write(recent_zapret.join("bin"), vec![7u8; 800]).unwrap();
        set_mtime_secs_ago(&old_zapret, 25 * 3600);

        // Rotated logs
        let log_path = data_dir.join("routehub.log");
        fs::write(&log_path, vec![8u8; 100]).unwrap();
        fs::write(data_dir.join("routehub.log.1"), vec![8u8; 120]).unwrap();
        fs::write(data_dir.join("update-helper.log"), vec![8u8; 60]).unwrap();
        fs::write(data_dir.join("update-helper.log.1"), vec![8u8; 80]).unwrap();
        let logger = Log::new(log_path);

        // Revisions: 5 files (mode 0600) -> 2 oldest are prunable beyond KEEP_REVISIONS_ON_CLEANUP (3)
        for i in 0..5_u64 {
            let rev = revisions_dir.join(format!("{i:032x}.json"));
            fs::write(&rev, vec![9u8; 100]).unwrap();
            fs::set_permissions(&rev, fs::Permissions::from_mode(0o600)).unwrap();
            set_mtime_secs_ago(&rev, (10 - i) * 60);
        }

        let runtime_dir = dir.path().join("rt");
        fs::create_dir_all(&runtime_dir).unwrap();

        let report_idle = inspect_storage_with(
            &data_dir,
            Some(&install_root),
            Some(&logger),
            &runtime_dir,
            Some("pro"),
            true,
            false,
            StorageAutoCleanup::default(),
            None,
        );
        // Active DNS list is separate from orphaned DNS list (zero double-counting)
        assert_eq!(report_idle.breakdown.dns_blocklist_bytes, 640);
        // backupsBytes includes all zapret-backup-* (900 + 800) + .rollback-prev.tmp (250) + orphaned dns (750)
        assert_eq!(report_idle.breakdown.backups_bytes, 900 + 800 + 250 + 750);
        assert_eq!(report_idle.reclaimable_by_category.revisions_bytes, 200);
        assert_eq!(report_idle.reclaimable_by_category.logs_bytes, 200);
        // reclaimable backups excludes recent (<24h) zapret-backup-* (800)
        assert_eq!(
            report_idle.reclaimable_by_category.backups_bytes,
            900 + 250 + 750
        );
        assert_eq!(report_idle.reclaimable_by_category.rollback_bytes, 3000);
        // Exact sum invariants
        let cat = &report_idle.reclaimable_by_category;
        assert_eq!(
            report_idle.safe_reclaimable_bytes,
            cat.revisions_bytes + cat.logs_bytes + cat.temp_bytes + cat.backups_bytes
        );
        assert_eq!(
            report_idle.reclaimable_bytes,
            report_idle.safe_reclaimable_bytes + cat.rollback_bytes
        );

        // When update_busy == true, stale .rollback-prev.tmp is NOT counted as reclaimable
        let report_busy = inspect_storage_with(
            &data_dir,
            Some(&install_root),
            Some(&logger),
            &runtime_dir,
            Some("pro"),
            true,
            true,
            StorageAutoCleanup::default(),
            None,
        );
        assert_eq!(report_busy.reclaimable_by_category.backups_bytes, 900 + 750);
        assert_eq!(
            report_busy.safe_reclaimable_bytes,
            report_busy.reclaimable_by_category.safe_total()
        );
        assert_eq!(
            report_busy.reclaimable_bytes,
            report_busy.reclaimable_by_category.total()
        );
    }

    #[test]
    fn clean_backups_removes_orphans_and_stale_dirs_while_preserving_active_and_protected() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("storage/routehub");
        let install_root = parent.join("opt");
        let data_dir = install_root.join("etc/routehub");
        let precious_dir = dir.path().join("precious");
        fs::create_dir_all(install_root.join("sbin")).unwrap();
        fs::create_dir_all(install_root.join(".rollback-prev/sbin")).unwrap();
        fs::create_dir_all(install_root.join(".rollback-prev.tmp")).unwrap();
        fs::create_dir_all(install_root.join(".rollback-prev.old")).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&precious_dir).unwrap();
        let precious_file = precious_dir.join("keep.txt");
        fs::write(&precious_file, b"keep").unwrap();

        // Protected parent entries that must NEVER be touched
        for protected in [
            "service.sh",
            "panel.key",
            "allow-lan",
            "native-routing.sh",
            "opkg.conf",
        ] {
            fs::write(parent.join(protected), b"protected").unwrap();
        }

        // Active rollback must NEVER be touched by clean_backups
        let active_rb = install_root.join(".rollback-prev/sbin/routehub");
        fs::write(&active_rb, vec![1u8; 2048]).unwrap();
        fs::write(install_root.join(".rollback-prev.tmp/a"), vec![2u8; 300]).unwrap();
        fs::write(install_root.join(".rollback-prev.old/b"), vec![2u8; 400]).unwrap();

        // DNS blocklists: active "pro" + orphaned "normal"
        fs::write(data_dir.join("dns-hagezi-pro.txt"), vec![3u8; 500]).unwrap();
        fs::write(data_dir.join("dns-hagezi-pro.meta.json"), vec![3u8; 50]).unwrap();
        fs::write(data_dir.join("dns-hagezi-normal.txt"), vec![4u8; 600]).unwrap();
        fs::write(data_dir.join("dns-hagezi-normal.meta.json"), vec![4u8; 60]).unwrap();

        // zapret-backup-* dirs: >24h, 15m, fresh, and symlink
        let old_zapret = parent.join("zapret-backup-old");
        let mid_zapret = parent.join("zapret-backup-mid");
        let fresh_zapret = parent.join("zapret-backup-fresh");
        let sym_zapret = parent.join("zapret-backup-sym");
        for d in [&old_zapret, &mid_zapret, &fresh_zapret] {
            fs::create_dir_all(d).unwrap();
            fs::write(d.join("data"), vec![5u8; 1000]).unwrap();
        }
        set_mtime_secs_ago(&old_zapret, 25 * 3600);
        set_mtime_secs_ago(&mid_zapret, 15 * 60);
        symlink(&precious_dir, &sym_zapret).unwrap();

        // Auto-cleanup pass (24h threshold) while updater busy (clean_stale_rollback_temps = false)
        let freed_auto_busy = clean_backups_at(
            &data_dir,
            Some(&install_root),
            Some("pro"),
            ZAPRET_BACKUP_AUTO_AGE,
            false,
        );
        assert_eq!(freed_auto_busy, 660 + 1000);
        assert!(!data_dir.join("dns-hagezi-normal.txt").exists());
        assert!(!data_dir.join("dns-hagezi-normal.meta.json").exists());
        assert!(data_dir.join("dns-hagezi-pro.txt").exists());
        assert!(data_dir.join("dns-hagezi-pro.meta.json").exists());
        assert!(!old_zapret.exists());
        assert!(mid_zapret.exists());
        assert!(fresh_zapret.exists());
        assert!(install_root.join(".rollback-prev.tmp").exists());
        assert!(install_root.join(".rollback-prev.old").exists());
        assert!(active_rb.exists());
        assert!(precious_file.exists());

        // Manual pass (10m threshold) while updater idle (clean_stale_rollback_temps = true)
        let freed_manual = clean_backups_at(
            &data_dir,
            Some(&install_root),
            Some("pro"),
            ZAPRET_BACKUP_MANUAL_AGE,
            true,
        );
        assert_eq!(freed_manual, 1000 + 300 + 400);
        assert!(!mid_zapret.exists());
        assert!(fresh_zapret.exists());
        assert!(!install_root.join(".rollback-prev.tmp").exists());
        assert!(!install_root.join(".rollback-prev.old").exists());
        assert!(active_rb.exists(), "live rollback must never be deleted");
        assert!(
            precious_file.exists(),
            "symlink target must never be deleted"
        );
        for protected in [
            "opt",
            "service.sh",
            "panel.key",
            "allow-lan",
            "native-routing.sh",
            "opkg.conf",
        ] {
            assert!(parent.join(protected).exists());
        }
    }

    #[tokio::test]
    async fn put_storage_settings_validates_persists_and_wakes_notify() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let rt_dir = dir.path().join("rt");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&rt_dir).unwrap();

        let key = "test-storage-settings-key".to_owned();
        let app = App::test_storage_app(data_dir.clone(), rt_dir, None, Some(key.clone())).await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let routes = router().with_state(Arc::clone(&app));
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, routes).await;
        });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        // Missing Origin header is rejected with HTTP 403 (CSRF same-origin enforcement)
        let res = client
            .put(format!("{base}/api/system/storage/settings"))
            .header("X-RouteHub-Key", &key)
            .header("Content-Type", "application/json")
            .body(r#"{"enabled":true,"intervalHours":6}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::FORBIDDEN);

        // Reject intervalHours == 0 with HTTP 400
        let res = client
            .put(format!("{base}/api/system/storage/settings"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(r#"{"enabled":true,"intervalHours":0}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::BAD_REQUEST);

        // Reject intervalHours == 169 with HTTP 400
        let res = client
            .put(format!("{base}/api/system/storage/settings"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(r#"{"enabled":true,"intervalHours":169}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::BAD_REQUEST);

        // Reject unknown fields with HTTP 400
        let res = client
            .put(format!("{base}/api/system/storage/settings"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(r#"{"enabled":true,"extra":1}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::BAD_REQUEST);

        // Valid update -> HTTP 200, persists storage-policy.json (0600), and notifies watcher
        let notified = app.storage.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let res = client
            .put(format!("{base}/api/system/storage/settings"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(r#"{"enabled":false,"intervalHours":24}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&res.bytes().await.unwrap()).unwrap();
        assert_eq!(body["autoCleanup"]["enabled"], false);
        assert_eq!(body["autoCleanup"]["intervalHours"], 24);
        assert!(body["autoCleanup"].get("nextRunAt").is_none());

        tokio::time::timeout(Duration::from_secs(1), notified)
            .await
            .expect("PUT settings must wake watch_storage_cleanup via Notify");

        // Verify persisted file permissions & contents
        let policy_path = data_dir.join(POLICY_FILE);
        let meta = fs::symlink_metadata(&policy_path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let reloaded = StorageState::load(&data_dir).snapshot();
        assert!(!reloaded.enabled);
        assert_eq!(reloaded.interval_hours, 24);
        assert!(reloaded.next_run_at.is_none());

        // Re-enable without specifying intervalHours preserves 24 and populates nextRunAt
        let res = client
            .put(format!("{base}/api/system/storage/settings"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(r#"{"enabled":true}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&res.bytes().await.unwrap()).unwrap();
        assert_eq!(body["autoCleanup"]["enabled"], true);
        assert_eq!(body["autoCleanup"]["intervalHours"], 24);
        assert!(body["autoCleanup"]["nextRunAt"].is_string());

        server.abort();
    }

    #[tokio::test]
    async fn post_cleanup_all_safe_cleans_safe_categories_and_returns_report() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let rt_dir = dir.path().join("rt");
        let revisions_dir = data_dir.join("revisions");
        fs::create_dir_all(&revisions_dir).unwrap();
        fs::create_dir_all(&rt_dir).unwrap();

        let log_path = data_dir.join("routehub.log");
        fs::write(&log_path, b"active-log").unwrap();
        fs::write(data_dir.join("routehub.log.1"), vec![1u8; 256]).unwrap();
        fs::write(data_dir.join("update-helper.log"), b"helper-active").unwrap();
        fs::write(data_dir.join("update-helper.log.1"), vec![2u8; 128]).unwrap();
        fs::write(data_dir.join("dns-hagezi-normal.txt"), vec![3u8; 512]).unwrap();
        for i in 0..5_u64 {
            let rev = revisions_dir.join(format!("{i:032x}.json"));
            fs::write(&rev, vec![4u8; 100]).unwrap();
            fs::set_permissions(&rev, fs::Permissions::from_mode(0o600)).unwrap();
            set_mtime_secs_ago(&rev, (10 - i) * 60);
        }

        let logger = Arc::new(Log::new(log_path.clone()));
        let key = "test-all-safe-key".to_owned();
        let app =
            App::test_storage_app(data_dir.clone(), rt_dir, Some(logger), Some(key.clone())).await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let routes = router().with_state(Arc::clone(&app));
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, routes).await;
        });

        let client = reqwest::Client::new();
        let res = client
            .post(format!("{base}/api/system/storage/cleanup"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(r#"{"allSafe":true}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&res.bytes().await.unwrap()).unwrap();
        // 2 pruned revisions (200) + rotated logs (256 + 128) + orphaned dns (512) = 1096
        assert!(body["freedBytes"].as_u64().unwrap() >= 1096);
        assert!(log_path.exists());
        assert!(!data_dir.join("routehub.log.1").exists());
        assert!(data_dir.join("update-helper.log").exists());
        assert!(!data_dir.join("update-helper.log.1").exists());
        assert!(!data_dir.join("dns-hagezi-normal.txt").exists());
        assert_eq!(
            body["storage"]["reclaimableByCategory"]["revisionsBytes"],
            0
        );
        assert_eq!(body["storage"]["reclaimableByCategory"]["logsBytes"], 0);
        assert_eq!(body["storage"]["reclaimableByCategory"]["backupsBytes"], 0);

        server.abort();
    }

    #[tokio::test]
    async fn run_auto_cleanup_skips_when_updater_busy_and_skips_flash_write_on_zero_noop() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let rt_dir = dir.path().join("rt");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&rt_dir).unwrap();

        let orphan_dns = data_dir.join("dns-hagezi-normal.txt");
        fs::write(&orphan_dns, vec![1u8; 400]).unwrap();

        let app = App::test_storage_app(data_dir.clone(), rt_dir, None, None).await;
        let policy_path = data_dir.join(POLICY_FILE);

        // 1. Updater busy (op_lock held) -> skips cleanup AND does not write policy file
        let updater_guard = app.updater.try_lock().unwrap();
        assert_eq!(
            run_auto_cleanup(&app).await,
            AutoCleanupOutcome::SkippedBusy
        );
        assert!(orphan_dns.exists());
        assert!(!policy_path.exists());
        drop(updater_guard);

        // 2. Updater idle -> cleans orphaned dns, updates stats, writes storage-policy.json
        let outcome = run_auto_cleanup(&app).await;
        match outcome {
            AutoCleanupOutcome::Completed {
                freed_bytes,
                persisted,
                error,
            } => {
                assert!(freed_bytes >= 400);
                assert!(persisted);
                assert!(error.is_none());
            }
            other => panic!("expected Completed, got {other:?}"),
        }
        assert!(!orphan_dns.exists());
        assert!(policy_path.exists());
        let first_meta = fs::symlink_metadata(&policy_path).unwrap();
        let first_ino = first_meta.ino();
        let first_snap = app.storage.snapshot();
        assert!(first_snap.last_run_at.is_some());
        assert!(first_snap.next_run_at.is_some());
        assert!(first_snap.total_freed_bytes >= 400);

        let rev_dir = data_dir.join("revisions");
        fs::create_dir_all(&rev_dir).unwrap();
        let rev_file = rev_dir.join("r1.json");
        fs::write(&rev_file, b"{}").unwrap();
        let rev_index = rev_dir.join("index.json");
        fs::write(
            &rev_index,
            r#"{"entries":[{"id":"r1","createdAt":"2026-12-23T00:00:00Z","trigger":"manual","summary":"init"}]}"#,
        )
        .unwrap();
        let rev_index_ino_before = fs::symlink_metadata(&rev_index).unwrap().ino();

        // 3. Subsequent 0-byte no-op tick -> updates in-memory state WITHOUT rewriting flash files
        let noop_outcome = run_auto_cleanup(&app).await;
        assert_eq!(
            noop_outcome,
            AutoCleanupOutcome::Completed {
                freed_bytes: 0,
                persisted: false,
                error: None,
            }
        );
        let second_meta = fs::symlink_metadata(&policy_path).unwrap();
        assert_eq!(
            second_meta.ino(),
            first_ino,
            "0-byte no-op tick must NOT rewrite storage-policy.json"
        );
        let rev_index_ino_after = fs::symlink_metadata(&rev_index).unwrap().ino();
        assert_eq!(
            rev_index_ino_after, rev_index_ino_before,
            "0-byte no-op tick must NOT rewrite revisions/index.json"
        );
        let second_snap = app.storage.snapshot();
        assert_eq!(second_snap.last_freed_bytes, 0);
        assert_eq!(second_snap.total_freed_bytes, first_snap.total_freed_bytes);
        assert!(second_snap.last_run_at.is_some());
    }

    #[tokio::test]
    async fn xray_managed_redundancy_and_discard() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let rt_dir = dir.path().join("rt");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&rt_dir).unwrap();

        let archive_path = data_dir.join(crate::core_store::STORE_NAME);
        fs::write(&archive_path, vec![0xAAu8; 4096]).unwrap();

        let key = "test-xray-managed-key".to_owned();
        let app = App::test_storage_app(data_dir.clone(), rt_dir, None, Some(key.clone())).await;
        app.set_xray_core_meta(crate::core_store::XrayCoreMeta {
            system_version: Some("26.11.9".into()),
            managed_version: Some("26.11.9".into()),
            managed_active: false,
            managed_tmp_bytes: 0,
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let routes = router().with_state(Arc::clone(&app));
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, routes).await;
        });
        let client = reqwest::Client::new();

        // 1. Redundant managed archive: managedRedundant=true, reclaimableByCategory.xrayCoreBytes=4096
        let res = client
            .get(format!("{base}/api/system/storage"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&res.bytes().await.unwrap()).unwrap();
        assert_eq!(body["xrayCore"]["systemVersion"], "26.11.9");
        assert_eq!(body["xrayCore"]["managedVersion"], "26.11.9");
        assert_eq!(body["xrayCore"]["managedActive"], false);
        assert_eq!(body["xrayCore"]["managedArchiveBytes"], 4096);
        assert_eq!(body["xrayCore"]["managedTmpBytes"], 0);
        assert_eq!(body["xrayCore"]["managedRedundant"], true);
        assert_eq!(body["reclaimableByCategory"]["xrayCoreBytes"], 4096);
        assert!(body["safeReclaimableBytes"].as_u64().unwrap() >= 4096);

        // 2. Auto-cleanup removes redundant xray-managed.gz and clears managedVersion
        let outcome = run_auto_cleanup(&app).await;
        match outcome {
            AutoCleanupOutcome::Completed { freed_bytes, .. } => {
                assert!(freed_bytes >= 4096);
            }
            other => panic!("expected Completed, got {other:?}"),
        }
        assert!(!archive_path.exists());
        assert_eq!(app.xray_core_meta().managed_version, None);

        // 3. Re-create redundant archive -> allSafe also removes it
        fs::write(&archive_path, vec![0xBBu8; 2048]).unwrap();
        app.set_xray_core_meta(crate::core_store::XrayCoreMeta {
            system_version: Some("26.11.9".into()),
            managed_version: Some("26.10.0".into()),
            managed_active: false,
            managed_tmp_bytes: 0,
        });
        let res = client
            .post(format!("{base}/api/system/storage/cleanup"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(r#"{"allSafe":true}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&res.bytes().await.unwrap()).unwrap();
        assert!(body["freedBytes"].as_u64().unwrap() >= 2048);
        assert!(!archive_path.exists());
        assert_eq!(body["storage"]["xrayCore"]["managedRedundant"], false);
        assert!(body["storage"]["xrayCore"].get("managedVersion").is_none());

        // 4. Active managed archive: NOT redundant, NOT auto-deleted, NOT deleted by allSafe
        fs::write(&archive_path, vec![0xCCu8; 3072]).unwrap();
        app.set_xray_core_meta(crate::core_store::XrayCoreMeta {
            system_version: Some("26.11.9".into()),
            managed_version: Some("26.12.1".into()),
            managed_active: true,
            managed_tmp_bytes: 20_000_000,
        });
        let res = client
            .get(format!("{base}/api/system/storage"))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&res.bytes().await.unwrap()).unwrap();
        assert_eq!(body["xrayCore"]["managedActive"], true);
        assert_eq!(body["xrayCore"]["managedRedundant"], false);
        assert_eq!(body["xrayCore"]["managedArchiveBytes"], 3072);
        assert_eq!(body["xrayCore"]["managedTmpBytes"], 20_000_000);
        assert_eq!(body["reclaimableByCategory"]["xrayCoreBytes"], 0);

        let auto_active = run_auto_cleanup(&app).await;
        assert!(matches!(
            auto_active,
            AutoCleanupOutcome::Completed { freed_bytes: 0, .. }
        ));
        assert!(
            archive_path.exists(),
            "active xray-managed.gz must NOT be auto-deleted"
        );

        let res = client
            .post(format!("{base}/api/system/storage/cleanup"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(r#"{"allSafe":true}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK);
        assert!(
            archive_path.exists(),
            "allSafe must NOT delete active xray-managed.gz"
        );

        // 5. Explicit discardManagedXray while updater busy returns 409 Conflict
        let busy_guard = app.updater.try_lock().unwrap();
        let res = client
            .post(format!("{base}/api/system/storage/cleanup"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(r#"{"discardManagedXray":true}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::CONFLICT);
        assert!(archive_path.exists());
        drop(busy_guard);

        // 6. Explicit discardManagedXray while idle removes archive while preserving managedActive=true (zero VPN downtime!)
        let res = client
            .post(format!("{base}/api/system/storage/cleanup"))
            .header("X-RouteHub-Key", &key)
            .header("Origin", &base)
            .header("Content-Type", "application/json")
            .body(r#"{"discardManagedXray":true}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&res.bytes().await.unwrap()).unwrap();
        assert_eq!(body["freedBytes"], 3072);
        assert!(!archive_path.exists());
        assert_eq!(body["storage"]["xrayCore"]["managedActive"], true);
        assert_eq!(body["storage"]["xrayCore"]["managedVersion"], "26.12.1");
        assert_eq!(body["storage"]["xrayCore"]["managedArchiveBytes"], 0);
        assert_eq!(body["storage"]["xrayCore"]["managedTmpBytes"], 20_000_000);
        assert_eq!(body["storage"]["xrayCore"]["managedRedundant"], false);

        // 7. Symlink safety: symlink named xray-managed.gz is ignored and target untouched
        let target = dir.path().join("do-not-touch");
        fs::write(&target, b"keep-me").unwrap();
        symlink(&target, &archive_path).unwrap();
        assert_eq!(discard_managed_xray_file(&data_dir), 0);
        assert!(target.exists());

        server.abort();
    }

    #[test]
    fn redact_log_line_handles_multi_cookie_and_json_auth_headers() {
        let multi_cookie =
            redact_log_line("GET /api Cookie: lang=ru; routehub_session=SECRET_TOKEN_123");
        assert!(
            !multi_cookie.contains("SECRET_TOKEN_123"),
            "leaked: {multi_cookie}"
        );
        assert!(!multi_cookie.contains("lang=ru"), "leaked: {multi_cookie}");
        assert!(
            multi_cookie.contains("Cookie: [REDACTED]"),
            "got: {multi_cookie}"
        );

        let json_auth =
            redact_log_line(r#"{"Authorization": "Bearer super-secret-jwt", "ok": true}"#);
        assert!(
            !json_auth.contains("super-secret-jwt"),
            "leaked: {json_auth}"
        );
        assert!(json_auth.contains("[REDACTED]"), "got: {json_auth}");
    }
}
