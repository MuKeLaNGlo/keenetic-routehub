use axum::{
    Json, Router,
    extract::{Request, State},
    http::StatusCode,
    routing::{get, post},
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    ffi::CString,
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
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
const KEEP_REVISIONS_ON_CLEANUP: usize = 3;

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
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageReport {
    pub mounts: Vec<StorageMount>,
    pub breakdown: StorageBreakdown,
    pub rollback_available: bool,
    pub reclaimable_bytes: u64,
    pub safe_reclaimable_bytes: u64,
    pub update_busy: bool,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct StorageCleanupRequest {
    pub discard_rollback: bool,
    pub prune_revisions: bool,
    pub clean_logs: bool,
    pub clean_temp: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageCleanupResponse {
    pub freed_bytes: u64,
    pub storage: StorageReport,
}

pub(crate) fn router() -> Router<Arc<App>> {
    Router::new()
        .route("/api/system/storage", get(get_storage))
        .route("/api/system/storage/cleanup", post(post_cleanup))
}

async fn get_storage(State(app): State<Arc<App>>) -> Json<StorageReport> {
    let app_clone = Arc::clone(&app);
    let report = tokio::task::spawn_blocking(move || inspect_storage(&app_clone))
        .await
        .unwrap_or_else(|_| StorageReport {
            mounts: Vec::new(),
            breakdown: StorageBreakdown::default(),
            rollback_available: false,
            reclaimable_bytes: 0,
            safe_reclaimable_bytes: 0,
            update_busy: app.updater.is_busy(),
        });
    Json(report)
}

async fn post_cleanup(
    State(app): State<Arc<App>>,
    req: Request,
) -> Result<Json<StorageCleanupResponse>, ServerError> {
    let input: StorageCleanupRequest = read_input(&app, req).await?;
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

    if input.prune_revisions {
        let freed = app.prune_revisions(KEEP_REVISIONS_ON_CLEANUP).await?;
        freed_bytes = freed_bytes.saturating_add(freed);
    }

    if input.clean_logs {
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

    if input.clean_temp {
        let runtime_dir = app.core_runtime_dir.clone();
        let freed = tokio::task::spawn_blocking(move || clean_orphaned_temp(&runtime_dir))
            .await
            .unwrap_or(0);
        freed_bytes = freed_bytes.saturating_add(freed);
    }

    let app_clone = Arc::clone(&app);
    let storage = tokio::task::spawn_blocking(move || inspect_storage(&app_clone))
        .await
        .unwrap_or_else(|_| StorageReport {
            mounts: Vec::new(),
            breakdown: StorageBreakdown::default(),
            rollback_available: false,
            reclaimable_bytes: 0,
            safe_reclaimable_bytes: 0,
            update_busy: app.updater.is_busy(),
        });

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

fn dns_blocklist_bytes(data_dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(data_dir) else {
        return 0;
    };
    let mut total = 0_u64;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with("dns-hagezi-")
            && (name.ends_with(".txt") || name.ends_with(".meta.json"))
            && let Ok(meta) = fs::symlink_metadata(&path)
            && meta.is_file()
        {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

fn xray_core_bytes(data_dir: &Path) -> u64 {
    let mut total = fs::symlink_metadata(data_dir.join("xray-managed.gz"))
        .ok()
        .filter(|m| m.is_file())
        .map_or(0, |m| m.len());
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
    let install_mount_path = install_root.clone().unwrap_or_else(|| app.data_dir.clone());
    let tmp_path = std::env::temp_dir();

    let mut mounts = Vec::new();
    let mut seen_devs: HashSet<u64> = HashSet::new();
    if let Some(cap) = disk(&install_mount_path) {
        if let Ok(meta) = fs::metadata(&install_mount_path) {
            seen_devs.insert(meta.dev());
        }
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
        .as_ref()
        .map(|root| root.join("sbin/routehub"))
        .filter(|p| p.is_file())
        .or_else(|| std::env::current_exe().ok());
    let binary_bytes = binary_path
        .as_deref()
        .and_then(|p| fs::symlink_metadata(p).ok())
        .filter(|m| m.is_file())
        .map_or(0, |m| m.len());

    let rollback_available = crate::updater::rollback_available(&app.data_dir);
    let rollback_bytes = install_root
        .as_deref()
        .map(|root| {
            let backup_dir = root.join(".rollback-prev");
            dir_size_unique(&backup_dir, None, None)
        })
        .unwrap_or(0);
    let rollback_reclaimable = install_root
        .as_deref()
        .map(|root| reclaimable_rollback_bytes(root, &root.join("sbin/routehub")))
        .unwrap_or(0);

    let geoip_bytes = dir_size_unique(&app.data_dir.join("geoip"), None, None);
    let dns_blocklist_bytes = dns_blocklist_bytes(&app.data_dir);
    let revisions_dir = app.data_dir.join("revisions");
    let revisions_bytes = dir_size_unique(&revisions_dir, None, None);
    let revisions_reclaimable =
        crate::transaction::prunable_bytes(&revisions_dir, KEEP_REVISIONS_ON_CLEANUP);
    let xray_core_bytes = xray_core_bytes(&app.data_dir);

    let app_log_bytes = app.log.as_ref().map_or(0, |l| l.total_bytes());
    let app_log_rotated = app.log.as_ref().map_or(0, |l| l.rotated_bytes());
    let helper_log_bytes = helper_logs_total_bytes(&app.data_dir);
    let helper_log_rotated: u64 = rotated_helper_log_files(&app.data_dir)
        .into_iter()
        .map(|(_, len)| len)
        .sum();
    let logs_bytes = app_log_bytes.saturating_add(helper_log_bytes);

    let live_dir = std::env::var_os("ROUTEHUB_LIVE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/routehub-live"));
    let lock_dir = crate::updater::lock_root_dir();
    let stage_dir = crate::updater::stage_root_dir();
    let temp_bytes: u64 = orphaned_temp_entries(
        &tmp_path,
        &app.core_runtime_dir,
        &live_dir,
        &lock_dir,
        &stage_dir,
        TEMP_ORPHAN_AGE,
    )
    .into_iter()
    .map(|(_, _, bytes)| bytes)
    .sum();

    let safe_reclaimable_bytes = revisions_reclaimable
        .saturating_add(app_log_rotated)
        .saturating_add(helper_log_rotated)
        .saturating_add(temp_bytes);
    let reclaimable_bytes = rollback_reclaimable.saturating_add(safe_reclaimable_bytes);

    StorageReport {
        mounts,
        breakdown: StorageBreakdown {
            binary_bytes,
            rollback_bytes,
            geoip_bytes,
            dns_blocklist_bytes,
            revisions_bytes,
            xray_core_bytes,
            logs_bytes,
            temp_bytes,
        },
        rollback_available,
        reclaimable_bytes,
        safe_reclaimable_bytes,
        update_busy: app.updater.is_busy(),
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
            update_busy: false,
        };
        let v = serde_json::to_value(&report).unwrap();
        assert_eq!(v["reclaimableBytes"], 1200);
        assert_eq!(v["safeReclaimableBytes"], 200);
    }
}
