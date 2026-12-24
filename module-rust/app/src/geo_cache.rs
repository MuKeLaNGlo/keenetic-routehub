use std::{
    collections::{HashMap, HashSet},
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, ensure};
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use routehub_policy::{Device, DomainSet, Options, Rule};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncSeekExt, AsyncWriteExt},
    task::spawn_blocking,
    time::timeout,
};
use url::Url;

use crate::{
    upstream_http::{ClientOptions, send_with_fallback},
    vpn_health::SocksFallback,
};

const MAX_PAYLOAD: u64 = 32 << 20;
const MAX_HEADER: u64 = 4096;
const MAX_STATE_BYTES: u64 = 256 << 10;
const MAX_HISTORY_ENTRIES: usize = 10;
const STATE_FILE: &str = "state.json";
const DOWNLOAD_OUTER_TIMEOUT: Duration = Duration::from_secs(90);
const HTTP_TIMEOUT: Duration = Duration::from_secs(60);

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn slice_is_empty<T>(slice: &&[T]) -> bool {
    slice.is_empty()
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct GeoDiff {
    pub added: usize,
    pub removed: usize,
    pub total: usize,
    pub prev_total: usize,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct GeoUpdateHistoryEntry {
    pub at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_version: Option<String>,
    pub added: usize,
    pub removed: usize,
    pub total: usize,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub(crate) fn sanitize_http_validator(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || !trimmed.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeoSource {
    pub id: String,
    pub name: String,
    pub repository: String,
    pub asset: String,
    pub frequency: u16,
    pub auto: bool,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct GeoSourceSyncState {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_attempt_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_repo: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub consecutive_failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_diff: Option<GeoDiff>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<GeoUpdateHistoryEntry>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default)]
struct GeoSyncFile {
    sources: HashMap<String, GeoSourceSyncState>,
}

// Keep Line-1 Manifest format 100% identical to alpha.3/alpha.4 for backward compatibility.
#[derive(Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    repository: String,
    asset: String,
    version: String,
    updated_at: DateTime<Utc>,
    digest: String,
}

enum Data {
    Countries(HashMap<String, Arc<[IpNet]>>),
    Sites(HashMap<String, Arc<DomainSet>>),
}

struct Asset {
    manifest: Manifest,
    size_bytes: u64,
    data: Data,
}

#[derive(Clone, Default)]
pub struct GeoCache {
    root: PathBuf,
    sources: Vec<GeoSource>,
    assets: HashMap<String, Arc<Asset>>,
    sync_state: HashMap<String, GeoSourceSyncState>,
}

fn load_sync_state(root: &Path) -> HashMap<String, GeoSourceSyncState> {
    let path = root.join(STATE_FILE);
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return HashMap::new();
    };
    let Ok(meta) = file.metadata() else {
        return HashMap::new();
    };
    if !meta.is_file() || meta.len() > MAX_STATE_BYTES {
        return HashMap::new();
    }
    let Ok(mut parsed) = serde_json::from_reader::<_, GeoSyncFile>(file.take(MAX_STATE_BYTES + 1))
    else {
        return HashMap::new();
    };
    for state in parsed.sources.values_mut() {
        state.etag = state.etag.as_deref().and_then(sanitize_http_validator);
    }
    parsed.sources
}

fn save_sync_state(root: &Path, states: &HashMap<String, GeoSourceSyncState>) -> Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(root)?;
    let path = root.join(STATE_FILE);
    let mut bytes = serde_json::to_vec_pretty(&GeoSyncFile {
        sources: states.clone(),
    })?;
    bytes.push(b'\n');
    let tmp = root.join(format!(".{STATE_FILE}.tmp.{}", std::process::id()));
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

fn geo_error_backoff(frequency_hours: u16, consecutive_failures: u32) -> chrono::TimeDelta {
    let mins: i64 = match consecutive_failures {
        0 | 1 => 15,
        2 => 60,
        3 => 180,
        _ => 360,
    };
    let cap_mins = (i64::from(frequency_hours.max(1)) * 60).min(360);
    chrono::TimeDelta::minutes(mins.min(cap_mins))
}

impl GeoCache {
    pub fn load(data_dir: &Path, sources: &[Value]) -> Result<Self> {
        let sources = validate_sources(sources)?;
        let root = data_dir.join("geoip");
        let assets = sources
            .iter()
            .filter_map(|source| {
                let path = root.join(format!("{}.cache", source.id));
                load_asset(&path, source)
                    .ok()
                    .map(|asset| (source.id.clone(), Arc::new(asset)))
            })
            .collect();
        let mut sync_state = load_sync_state(&root);
        let valid_ids: HashSet<&str> = sources.iter().map(|s| s.id.as_str()).collect();
        sync_state.retain(|id, _| valid_ids.contains(id.as_str()));
        for source in &sources {
            if let Some(st) = sync_state.get_mut(&source.id)
                && st.source_repo.as_deref() != Some(source.repository.as_str())
            {
                st.etag = None;
            }
        }
        Ok(Self {
            root,
            sources,
            assets,
            sync_state,
        })
    }

    pub fn source_ids(&self) -> Vec<String> {
        self.sources.iter().map(|s| s.id.clone()).collect()
    }

    pub fn missing_source_ids(&self) -> Vec<String> {
        self.sources
            .iter()
            .filter(|source| !self.assets.contains_key(&source.id))
            .map(|source| source.id.clone())
            .collect()
    }

    pub fn apply_options(&self, options: &mut Options) {
        options
            .geo_sources
            .extend(self.sources.iter().map(|source| (source.id.clone(), true)));
        for (id, asset) in &self.assets {
            match &asset.data {
                Data::Countries(groups) => {
                    options.geo_data.insert(id.clone(), groups.clone());
                }
                Data::Sites(groups) => {
                    options.geo_sites.insert(id.clone(), groups.clone());
                }
            }
        }
    }

    pub fn next_update_at(&self, source: &GeoSource) -> Option<DateTime<Utc>> {
        if !source.auto {
            return None;
        }
        let state = self.sync_state.get(&source.id);
        if let Some(st) = state
            && st.last_error.is_some()
            && let Some(attempt) = st.last_attempt_at
        {
            return Some(attempt + geo_error_backoff(source.frequency, st.consecutive_failures));
        }
        let last_ok = match (
            self.assets.get(&source.id).map(|a| a.manifest.updated_at),
            state.and_then(|s| s.last_checked_at),
        ) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        last_ok.map(|at| at + chrono::TimeDelta::hours(i64::from(source.frequency)))
    }

    pub fn status(&self) -> Vec<GeoStatus<'_>> {
        self.sources
            .iter()
            .map(|source| {
                let state = self.sync_state.get(&source.id);
                let mut result = GeoStatus {
                    id: &source.id,
                    status: "missing",
                    version: None,
                    updated_at: None,
                    size_bytes: None,
                    last_checked_at: state.and_then(|s| s.last_checked_at),
                    last_attempt_at: state.and_then(|s| s.last_attempt_at),
                    next_update_at: self.next_update_at(source),
                    last_error: state.and_then(|s| s.last_error.as_deref()),
                    auto: Some(source.auto),
                    frequency: Some(source.frequency),
                    countries: Vec::new(),
                    sites: Vec::new(),
                    last_diff: state.and_then(|s| s.last_diff.as_ref()),
                    history: state.map_or(&[], |s| s.history.as_slice()),
                };
                if let Some(asset) = self.assets.get(&source.id) {
                    result.status = if result.last_error.is_some() {
                        "failed"
                    } else {
                        "ready"
                    };
                    result.version = Some(&asset.manifest.version)
                        .filter(|version| !version.is_empty())
                        .map(String::as_str);
                    result.updated_at = Some(asset.manifest.updated_at);
                    result.size_bytes = Some(asset.size_bytes);
                    match &asset.data {
                        Data::Countries(groups) => {
                            result.countries.extend(groups.keys().map(String::as_str));
                            result.countries.sort_unstable();
                        }
                        Data::Sites(groups) => {
                            result.sites.extend(groups.keys().map(String::as_str));
                            result.sites.sort_unstable();
                        }
                    }
                } else if result.last_error.is_some() {
                    result.status = "failed";
                }
                result
            })
            .collect()
    }

    pub fn runtime_filename(&self, id: &str) -> String {
        if self.assets.contains_key(id) {
            format!("{id}.dat")
        } else {
            String::new()
        }
    }

    pub fn due_updates(&self, now: DateTime<Utc>) -> Vec<String> {
        self.sources
            .iter()
            .filter(|source| {
                if !source.auto {
                    return false;
                }
                let state = self.sync_state.get(&source.id);
                if let Some(st) = state
                    && st.last_error.is_some()
                    && let Some(attempt) = st.last_attempt_at
                {
                    let due =
                        attempt + geo_error_backoff(source.frequency, st.consecutive_failures);
                    return now >= due;
                }
                let last_ok = match (
                    self.assets.get(&source.id).map(|a| a.manifest.updated_at),
                    state.and_then(|s| s.last_checked_at),
                ) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                last_ok.is_none_or(|at| {
                    now - at >= chrono::TimeDelta::hours(i64::from(source.frequency))
                })
            })
            .map(|source| source.id.clone())
            .collect()
    }

    pub async fn prepare_batch_with_force(
        &self,
        ids: &[String],
        fallback: Option<&SocksFallback>,
        force: bool,
    ) -> Result<GeoBatch> {
        self.prepare_batch_with_bases(
            ids,
            fallback,
            "https://api.github.com",
            "https://github.com",
            true,
            force,
        )
        .await
    }

    async fn prepare_batch_with_bases(
        &self,
        ids: &[String],
        fallback: Option<&SocksFallback>,
        api_base: &str,
        dl_base: &str,
        enforce_github_hosts: bool,
        force: bool,
    ) -> Result<GeoBatch> {
        let mut selected: Vec<GeoSource> = Vec::with_capacity(ids.len());
        let mut seen = HashSet::new();
        for id in ids {
            if !seen.insert(id.as_str()) {
                continue;
            }
            let source = self
                .sources
                .iter()
                .find(|s| s.id == *id)
                .context("источник GeoIP не найден")?
                .clone();
            selected.push(source);
        }

        // Determine per-repository shared ETag: only send If-None-Match if EVERY
        // source sharing that repository in this batch has a local asset and the
        // exact same valid ETag for that repository.
        let mut repo_groups: HashMap<&str, Vec<&GeoSource>> = HashMap::new();
        for src in &selected {
            repo_groups.entry(&src.repository).or_default().push(src);
        }
        let mut shared_etags: HashMap<String, Option<String>> = HashMap::new();
        if !force {
            for (repo, members) in &repo_groups {
                let mut candidate: Option<String> = None;
                let mut all_match = true;
                for member in members {
                    if !self.assets.contains_key(&member.id) {
                        all_match = false;
                        break;
                    }
                    let etag = self
                        .sync_state
                        .get(&member.id)
                        .filter(|st| st.source_repo.as_deref() == Some(*repo))
                        .and_then(|st| st.etag.as_deref())
                        .and_then(sanitize_http_validator);
                    match (&candidate, etag) {
                        (_, None) => {
                            all_match = false;
                            break;
                        }
                        (None, Some(tag)) => candidate = Some(tag),
                        (Some(prev), Some(tag)) if prev == &tag => {}
                        _ => {
                            all_match = false;
                            break;
                        }
                    }
                }
                shared_etags.insert((*repo).to_owned(), if all_match { candidate } else { None });
            }
        }

        let mut release_cache: HashMap<String, CachedRelease> = HashMap::new();
        let mut batch = GeoBatch::default();

        // Process sources sequentially so peak temporary NAND usage stays <= max(single_source).
        for source in selected {
            let existing = self.assets.get(&source.id).map(Arc::clone);
            let repo_etag = shared_etags.get(&source.repository).cloned().flatten();
            let attempt_at = Utc::now();
            let res = timeout(
                DOWNLOAD_OUTER_TIMEOUT,
                check_and_download_source(
                    &self.root,
                    source.clone(),
                    existing,
                    repo_etag.as_deref(),
                    &mut release_cache,
                    fallback,
                    api_base,
                    dl_base,
                    enforce_github_hosts,
                ),
            )
            .await;

            match res {
                Ok(Ok(GeoCheckOutcome::UpToDate(info))) => {
                    batch.up_to_date.push(info);
                }
                Ok(Ok(GeoCheckOutcome::Updated(update))) => {
                    batch.updates.push(update);
                }
                Ok(Err(err)) => {
                    batch.failures.push((
                        source.id.clone(),
                        source.repository.clone(),
                        err.to_string(),
                        attempt_at,
                    ));
                }
                Err(_) => {
                    batch.failures.push((
                        source.id.clone(),
                        source.repository.clone(),
                        "истекло время загрузки базы GeoIP".into(),
                        attempt_at,
                    ));
                }
            }
        }

        Ok(batch)
    }

    pub fn runtime_versions(
        &self,
        filenames: &HashMap<String, String>,
    ) -> Result<Vec<(String, String)>> {
        let mut versions = filenames
            .keys()
            .map(|id| {
                let asset = self
                    .assets
                    .get(id)
                    .with_context(|| format!("база {id:?} недоступна"))?;
                Ok((id.clone(), asset.manifest.digest.clone()))
            })
            .collect::<Result<Vec<_>>>()?;
        versions.sort_unstable();
        Ok(versions)
    }

    /// Stage only the cache files referenced by the active Xray rules.
    pub fn stage_runtime(
        &self,
        directory: &Path,
        filenames: &HashMap<String, String>,
    ) -> Result<()> {
        if filenames.is_empty() {
            return Ok(());
        }
        DirBuilder::new().mode(0o700).create(directory)?;
        let result = filenames.iter().try_for_each(|(id, name)| {
            let asset = self
                .assets
                .get(id)
                .ok_or_else(|| anyhow!("база {id:?} недоступна"))?;
            ensure!(name == &format!("{id}.dat"), "некорректное имя файла GeoIP");
            let source = self.root.join(format!("{id}.cache"));
            let target = directory.join(name);
            copy_runtime_asset(&source, &target, &asset.manifest)
                .with_context(|| format!("не удалось подготовить базу {id:?} для Xray"))
        });
        if result.is_err() {
            let _ = fs::remove_dir_all(directory);
        }
        result
    }
}

pub struct GeoUpToDate {
    pub id: String,
    pub repository: String,
    pub etag: Option<String>,
    pub checked_at: DateTime<Utc>,
}

pub enum GeoCheckOutcome {
    UpToDate(GeoUpToDate),
    Updated(GeoUpdate),
}

pub struct GeoUpdate {
    source: GeoSource,
    asset: Arc<Asset>,
    staged: NamedTempFile,
    etag: Option<String>,
    checked_at: DateTime<Utc>,
    diff: Option<GeoDiff>,
    from_version: Option<String>,
}

#[derive(Clone, Debug)]
pub struct GeoRollback {
    pub id: String,
    pub repository: String,
    pub from_version: Option<String>,
    pub to_version: Option<String>,
    pub diff: GeoDiff,
    pub error: String,
    pub at: DateTime<Utc>,
}

fn asset_total_entries(asset: &Asset) -> usize {
    match &asset.data {
        Data::Countries(groups) => groups.values().map(|nets| nets.len()).sum(),
        Data::Sites(groups) => groups.values().map(|set| set.tokens().len()).sum(),
    }
}

/// Compute per-tag diff using borrowed HashSet<&str> / HashSet<IpNet> per tag so
/// peak RAM overhead stays bounded (< 2 MiB) on Keenetic ARM64.
fn compute_asset_diff(old: Option<&Asset>, new: &Asset) -> GeoDiff {
    let total = asset_total_entries(new);
    let Some(old) = old else {
        return GeoDiff {
            added: total,
            removed: 0,
            total,
            prev_total: 0,
        };
    };
    let prev_total = asset_total_entries(old);
    let mut added: usize = 0;
    let mut removed: usize = 0;
    match (&old.data, &new.data) {
        (Data::Countries(old_map), Data::Countries(new_map)) => {
            let mut tags: HashSet<&str> = HashSet::with_capacity(old_map.len().max(new_map.len()));
            tags.extend(old_map.keys().map(String::as_str));
            tags.extend(new_map.keys().map(String::as_str));
            for tag in tags {
                match (old_map.get(tag), new_map.get(tag)) {
                    (Some(o), Some(n)) => {
                        let old_set: HashSet<IpNet> = o.iter().copied().collect();
                        let new_set: HashSet<IpNet> = n.iter().copied().collect();
                        added += new_set.difference(&old_set).count();
                        removed += old_set.difference(&new_set).count();
                    }
                    (None, Some(n)) => added += n.len(),
                    (Some(o), None) => removed += o.len(),
                    (None, None) => {}
                }
            }
        }
        (Data::Sites(old_map), Data::Sites(new_map)) => {
            let mut tags: HashSet<&str> = HashSet::with_capacity(old_map.len().max(new_map.len()));
            tags.extend(old_map.keys().map(String::as_str));
            tags.extend(new_map.keys().map(String::as_str));
            for tag in tags {
                match (old_map.get(tag), new_map.get(tag)) {
                    (Some(o), Some(n)) => {
                        let old_set: HashSet<&str> =
                            o.tokens().iter().map(String::as_str).collect();
                        let new_set: HashSet<&str> =
                            n.tokens().iter().map(String::as_str).collect();
                        added += new_set.difference(&old_set).count();
                        removed += old_set.difference(&new_set).count();
                    }
                    (None, Some(n)) => added += n.tokens().len(),
                    (Some(o), None) => removed += o.tokens().len(),
                    (None, None) => {}
                }
            }
        }
        _ => {
            added = total;
            removed = prev_total;
        }
    }
    GeoDiff {
        added,
        removed,
        total,
        prev_total,
    }
}

fn prepend_history(history: &mut Vec<GeoUpdateHistoryEntry>, entry: GeoUpdateHistoryEntry) {
    history.insert(0, entry);
    history.truncate(MAX_HISTORY_ENTRIES);
}

fn active_missing_tags(
    source_id: &str,
    asset: &Asset,
    rules: &[Rule],
    devices: &[Device],
) -> Vec<String> {
    let mut missing = Vec::new();
    let mut checked = HashSet::new();
    let device_rules = devices
        .iter()
        .filter(|d| !matches!(d.mode.as_str(), "global" | "fixed"))
        .flat_map(|d| d.rules.iter());
    for rule in rules.iter().chain(device_rules) {
        if rule.disabled || rule.geo_source != source_id {
            continue;
        }
        if !rule.geo_site.is_empty()
            && let Some(tag) = routehub_policy::geo_tag(&rule.geo_site)
            && checked.insert((true, tag.clone()))
        {
            let ok = matches!(
                &asset.data,
                Data::Sites(map) if map.get(&tag).is_some_and(|set| !set.is_empty())
            );
            if !ok {
                missing.push(tag);
            }
        }
        if !rule.geo_ip.is_empty()
            && let Some(tag) = routehub_policy::geo_tag(&rule.geo_ip)
            && checked.insert((false, tag.clone()))
        {
            let ok = matches!(
                &asset.data,
                Data::Countries(map) if map.get(&tag).is_some_and(|list| !list.is_empty())
            );
            if !ok {
                missing.push(tag);
            }
        }
    }
    missing.sort_unstable();
    missing
}

impl GeoUpdate {
    pub fn id(&self) -> &str {
        &self.source.id
    }

    pub fn version(&self) -> &str {
        &self.asset.manifest.version
    }

    pub fn needs_reload(&self, active: &GeoCache, rules: &[Rule], devices: &[Device]) -> bool {
        let changed = active
            .assets
            .get(&self.source.id)
            .is_none_or(|asset| asset.manifest.digest != self.asset.manifest.digest);
        let uses_source = |rule: &Rule| {
            !rule.disabled
                && (!rule.geo_ip.is_empty() || !rule.geo_site.is_empty())
                && rule.geo_source == self.source.id
        };
        changed
            && (rules.iter().any(uses_source)
                || devices.iter().any(|device| {
                    !matches!(device.mode.as_str(), "global" | "fixed")
                        && device.rules.iter().any(uses_source)
                }))
    }

    fn check_source(&self, active: &GeoCache) -> Result<()> {
        ensure!(
            active.sources.contains(&self.source)
                && self.staged.path().parent() == Some(&active.root),
            "источник GeoIP изменился. Запустите обновление снова"
        );
        Ok(())
    }

    pub fn install(self, active: &GeoCache) -> Result<InstalledGeo> {
        self.check_source(active)?;
        let path = active.root.join(format!("{}.cache", self.source.id));
        let backup_path = self.staged.path().with_extension("previous");
        let previous = match fs::hard_link(&path, &backup_path) {
            Ok(()) => Some(backup_path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error).context("не удалось сохранить предыдущую базу GeoIP"),
        };
        if let Err(error) = self.staged.persist(&path) {
            if let Some(previous) = previous {
                let _ = fs::remove_file(previous);
            }
            return Err(error).context("не удалось заменить базу GeoIP");
        }
        Ok(InstalledGeo {
            path,
            previous,
            complete: false,
        })
    }
}

#[derive(Default)]
pub struct GeoBatch {
    pub updates: Vec<GeoUpdate>,
    pub up_to_date: Vec<GeoUpToDate>,
    pub failures: Vec<(String, String, String, DateTime<Utc>)>,
    pub rollbacks: Vec<GeoRollback>,
}

impl GeoBatch {
    /// Per-source shrink guard evaluated BEFORE `candidate()` / `install()`.
    /// Rejects any source that shrank by >50% (when `prev_total >= 100`) or emptied
    /// a tag referenced by active rules (unless `force == true`), while keeping
    /// healthy sources in the same batch applying normally.
    pub fn apply_shrink_guard(
        &mut self,
        active: &GeoCache,
        rules: &[Rule],
        devices: &[Device],
        force: bool,
    ) {
        let incoming = std::mem::take(&mut self.updates);
        let mut kept = Vec::with_capacity(incoming.len());
        for mut update in incoming {
            let prev = active.assets.get(&update.source.id);
            let diff = compute_asset_diff(prev.map(Arc::as_ref), &update.asset);
            let from_version = prev
                .map(|a| a.manifest.version.clone())
                .filter(|v| !v.is_empty());
            let same_source = prev.is_some_and(|old| {
                old.manifest.repository == update.source.repository
                    && old.manifest.asset == update.source.asset
            });
            if !force && same_source {
                let missing_tags =
                    active_missing_tags(&update.source.id, &update.asset, rules, devices);
                let shrunk =
                    diff.prev_total >= 100 && diff.total.saturating_mul(2) < diff.prev_total;
                if !missing_tags.is_empty() || shrunk {
                    let error = if !missing_tags.is_empty() {
                        format!(
                            "обновление отклонено защитой: теги активных правил стали пустыми ({})",
                            missing_tags.join(", ")
                        )
                    } else {
                        format!(
                            "обновление отклонено защитой от урезания: записей стало {} вместо {} (потеря более 50%)",
                            diff.total, diff.prev_total
                        )
                    };
                    self.rollbacks.push(GeoRollback {
                        id: update.source.id.clone(),
                        repository: update.source.repository.clone(),
                        from_version,
                        to_version: (!update.asset.manifest.version.is_empty())
                            .then(|| update.asset.manifest.version.clone()),
                        diff,
                        error,
                        at: update.checked_at,
                    });
                    continue;
                }
            }
            update.diff = Some(diff);
            update.from_version = from_version;
            kept.push(update);
        }
        self.updates = kept;
    }

    pub fn candidate(&self, active: &GeoCache) -> Result<GeoCache> {
        let mut next = active.clone();
        for update in &self.updates {
            update.check_source(active)?;
            let prev_asset = active.assets.get(&update.source.id);
            let diff = update
                .diff
                .clone()
                .unwrap_or_else(|| compute_asset_diff(prev_asset.map(Arc::as_ref), &update.asset));
            let from_version = update.from_version.clone().or_else(|| {
                prev_asset
                    .map(|a| a.manifest.version.clone())
                    .filter(|v| !v.is_empty())
            });
            let to_version = (!update.asset.manifest.version.is_empty())
                .then(|| update.asset.manifest.version.clone());
            let mut history = active
                .sync_state
                .get(&update.source.id)
                .map(|s| s.history.clone())
                .unwrap_or_default();
            prepend_history(
                &mut history,
                GeoUpdateHistoryEntry {
                    at: update
                        .checked_at
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    from_version,
                    to_version,
                    added: diff.added,
                    removed: diff.removed,
                    total: diff.total,
                    outcome: "applied".into(),
                    error: None,
                },
            );
            next.assets
                .insert(update.source.id.clone(), Arc::clone(&update.asset));
            next.sync_state.insert(
                update.source.id.clone(),
                GeoSourceSyncState {
                    etag: update.etag.clone(),
                    last_checked_at: Some(update.checked_at),
                    last_attempt_at: Some(update.checked_at),
                    last_error: None,
                    source_repo: Some(update.source.repository.clone()),
                    consecutive_failures: 0,
                    last_diff: Some(diff),
                    history,
                },
            );
        }
        for info in &self.up_to_date {
            if !active
                .sources
                .iter()
                .any(|s| s.id == info.id && s.repository == info.repository)
            {
                continue;
            }
            let prev = next.sync_state.get(&info.id).cloned();
            let prev_etag = prev.as_ref().and_then(|s| s.etag.clone());
            let prev_last_diff = prev.as_ref().and_then(|s| s.last_diff.clone());
            let prev_history = prev.map(|s| s.history).unwrap_or_default();
            next.sync_state.insert(
                info.id.clone(),
                GeoSourceSyncState {
                    etag: info.etag.clone().or(prev_etag),
                    last_checked_at: Some(info.checked_at),
                    last_attempt_at: Some(info.checked_at),
                    last_error: None,
                    source_repo: Some(info.repository.clone()),
                    consecutive_failures: 0,
                    last_diff: prev_last_diff,
                    history: prev_history,
                },
            );
        }
        for rb in &self.rollbacks {
            if !active
                .sources
                .iter()
                .any(|s| s.id == rb.id && s.repository == rb.repository)
            {
                continue;
            }
            let entry = next.sync_state.entry(rb.id.clone()).or_default();
            // Do NOT advance etag on rollback so retry / force still sees the release.
            entry.last_attempt_at = Some(rb.at);
            entry.last_error = Some(rb.error.clone());
            entry.source_repo = Some(rb.repository.clone());
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            prepend_history(
                &mut entry.history,
                GeoUpdateHistoryEntry {
                    at: rb.at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    from_version: rb.from_version.clone(),
                    to_version: rb.to_version.clone(),
                    added: rb.diff.added,
                    removed: rb.diff.removed,
                    total: rb.diff.total,
                    outcome: "rolledBack".into(),
                    error: Some(rb.error.clone()),
                },
            );
        }
        for (id, repo, err, at) in &self.failures {
            if !active
                .sources
                .iter()
                .any(|s| s.id == *id && s.repository == *repo)
            {
                continue;
            }
            let prev_asset = active.assets.get(id);
            let entry = next.sync_state.entry(id.clone()).or_default();
            entry.last_attempt_at = Some(*at);
            entry.last_error = Some(err.clone());
            entry.source_repo = Some(repo.clone());
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            prepend_history(
                &mut entry.history,
                GeoUpdateHistoryEntry {
                    at: at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    from_version: prev_asset
                        .map(|a| a.manifest.version.clone())
                        .filter(|v| !v.is_empty()),
                    to_version: None,
                    added: 0,
                    removed: 0,
                    total: prev_asset.map(|a| asset_total_entries(a)).unwrap_or(0),
                    outcome: "failed".into(),
                    error: Some(err.clone()),
                },
            );
        }
        Ok(next)
    }

    pub fn needs_reload(&self, active: &GeoCache, rules: &[Rule], devices: &[Device]) -> bool {
        self.updates
            .iter()
            .any(|u| u.needs_reload(active, rules, devices))
    }

    pub fn install(self, active: &GeoCache) -> Result<Vec<InstalledGeo>> {
        let mut installed = Vec::with_capacity(self.updates.len());
        for update in self.updates {
            installed.push(update.install(active)?);
        }
        Ok(installed)
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoBatchSummary {
    pub updated: usize,
    pub unchanged: usize,
    pub failed: usize,
    pub reloaded: bool,
}

impl GeoCache {
    #[cfg(test)]
    pub fn persist_sync_state_if_changed(&self, previous: &GeoCache) {
        if self.sync_state != previous.sync_state {
            let _ = save_sync_state(&self.root, &self.sync_state);
        }
    }

    pub async fn persist_sync_state_if_changed_async(&self, previous: &GeoCache) {
        if self.sync_state == previous.sync_state {
            return;
        }
        let root = self.root.clone();
        let states = self.sync_state.clone();
        let _ = spawn_blocking(move || save_sync_state(&root, &states)).await;
    }
}

pub struct InstalledGeo {
    path: PathBuf,
    previous: Option<PathBuf>,
    complete: bool,
}

impl InstalledGeo {
    pub fn commit(mut self) {
        self.complete = true;
    }

    pub fn rollback(mut self) -> Result<()> {
        self.restore()?;
        Ok(())
    }

    fn restore(&mut self) -> Result<()> {
        match &self.previous {
            Some(path) => fs::rename(path, &self.path),
            None => match fs::remove_file(&self.path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                result => result,
            },
        }
        .context("не удалось применить базу GeoIP и вернуть предыдущий файл")?;
        self.previous = None;
        self.complete = true;
        Ok(())
    }
}

impl Drop for InstalledGeo {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.restore();
        }
        if self.complete
            && let Some(previous) = &self.previous
        {
            let _ = fs::remove_file(previous);
        }
    }
}

#[derive(Clone, Deserialize)]
struct GitHubRelease {
    #[serde(rename = "tag_name")]
    version: String,
    assets: Vec<GitHubAsset>,
}

#[derive(Clone, Deserialize)]
struct GitHubAsset {
    name: String,
    size: u64,
    digest: Option<String>,
}

#[derive(Clone)]
enum CachedRelease {
    NotModified {
        etag: Option<String>,
    },
    Release {
        release: GitHubRelease,
        etag: Option<String>,
    },
}

fn safe_release_url(target: &Url) -> bool {
    target.scheme() == "https"
        && target.port().is_none()
        && target.username().is_empty()
        && target.password().is_none()
        && matches!(
            target.host_str(),
            Some(
                "github.com"
                    | "api.github.com"
                    | "release-assets.githubusercontent.com"
                    | "objects.githubusercontent.com"
            )
        )
}

fn geo_http_options(enforce_github_hosts: bool) -> ClientOptions {
    ClientOptions::new(HTTP_TIMEOUT, "RouteHub-GeoIP", move || {
        reqwest::redirect::Policy::custom(move |attempt| {
            let allowed = if enforce_github_hosts {
                safe_release_url(attempt.url())
            } else {
                crate::upstream_http::is_loopback_url(attempt.url())
            };
            if attempt.previous().len() <= 5 && allowed {
                attempt.follow()
            } else {
                attempt.error("недопустимая переадресация файла GeoIP")
            }
        })
    })
    .with_https_only(enforce_github_hosts)
}

async fn github_response(
    opts: &ClientOptions,
    fallback: Option<&SocksFallback>,
    target: &Url,
    accept: &'static str,
    if_none_match: Option<&str>,
    limit: u64,
    enforce_github_hosts: bool,
) -> Result<reqwest::Response> {
    if enforce_github_hosts {
        ensure!(
            safe_release_url(target),
            "файл GeoIP должен загружаться с GitHub Releases"
        );
    }
    let response = send_with_fallback(target, opts, fallback, |client, u| {
        let mut req = client
            .get(u.clone())
            .header(reqwest::header::ACCEPT, accept);
        if let Some(etag) = if_none_match {
            req = req.header(reqwest::header::IF_NONE_MATCH, etag);
        }
        req
    })
    .await
    .context("не удалось загрузить данные из GitHub Releases")?;

    if response.status() == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(response);
    }
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "GitHub Releases ответил HTTP {}",
        response.status().as_u16()
    );
    ensure!(
        response.content_length().is_none_or(|size| size <= limit),
        "размер базы GeoIP превышает допустимый"
    );
    Ok(response)
}

#[allow(clippy::too_many_arguments)]
async fn check_and_download_source(
    root: &Path,
    source: GeoSource,
    existing: Option<Arc<Asset>>,
    if_none_match: Option<&str>,
    release_cache: &mut HashMap<String, CachedRelease>,
    fallback: Option<&SocksFallback>,
    api_base: &str,
    dl_base: &str,
    enforce_github_hosts: bool,
) -> Result<GeoCheckOutcome> {
    let opts = geo_http_options(enforce_github_hosts);
    let repository = source
        .repository
        .strip_prefix("https://github.com/")
        .context("проверьте адрес источника GeoIP")?;

    let cached = if let Some(entry) = release_cache.get(&source.repository) {
        entry.clone()
    } else {
        let metadata = Url::parse(&format!(
            "{}/repos/{repository}/releases/latest",
            api_base.trim_end_matches('/')
        ))?;
        const METADATA_LIMIT: u64 = 2 << 20;
        let mut response = github_response(
            &opts,
            fallback,
            &metadata,
            "application/vnd.github+json",
            if_none_match,
            METADATA_LIMIT,
            enforce_github_hosts,
        )
        .await?;
        let resp_etag = response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .and_then(sanitize_http_validator);
        let entry = if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            CachedRelease::NotModified {
                etag: resp_etag.or_else(|| if_none_match.map(str::to_owned)),
            }
        } else {
            let mut payload = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                ensure!(
                    payload.len() + chunk.len() <= METADATA_LIMIT as usize,
                    "размер сведений релиза превышает допустимый"
                );
                payload.extend_from_slice(&chunk);
            }
            let release: GitHubRelease = serde_json::from_slice(&payload)
                .context("GitHub не вернул сведения о последнем релизе")?;
            ensure!(
                !release.version.is_empty()
                    && release.version.len() <= 128
                    && !matches!(release.version.as_str(), "." | ".."),
                "GitHub не вернул сведения о последнем релизе"
            );
            CachedRelease::Release {
                release,
                etag: resp_etag,
            }
        };
        release_cache.insert(source.repository.clone(), entry.clone());
        entry
    };

    let checked_at = Utc::now();
    let (release, etag) = match cached {
        CachedRelease::NotModified { etag } => {
            if existing.is_some() {
                return Ok(GeoCheckOutcome::UpToDate(GeoUpToDate {
                    id: source.id,
                    repository: source.repository,
                    etag,
                    checked_at,
                }));
            }
            anyhow::bail!("GitHub вернул 304 Not Modified для отсутствующей базы GeoIP");
        }
        CachedRelease::Release { release, etag } => (release, etag),
    };

    let record = release
        .assets
        .into_iter()
        .find(|asset| asset.name == source.asset)
        .context("в последнем релизе GitHub нет выбранного файла GeoIP")?;
    ensure!(
        (1..=MAX_PAYLOAD).contains(&record.size),
        "размер файла базы должен быть от 1 байта до 32 МиБ"
    );

    if let Some(current) = existing.as_ref()
        && release.version == current.manifest.version
        && let Some(remote_sha) = record
            .digest
            .as_deref()
            .and_then(|d| d.strip_prefix("sha256:"))
            .filter(|s| !s.is_empty())
        && remote_sha == current.manifest.digest
    {
        return Ok(GeoCheckOutcome::UpToDate(GeoUpToDate {
            id: source.id,
            repository: source.repository,
            etag,
            checked_at,
        }));
    }

    // Check available disk space BEFORE opening/writing temp file.
    DirBuilder::new().recursive(true).mode(0o700).create(root)?;
    if let Some(cap) = crate::storage::disk(root) {
        let required = record.size.saturating_add(crate::storage::RESERVE);
        ensure!(
            cap.available >= required,
            "недостаточно свободного места для загрузки базы GeoIP (требуется {} МиБ)",
            required.div_ceil(1 << 20)
        );
    }

    let mut path = Url::parse(&format!(
        "{}/{repository}/releases/download",
        dl_base.trim_end_matches('/')
    ))?;
    path.path_segments_mut()
        .map_err(|_| anyhow!("проверьте адрес источника GeoIP"))?
        .push(&release.version)
        .push(&source.asset);

    let mut response = github_response(
        &opts,
        fallback,
        &path,
        "application/octet-stream",
        None,
        record.size,
        enforce_github_hosts,
    )
    .await?;

    let staged = tempfile::Builder::new()
        .prefix(".geoip-next-")
        .tempfile_in(root)?;
    let mut output = tokio::fs::File::from_std(staged.reopen()?);
    let mut manifest = Manifest {
        repository: source.repository.clone(),
        asset: source.asset.clone(),
        version: release.version,
        updated_at: Utc::now(),
        digest: "0".repeat(64),
    };
    // Reserve the fixed-width digest field then stream directly to persistent storage.
    let mut header = serde_json::to_vec(&manifest)?;
    header.push(b'\n');
    output.write_all(&header).await?;
    let mut digest = Sha256::new();
    let mut size = 0;
    while let Some(chunk) = response.chunk().await? {
        size += chunk.len() as u64;
        ensure!(
            size <= record.size,
            "размер или SHA-256 базы не совпал с релизом GitHub"
        );
        digest.update(&chunk);
        output.write_all(&chunk).await?;
    }
    manifest.digest = hex::encode(digest.finalize());
    ensure!(
        size == record.size
            && record.digest.is_none_or(|digest| {
                digest.is_empty()
                    || digest.strip_prefix("sha256:") == Some(manifest.digest.as_str())
            }),
        "размер или SHA-256 базы не совпал с релизом GitHub"
    );
    let encoded = serde_json::to_vec(&manifest)?;
    ensure!(
        header.len() == encoded.len() + 1,
        "не удалось записать заголовок GeoIP"
    );
    output.seek(SeekFrom::Start(0)).await?;
    output.write_all(&encoded).await?;
    output.sync_all().await?;
    drop(output);
    let update = spawn_blocking(move || {
        let asset = Arc::new(load_asset(staged.path(), &source)?);
        Ok::<_, anyhow::Error>(GeoUpdate {
            source,
            asset,
            staged,
            etag,
            checked_at,
            diff: None,
            from_version: None,
        })
    })
    .await??;
    Ok(GeoCheckOutcome::Updated(update))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoStatus<'a> {
    id: &'a str,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_checked_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_attempt_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_update_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_error: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auto: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    frequency: Option<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    countries: Vec<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sites: Vec<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_diff: Option<&'a GeoDiff>,
    #[serde(skip_serializing_if = "slice_is_empty")]
    history: &'a [GeoUpdateHistoryEntry],
}

pub fn validate_sources(values: &[Value]) -> Result<Vec<GeoSource>> {
    let mut result = Vec::with_capacity(values.len());
    let mut ids = HashSet::new();
    for value in values {
        let mut source: GeoSource = GeoSource::deserialize(value)?;
        ensure!(
            source_id(&source.id) && ids.insert(source.id.clone()),
            "ID источников GeoIP должны быть уникальными"
        );
        let name = source.name.trim();
        ensure!(
            !name.is_empty() && name.chars().count() <= 100,
            "укажите название источника GeoIP до 100 символов"
        );
        source.name = name.to_owned();
        source.repository = github_url(&source.repository)?;
        ensure!(
            source
                .asset
                .strip_suffix(".dat")
                .is_some_and(|stem| asset_component(stem, 120)),
            "укажите имя файла базы GeoIP с расширением .dat"
        );
        if source.frequency == 0 {
            source.frequency = 24;
        }
        ensure!(
            matches!(source.frequency, 6 | 12 | 24 | 48 | 168),
            "интервал GeoIP доступен на 6, 12, 24, 48 или 168 часов"
        );
        result.push(source);
    }
    Ok(result)
}

fn source_id(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn asset_component(value: &str, max: usize) -> bool {
    let mut bytes = value.bytes();
    value.len() <= max
        && bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn github_url(value: &str) -> Result<String> {
    let error = || anyhow!("укажите репозиторий в формате https://github.com/owner/repo");
    let raw = value.trim();
    let (scheme, location) = raw.split_once("://").ok_or_else(error)?;
    ensure!(scheme.eq_ignore_ascii_case("https"), error());
    let path = location
        .strip_prefix("github.com/")
        .ok_or_else(error)?
        .trim_matches('/');
    let (owner, repository) = path.split_once('/').ok_or_else(error)?;
    ensure!(
        asset_component(owner, 100) && asset_component(repository, 100),
        error()
    );
    Ok(format!("https://github.com/{owner}/{repository}"))
}

struct CacheFile {
    size: u64,
    manifest: Manifest,
    reader: BufReader<File>,
}

fn open_cache(path: &Path) -> Result<CacheFile> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "база GeoIP должна быть обычным файлом");
    let mut reader = BufReader::with_capacity(MAX_HEADER as usize, file);
    let mut header = Vec::new();
    let header_size = reader
        .by_ref()
        .take(MAX_HEADER)
        .read_until(b'\n', &mut header)?;
    ensure!(
        header.ends_with(b"\n"),
        "не удалось прочитать заголовок базы GeoIP"
    );
    let manifest =
        serde_json::from_slice(&header).context("не удалось прочитать заголовок базы GeoIP")?;
    let size = metadata.len().saturating_sub(header_size as u64);
    ensure!(
        (1..=MAX_PAYLOAD).contains(&size),
        "не удалось прочитать файл GeoIP"
    );
    Ok(CacheFile {
        size,
        manifest,
        reader,
    })
}

fn load_asset(path: &Path, source: &GeoSource) -> Result<Asset> {
    let CacheFile {
        size,
        manifest,
        mut reader,
    } = open_cache(path)?;
    ensure!(
        manifest.repository == source.repository && manifest.asset == source.asset,
        "источник базы GeoIP изменился"
    );
    let data = {
        let mut buffer = vec![0; size as usize];
        reader
            .read_exact(&mut buffer)
            .context("не удалось прочитать файл GeoIP")?;
        ensure!(
            reader.fill_buf()?.is_empty(),
            "размер файла GeoIP изменился"
        );
        ensure!(
            matches_digest(Sha256::digest(&buffer), &manifest.digest),
            "не совпала контрольная сумма базы GeoIP"
        );
        parse_data(&manifest.asset, &buffer)?
    };
    Ok(Asset {
        manifest,
        size_bytes: size,
        data,
    })
}

fn parse_data(filename: &str, data: &[u8]) -> Result<Data> {
    let filename = filename.to_ascii_lowercase();
    if filename == "geosite.dat" || filename.starts_with("geosite-") || filename == "dlc.dat" {
        let groups = routehub_imports::geo_site(data).map_err(anyhow::Error::msg)?;
        let mut sites = HashMap::with_capacity(groups.len());
        for (key, domains) in groups {
            let mut group = DomainSet::default();
            for domain in domains {
                group
                    .add(&domain.domain, &domain.match_kind)
                    .map_err(anyhow::Error::msg)?;
            }
            sites.insert(key, Arc::new(group));
        }
        return Ok(Data::Sites(sites));
    }
    let groups = routehub_imports::geo_ip(data).map_err(anyhow::Error::msg)?;
    Ok(Data::Countries(
        groups
            .into_iter()
            .map(|(code, data)| (code, Arc::from(data)))
            .collect(),
    ))
}

fn matches_digest(digest: impl AsRef<[u8]>, expected: &str) -> bool {
    hex::encode(digest) == expected
}

fn copy_runtime_asset(source: &Path, destination: &Path, expected: &Manifest) -> Result<()> {
    let CacheFile {
        size,
        manifest,
        reader,
    } = open_cache(source)?;
    ensure!(
        manifest.repository == expected.repository
            && manifest.asset == expected.asset
            && manifest.version == expected.version
            && manifest.digest == expected.digest,
        "версия файла базы изменилась"
    );
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(destination)?;
    let mut writer = DigestWriter {
        file: &mut output,
        digest: Sha256::new(),
    };
    let written = io::copy(&mut reader.take(MAX_PAYLOAD + 1), &mut writer)?;
    ensure!(
        written == size && matches_digest(writer.digest.finalize(), &manifest.digest),
        "не совпала контрольная сумма или размер базы"
    );
    output.sync_all()?;
    Ok(())
}

struct DigestWriter<'a> {
    file: &'a mut File,
    digest: Sha256,
}

impl Write for DigestWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.file.write(bytes)?;
        self.digest.update(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use routehub_policy::{Config, Destination, Rule};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const PREFIX: &[u8] = b"\x0a\x0e\x0a\x02RU\x12\x08\x0a\x04\xcb\x00\x71\x00\x10\x18";
    const PREFIX_V2: &[u8] = b"\x0a\x0e\x0a\x02US\x12\x08\x0a\x04\xc6\x33\x64\x00\x10\x18";

    #[test]
    fn go_cache_is_verified_and_staged_without_changing_source() {
        let directory = tempfile::tempdir().unwrap();
        let source = json!({"id":"example","name":" Test ","repository":"https://github.com/example/db/","asset":"geoip.dat"});
        let legacy = directory.path().join("geoip");
        fs::create_dir(&legacy).unwrap();
        let path = legacy.join("example.cache");
        let manifest = json!({"repository":"https://github.com/example/db","asset":"geoip.dat","version":"2025","updatedAt":"2025-01-01T00:00:00Z","digest":hex::encode(Sha256::digest(PREFIX))});
        let mut bytes = serde_json::to_vec(&manifest).unwrap();
        bytes.push(b'\n');
        bytes.extend(PREFIX);
        fs::write(&path, &bytes).unwrap();

        let cache = GeoCache::load(directory.path(), &[source]).unwrap();
        let status = serde_json::to_value(cache.status()).unwrap();
        assert_eq!(status[0]["countries"], json!(["RU"]));
        assert_eq!(status[0]["version"], "2025");
        assert_eq!(status[0]["sizeBytes"], PREFIX.len() as u64);
        let mut options = Options::default();
        cache.apply_options(&mut options);
        let config = Config {
            rules: vec![Rule {
                name: "IPv4".into(),
                geo_ip: "ru".into(),
                geo_source: "example".into(),
                target: "@block".into(),
                ..Rule::default()
            }],
            ..Config::default()
        };
        let policy = routehub_policy::compile(&config, &options).unwrap();
        let destination = Destination {
            host: "203.0.113.4".into(),
            network: "tcp".into(),
            port: 443,
            ..Destination::default()
        };
        assert_eq!(policy.evaluate(&destination).unwrap().target, "@block");
        assert_eq!(
            policy.xray_rules_with_assets("", |id| cache.runtime_filename(id))[0]["ip"],
            json!(["ext:example.dat:RU"])
        );

        let plan = crate::config::Plan::default();
        let runtime =
            crate::xray::compile_runtime(&plan, false, &policy, &HashMap::new(), &cache).unwrap();
        assert_eq!(
            runtime.json["routing"]["rules"][0]["ip"],
            json!(["ext:example.dat:RU"])
        );
        let first = runtime.write(directory.path(), &cache, None).unwrap();
        let second = runtime
            .write(directory.path(), &cache, Some(&first))
            .unwrap();
        let files = || {
            fs::read_dir(directory.path())
                .unwrap()
                .flatten()
                .filter(|entry| entry.file_name().to_string_lossy().starts_with("xray-geo-"))
                .count()
        };
        assert_eq!(files(), 1);
        drop(first);
        assert_eq!(files(), 1);
        drop(second);
        assert_eq!(files(), 0);
    }

    #[tokio::test]
    async fn geo_etag_304_digest_match_digest_none_and_shared_repo_batch() {
        let dir = tempfile::tempdir().unwrap();
        let sources = vec![
            json!({"id":"rkn-ips","name":"RKN IP","repository":"https://github.com/example/rkn","asset":"geoip.dat","frequency":24,"auto":true}),
            json!({"id":"rkn-alt","name":"RKN Alt","repository":"https://github.com/example/rkn","asset":"geoip-alt.dat","frequency":24,"auto":true}),
        ];
        // Pre-populate alpha.4-compatible rkn-ips.cache (NO state.json yet!)
        let geo_dir = dir.path().join("geoip");
        fs::create_dir_all(&geo_dir).unwrap();
        let sha_v1 = hex::encode(Sha256::digest(PREFIX));
        let manifest = json!({
            "repository":"https://github.com/example/rkn",
            "asset":"geoip.dat",
            "version":"2026.01",
            "updatedAt":"2025-01-01T00:00:00Z",
            "digest": sha_v1,
        });
        let mut raw = serde_json::to_vec(&manifest).unwrap();
        raw.push(b'\n');
        raw.extend(PREFIX);
        fs::write(geo_dir.join("rkn-ips.cache"), &raw).unwrap();

        let api_hits = Arc::new(AtomicUsize::new(0));
        let dl_hits = Arc::new(AtomicUsize::new(0));
        let api_hits_srv = Arc::clone(&api_hits);
        let dl_hits_srv = Arc::clone(&dl_hits);
        let sha_v1_srv = sha_v1.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");

        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let has_etag = req.lines().any(|l| {
                    l.to_ascii_lowercase()
                        .starts_with("if-none-match: \"v1-etag\"")
                });

                if path == "/repos/example/rkn/releases/latest" {
                    api_hits_srv.fetch_add(1, Ordering::SeqCst);
                    if has_etag {
                        let resp = "HTTP/1.1 304 Not Modified\r\nETag: \"v1-etag\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        sock.write_all(resp.as_bytes()).await.unwrap();
                    } else {
                        // rkn-ips has matching digest -> UpToDate (0 downloads!)
                        // rkn-alt has digest: null -> must download normally!
                        let body = json!({
                            "tag_name": "2026.01",
                            "assets": [
                                {"name": "geoip.dat", "size": PREFIX.len(), "digest": format!("sha256:{sha_v1_srv}")},
                                {"name": "geoip-alt.dat", "size": PREFIX_V2.len(), "digest": null}
                            ]
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nETag: \"v1-etag\"\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        sock.write_all(resp.as_bytes()).await.unwrap();
                    }
                } else if path == "/example/rkn/releases/download/2026.01/geoip-alt.dat" {
                    dl_hits_srv.fetch_add(1, Ordering::SeqCst);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        PREFIX_V2.len()
                    );
                    sock.write_all(hdr.as_bytes()).await.unwrap();
                    sock.write_all(PREFIX_V2).await.unwrap();
                } else {
                    sock.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                }
            }
        });

        let cache = GeoCache::load(dir.path(), &sources).unwrap();
        let ids = cache.source_ids();
        assert_eq!(ids, vec!["rkn-ips", "rkn-alt"]);

        // Pass 1: 1 shared API call for BOTH sources; rkn-ips skipped via sha256 match, rkn-alt downloaded (digest=None).
        let batch = cache
            .prepare_batch_with_bases(&ids, None, &base, &base, false, false)
            .await
            .unwrap();
        assert_eq!(api_hits.load(Ordering::SeqCst), 1);
        assert_eq!(dl_hits.load(Ordering::SeqCst), 1);
        assert_eq!(batch.up_to_date.len(), 1);
        assert_eq!(batch.up_to_date[0].id, "rkn-ips");
        assert_eq!(batch.updates.len(), 1);
        assert_eq!(batch.updates[0].id(), "rkn-alt");
        assert!(batch.failures.is_empty());

        let next = batch.candidate(&cache).unwrap();
        let installed = batch.install(&cache).unwrap();
        for item in installed {
            item.commit();
        }
        next.persist_sync_state_if_changed(&cache);

        // Pass 2: Both have matching ETag -> 1 shared API call returning 304 Not Modified, 0 downloads!
        let reloaded = GeoCache::load(dir.path(), &sources).unwrap();
        assert!(reloaded.due_updates(Utc::now()).is_empty());
        let batch2 = reloaded
            .prepare_batch_with_bases(&ids, None, &base, &base, false, false)
            .await
            .unwrap();
        assert_eq!(api_hits.load(Ordering::SeqCst), 2);
        assert_eq!(dl_hits.load(Ordering::SeqCst), 1);
        assert_eq!(batch2.up_to_date.len(), 2);
        assert!(batch2.updates.is_empty());
        assert!(batch2.failures.is_empty());

        // Verify rollback restores previous cache on drop!
        let orig_bytes = fs::read(geo_dir.join("rkn-alt.cache")).unwrap();
        let next2 = batch2.candidate(&reloaded).unwrap();
        next2.persist_sync_state_if_changed(&reloaded);
        assert_eq!(fs::read(geo_dir.join("rkn-alt.cache")).unwrap(), orig_bytes);

        server.abort();
    }

    #[test]
    fn geo_batch_install_rolls_back_all_on_drop_without_commit() {
        let dir = tempfile::tempdir().unwrap();
        let sources = vec![
            json!({"id":"s1","name":"S1","repository":"https://github.com/example/rkn","asset":"geoip.dat","frequency":24,"auto":true}),
            json!({"id":"s2","name":"S2","repository":"https://github.com/example/rkn","asset":"geoip2.dat","frequency":24,"auto":true}),
        ];
        let geo_dir = dir.path().join("geoip");
        fs::create_dir_all(&geo_dir).unwrap();
        let make_cache = |asset_name: &str, payload: &[u8]| -> Vec<u8> {
            let m = json!({
                "repository":"https://github.com/example/rkn",
                "asset": asset_name,
                "version":"v1",
                "updatedAt":"2025-01-01T00:00:00Z",
                "digest": hex::encode(Sha256::digest(payload)),
            });
            let mut b = serde_json::to_vec(&m).unwrap();
            b.push(b'\n');
            b.extend(payload);
            b
        };
        let orig_s1 = make_cache("geoip.dat", PREFIX);
        fs::write(geo_dir.join("s1.cache"), &orig_s1).unwrap();
        let cache = GeoCache::load(dir.path(), &sources).unwrap();

        let stage_update = |src: &GeoSource, payload: &[u8]| -> GeoUpdate {
            let mut tmp = tempfile::Builder::new()
                .prefix(".geoip-next-")
                .tempfile_in(&geo_dir)
                .unwrap();
            tmp.write_all(&make_cache(&src.asset, payload)).unwrap();
            tmp.as_file().sync_all().unwrap();
            let asset = Arc::new(load_asset(tmp.path(), src).unwrap());
            GeoUpdate {
                source: src.clone(),
                asset,
                staged: tmp,
                etag: None,
                checked_at: Utc::now(),
                diff: None,
                from_version: None,
            }
        };
        let batch = GeoBatch {
            updates: vec![
                stage_update(&cache.sources[0], PREFIX_V2),
                stage_update(&cache.sources[1], PREFIX_V2),
            ],
            up_to_date: Vec::new(),
            failures: Vec::new(),
            rollbacks: Vec::new(),
        };
        {
            let installed = batch.install(&cache).unwrap();
            assert_eq!(installed.len(), 2);
            assert!(geo_dir.join("s2.cache").exists());
            assert_ne!(fs::read(geo_dir.join("s1.cache")).unwrap(), orig_s1);
            // Drop without commit -> full rollback!
        }
        assert_eq!(fs::read(geo_dir.join("s1.cache")).unwrap(), orig_s1);
        assert!(!geo_dir.join("s2.cache").exists());
    }

    #[test]
    fn geo_status_reports_failed_on_error_and_ignores_stale_sync_state_sources() {
        let dir = tempfile::tempdir().unwrap();
        let sources = vec![
            json!({"id":"rkn-ips","name":"RKN IP","repository":"https://github.com/example/rkn","asset":"geoip.dat","frequency":24,"auto":true}),
        ];
        let cache = GeoCache::load(dir.path(), &sources).unwrap();
        let now = Utc::now();
        let batch = GeoBatch {
            updates: Vec::new(),
            up_to_date: vec![GeoUpToDate {
                id: "removed-src".into(),
                repository: "https://github.com/example/rkn".into(),
                etag: Some("\"old\"".into()),
                checked_at: now,
            }],
            failures: vec![
                (
                    "rkn-ips".into(),
                    "https://github.com/example/rkn".into(),
                    "timeout".into(),
                    now,
                ),
                (
                    "rkn-ips".into(),
                    "https://github.com/other/repo".into(),
                    "wrong-repo".into(),
                    now,
                ),
                (
                    "deleted-src".into(),
                    "https://github.com/example/rkn".into(),
                    "stale".into(),
                    now,
                ),
            ],
            rollbacks: Vec::new(),
        };
        let next = batch.candidate(&cache).unwrap();
        // Deleted or repo-mismatched entries must NOT be resurrected in sync_state
        assert!(!next.sync_state.contains_key("removed-src"));
        assert!(!next.sync_state.contains_key("deleted-src"));
        assert_eq!(
            next.sync_state["rkn-ips"].last_error.as_deref(),
            Some("timeout")
        );
        assert_eq!(next.sync_state["rkn-ips"].consecutive_failures, 1);

        // Status emits "failed" when last_error is present
        let status = serde_json::to_value(next.status()).unwrap();
        assert_eq!(status[0]["status"], "failed");
        assert_eq!(status[0]["lastError"], "timeout");
    }

    #[test]
    fn dlc_dat_is_parsed_as_geosite() {
        // Minimal GeoSiteList protobuf: field 1 (entry) -> field 1 (country_code="CN"),
        // field 2 (domain) -> field 1 (type=3 Full), field 2 (value="example.cn")
        let domain_msg = b"\x08\x03\x12\x0aexample.cn";
        let mut site_entry = Vec::new();
        site_entry.extend_from_slice(b"\x0a\x02CN");
        site_entry.push(0x12);
        site_entry.push(domain_msg.len() as u8);
        site_entry.extend_from_slice(domain_msg);
        let mut list = Vec::new();
        list.push(0x0a);
        list.push(site_entry.len() as u8);
        list.extend_from_slice(&site_entry);

        let parsed = parse_data("dlc.dat", &list).unwrap();
        assert!(matches!(parsed, Data::Sites(map) if map.contains_key("CN")));
    }

    fn encode_varint(mut n: usize, out: &mut Vec<u8>) {
        loop {
            let mut b = (n & 0x7f) as u8;
            n >>= 7;
            if n != 0 {
                b |= 0x80;
            }
            out.push(b);
            if n == 0 {
                break;
            }
        }
    }

    fn encode_geoip_dat(groups: &[(&str, &[(u8, u8, u8, u8, u8)])]) -> Vec<u8> {
        let mut list = Vec::new();
        for (code, cidrs) in groups {
            let mut entry = Vec::new();
            // field 1: country_code (string)
            entry.push(0x0a);
            encode_varint(code.len(), &mut entry);
            entry.extend_from_slice(code.as_bytes());
            // field 2: cidr (embedded message: field 1 ip bytes, field 2 prefix varint)
            for &(a, b, c, d, prefix) in *cidrs {
                let cidr_msg = [0x0a, 4, a, b, c, d, 0x10, prefix];
                entry.push(0x12);
                encode_varint(cidr_msg.len(), &mut entry);
                entry.extend_from_slice(&cidr_msg);
            }
            list.push(0x0a);
            encode_varint(entry.len(), &mut list);
            list.extend_from_slice(&entry);
        }
        list
    }

    #[test]
    fn geo_per_tag_diff_shrink_guard_304_history_preservation_and_force_bypass() {
        let dir = tempfile::tempdir().unwrap();
        let sources = vec![
            json!({"id":"src-shrink","name":"Shrink","repository":"https://github.com/example/rkn","asset":"geoip.dat","frequency":24,"auto":true}),
            json!({"id":"src-healthy","name":"Healthy","repository":"https://github.com/example/rkn","asset":"geoip2.dat","frequency":24,"auto":true}),
        ];
        let geo_dir = dir.path().join("geoip");
        fs::create_dir_all(&geo_dir).unwrap();

        let make_cache_bytes = |asset_name: &str, version: &str, payload: &[u8]| -> Vec<u8> {
            let m = json!({
                "repository":"https://github.com/example/rkn",
                "asset": asset_name,
                "version": version,
                "updatedAt":"2025-01-01T00:00:00Z",
                "digest": hex::encode(Sha256::digest(payload)),
            });
            let mut b = serde_json::to_vec(&m).unwrap();
            b.push(b'\n');
            b.extend(payload);
            b
        };

        // Initial src-shrink has 120 CIDRs under tag RU; src-healthy has 10 CIDRs under tag US.
        let initial_120: Vec<(u8, u8, u8, u8, u8)> =
            (0..120_u8).map(|i| (198, 51, 100, i, 32)).collect();
        let shrunk_40: Vec<(u8, u8, u8, u8, u8)> =
            (0..40_u8).map(|i| (198, 51, 100, i, 32)).collect();
        let healthy_v1: Vec<(u8, u8, u8, u8, u8)> =
            (0..10_u8).map(|i| (203, 0, 113, i, 32)).collect();
        let healthy_v2: Vec<(u8, u8, u8, u8, u8)> =
            (2..15_u8).map(|i| (203, 0, 113, i, 32)).collect(); // removed 2 (0,1), added 5 (10..15)

        let shrink_v1_dat = encode_geoip_dat(&[("RU", &initial_120)]);
        let shrink_v2_dat = encode_geoip_dat(&[("RU", &shrunk_40)]);
        let healthy_v1_dat = encode_geoip_dat(&[("US", &healthy_v1)]);
        let healthy_v2_dat = encode_geoip_dat(&[("US", &healthy_v2)]);

        fs::write(
            geo_dir.join("src-shrink.cache"),
            make_cache_bytes("geoip.dat", "v1", &shrink_v1_dat),
        )
        .unwrap();
        fs::write(
            geo_dir.join("src-healthy.cache"),
            make_cache_bytes("geoip2.dat", "v1", &healthy_v1_dat),
        )
        .unwrap();

        let mut init_states = HashMap::new();
        init_states.insert(
            "src-shrink".to_owned(),
            GeoSourceSyncState {
                etag: Some("\"etag-v1\"".into()),
                source_repo: Some("https://github.com/example/rkn".into()),
                ..Default::default()
            },
        );
        save_sync_state(&geo_dir, &init_states).unwrap();

        let cache = GeoCache::load(dir.path(), &sources).unwrap();

        let stage =
            |src: &GeoSource, version: &str, payload: &[u8], etag: Option<&str>| -> GeoUpdate {
                let mut tmp = tempfile::Builder::new()
                    .prefix(".geoip-next-")
                    .tempfile_in(&geo_dir)
                    .unwrap();
                tmp.write_all(&make_cache_bytes(&src.asset, version, payload))
                    .unwrap();
                tmp.as_file().sync_all().unwrap();
                let asset = Arc::new(load_asset(tmp.path(), src).unwrap());
                GeoUpdate {
                    source: src.clone(),
                    asset,
                    staged: tmp,
                    etag: etag.map(str::to_owned),
                    checked_at: Utc::now(),
                    diff: None,
                    from_version: None,
                }
            };

        // 1. Non-forced batch: src-shrink drops 120 -> 40 (>50%) => rejected; src-healthy applies!
        let mut batch = GeoBatch {
            updates: vec![
                stage(
                    &cache.sources[0],
                    "v2-bad",
                    &shrink_v2_dat,
                    Some("\"etag-v2\""),
                ),
                stage(
                    &cache.sources[1],
                    "v2",
                    &healthy_v2_dat,
                    Some("\"etag-v2\""),
                ),
            ],
            up_to_date: Vec::new(),
            failures: Vec::new(),
            rollbacks: Vec::new(),
        };
        batch.apply_shrink_guard(&cache, &[], &[], false);
        assert_eq!(batch.updates.len(), 1);
        assert_eq!(batch.updates[0].id(), "src-healthy");
        assert_eq!(batch.rollbacks.len(), 1);
        assert_eq!(batch.rollbacks[0].id, "src-shrink");

        let next = batch.candidate(&cache).unwrap();
        // Healthy source updated with exact per-tag diff (+5, -2, total=13, prevTotal=10)
        assert_eq!(next.assets["src-healthy"].manifest.version, "v2");
        assert_eq!(
            next.sync_state["src-healthy"].last_diff,
            Some(GeoDiff {
                added: 5,
                removed: 2,
                total: 13,
                prev_total: 10,
            })
        );
        assert_eq!(next.sync_state["src-healthy"].history.len(), 1);
        assert_eq!(next.sync_state["src-healthy"].history[0].outcome, "applied");

        // Shrunk source kept old asset v1 AND kept old etag "\"etag-v1\"" (NOT "\"etag-v2\""!)
        assert_eq!(next.assets["src-shrink"].manifest.version, "v1");
        assert_eq!(
            next.sync_state["src-shrink"].etag.as_deref(),
            Some("\"etag-v1\"")
        );
        assert!(next.sync_state["src-shrink"].last_error.is_some());
        assert_eq!(next.sync_state["src-shrink"].history.len(), 1);
        assert_eq!(
            next.sync_state["src-shrink"].history[0].outcome,
            "rolledBack"
        );
        assert_eq!(next.sync_state["src-shrink"].history[0].removed, 80);

        // 2. Subsequent 304 (up_to_date) MUST preserve last_diff and history!
        let batch_304 = GeoBatch {
            updates: Vec::new(),
            up_to_date: vec![GeoUpToDate {
                id: "src-healthy".into(),
                repository: "https://github.com/example/rkn".into(),
                etag: Some("\"etag-v2\"".into()),
                checked_at: Utc::now(),
            }],
            failures: Vec::new(),
            rollbacks: Vec::new(),
        };
        let after_304 = batch_304.candidate(&next).unwrap();
        assert_eq!(
            after_304.sync_state["src-healthy"].last_diff,
            Some(GeoDiff {
                added: 5,
                removed: 2,
                total: 13,
                prev_total: 10,
            })
        );
        assert_eq!(after_304.sync_state["src-healthy"].history.len(), 1);
        assert_eq!(
            after_304.sync_state["src-healthy"].history[0].outcome,
            "applied"
        );

        // 3. Active rule tag becoming empty triggers shrink guard even when total >= 50%!
        let active_rules = vec![Rule {
            name: "US Rule".into(),
            geo_ip: "US".into(),
            geo_source: "src-healthy".into(),
            target: "direct".into(),
            ..Rule::default()
        }];
        let tag_dropped_dat = encode_geoip_dat(&[("DE", &healthy_v2)]); // US tag vanished, same entry count
        let mut batch_missing_tag = GeoBatch {
            updates: vec![stage(
                &cache.sources[1],
                "v3-no-us",
                &tag_dropped_dat,
                Some("\"etag-v3\""),
            )],
            up_to_date: Vec::new(),
            failures: Vec::new(),
            rollbacks: Vec::new(),
        };
        batch_missing_tag.apply_shrink_guard(&after_304, &active_rules, &[], false);
        assert!(batch_missing_tag.updates.is_empty());
        assert_eq!(batch_missing_tag.rollbacks.len(), 1);
        assert!(batch_missing_tag.rollbacks[0].error.contains("US"));

        // 4. force=true bypasses shrink guard and applies src-shrink v2-bad
        let mut forced = GeoBatch {
            updates: vec![stage(
                &cache.sources[0],
                "v2-bad",
                &shrink_v2_dat,
                Some("\"etag-v2\""),
            )],
            up_to_date: Vec::new(),
            failures: Vec::new(),
            rollbacks: Vec::new(),
        };
        forced.apply_shrink_guard(&after_304, &[], &[], true);
        assert_eq!(forced.updates.len(), 1);
        assert!(forced.rollbacks.is_empty());
        let after_forced = forced.candidate(&after_304).unwrap();
        assert_eq!(after_forced.assets["src-shrink"].manifest.version, "v2-bad");
        assert_eq!(after_forced.sync_state["src-shrink"].history.len(), 2);
        assert_eq!(
            after_forced.sync_state["src-shrink"].history[0].outcome,
            "applied"
        );
        assert_eq!(
            after_forced.sync_state["src-shrink"].history[1].outcome,
            "rolledBack"
        );

        // Verify JSON camelCase output on GeoStatus
        let status_json = serde_json::to_value(after_forced.status()).unwrap();
        assert_eq!(status_json[0]["lastDiff"]["prevTotal"], 120);
        assert_eq!(status_json[0]["lastDiff"]["total"], 40);
        assert_eq!(status_json[0]["lastDiff"]["removed"], 80);
        assert_eq!(status_json[0]["history"][0]["toVersion"], "v2-bad");
        assert_eq!(status_json[0]["history"][0]["fromVersion"], "v1");
    }
}
