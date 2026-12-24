use anyhow::{Context, Result, ensure};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs,
    io::{self, BufWriter, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::SystemTime,
};
use tempfile::{Builder, NamedTempFile};

const MAX_PLAN_BYTES: u64 = 4 << 20;
const MAX_INDEX_BYTES: u64 = 1 << 20;
const MAX_REVISIONS: usize = 6;
const INDEX_FILE: &str = "index.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct RevisionMeta {
    pub seq: u64,
    pub token: String,
    pub at: String,
    pub by: String,
    pub note: String,
    pub changes: usize,
    pub result: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct RevisionIndex {
    pub next: u64,
    pub active: RevisionMeta,
    pub entries: Vec<RevisionMeta>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub config_hash: String,
}

pub fn stage(path: &Path, value: &impl Serialize) -> Result<NamedTempFile> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let available = crate::storage::disk(dir)
        .context("не удалось проверить свободное место")?
        .available;
    let budget = available
        .saturating_sub(crate::storage::RESERVE)
        .min(MAX_PLAN_BYTES);
    ensure!(
        budget > 0,
        "не хватает свободного места для сохранения RouteHub"
    );
    let mut temp = Builder::new().prefix(".routehub-plan-").tempfile_in(dir)?;
    {
        let mut limited = BoundedWrite {
            output: BufWriter::new(temp.as_file_mut()),
            remaining: budget,
        };
        serde_json::to_writer(&mut limited, value)?;
        limited.write_all(b"\n")?;
        limited.flush()?;
    }
    temp.as_file().sync_all()?;
    Ok(temp)
}

struct BoundedWrite<W> {
    output: W,
    remaining: u64,
}

impl<W: Write> Write for BoundedWrite<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(io::Error::other(
                "не хватает свободного места или превышен размер конфигурации",
            ));
        }
        let written = self.output.write(bytes)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

pub fn revision_path(dir: &Path, id: &str) -> Result<PathBuf> {
    ensure!(
        id.len() == 32
            && id
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        "некорректная ревизия"
    );
    Ok(dir.join(format!("{id}.json")))
}

pub fn read_revision(path: &Path) -> Result<Option<crate::config::Plan>> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    let Ok(file) = file else {
        return Ok(None);
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 || meta.len() > MAX_PLAN_BYTES {
        return Ok(None);
    }
    Ok(Some(serde_json::from_reader(
        file.take(MAX_PLAN_BYTES + 1),
    )?))
}

pub fn ensure_revisions_dir(dir: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    if let Err(err) = builder.create(dir)
        && err.kind() != std::io::ErrorKind::AlreadyExists
    {
        return Err(err.into());
    }
    let meta = fs::symlink_metadata(dir)?;
    ensure!(
        meta.is_dir() && meta.permissions().mode() & 0o077 == 0,
        "некорректный каталог ревизий"
    );
    Ok(())
}

pub fn archive(dir: &Path, id: &str, current: &impl Serialize) -> Result<PathBuf> {
    ensure_revisions_dir(dir)?;
    let path = revision_path(dir, id)?;
    stage(&path, current)?
        .persist_noclobber(&path)
        .context("не удалось сохранить предыдущую ревизию")?;
    Ok(path)
}

pub fn config_fingerprint(config_path: &Path, plan: &crate::config::Plan) -> String {
    let mut hash = Sha256::new();
    if let Ok(bytes) = fs::read(config_path) {
        hash.update(&bytes);
    } else if let Ok(bytes) = serde_json::to_vec(plan) {
        hash.update(&bytes);
    }
    hex::encode(hash.finalize())
}

fn scan_revision_files(dir: &Path) -> Vec<(SystemTime, String, PathBuf, u64)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut revisions = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(id) = path.file_stem().and_then(|v| v.to_str()) else {
            continue;
        };
        if path.extension().and_then(|v| v.to_str()) != Some("json")
            || revision_path(dir, id).is_err()
        {
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && meta.is_file()
            && meta.permissions().mode() & 0o077 == 0
            && meta.len() <= MAX_PLAN_BYTES
            && let Ok(time) = meta.modified()
        {
            revisions.push((time, id.to_owned(), path, meta.len()));
        }
    }
    revisions
}

pub fn read_index(dir: &Path) -> Result<Option<RevisionIndex>> {
    let path = dir.join(INDEX_FILE);
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    let Ok(file) = file else {
        return Ok(None);
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 || meta.len() > MAX_INDEX_BYTES {
        return Ok(None);
    }
    Ok(serde_json::from_reader(file.take(MAX_INDEX_BYTES + 1)).ok())
}

pub fn write_index(dir: &Path, index: &RevisionIndex) -> Result<()> {
    ensure_revisions_dir(dir)?;
    let path = dir.join(INDEX_FILE);
    stage(&path, index)?
        .persist(&path)
        .map_err(|error| error.error)
        .context("не удалось сохранить индекс ревизий")?;
    Ok(())
}

fn sync_entries_with_disk(dir: &Path, entries: &mut Vec<RevisionMeta>) {
    let files: HashSet<String> = scan_revision_files(dir)
        .into_iter()
        .map(|(_, id, _, _)| id)
        .collect();
    entries.retain(|entry| files.contains(&entry.token));
    entries.sort_unstable_by(|a, b| b.seq.cmp(&a.seq).then_with(|| b.token.cmp(&a.token)));
}

pub fn fallback_revision_number(dir: &Path) -> u64 {
    if let Ok(Some(existing)) = read_index(dir)
        && existing.active.seq > 0
    {
        return existing.active.seq;
    }
    scan_revision_files(dir).len() as u64 + 1
}

pub fn init_index(
    dir: &Path,
    config_path: &Path,
    plan: &crate::config::Plan,
    token: &str,
) -> Result<RevisionIndex> {
    let hash = config_fingerprint(config_path, plan);
    let now = Utc::now().to_rfc3339();
    if let Some(mut index) = read_index(dir)?
        && index.active.seq > 0
    {
        sync_entries_with_disk(dir, &mut index.entries);
        let max_archived = index.entries.iter().map(|e| e.seq).max().unwrap_or(0);
        if index.next <= index.active.seq.max(max_archived) {
            index.next = index.active.seq.max(max_archived) + 1;
        }
        let unchanged = index.config_hash.is_empty() || index.config_hash == hash;
        if unchanged {
            index.active.token = token.to_owned();
            if index.active.at.is_empty() {
                index.active.at = now;
            }
            if index.active.by.is_empty() {
                index.active.by = "RouteHub".into();
            }
            if index.active.note.is_empty() {
                index.active.note = "Активная конфигурация".into();
            }
            if index.active.result.is_empty() {
                index.active.result = "ok".into();
            }
            index.config_hash = hash;
        } else {
            let seq = index.next;
            index.next = seq + 1;
            index.active = RevisionMeta {
                seq,
                token: token.to_owned(),
                at: now,
                by: "RouteHub".into(),
                note: "Конфигурация обновлена вне панели".into(),
                changes: 1,
                result: "ok".into(),
            };
            index.config_hash = hash;
        }
        write_index(dir, &index)?;
        return Ok(index);
    }

    let mut existing = scan_revision_files(dir);
    existing.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut entries = Vec::with_capacity(existing.len());
    for (idx, (mtime, id, _, _)) in existing.into_iter().enumerate() {
        entries.push(RevisionMeta {
            seq: (idx + 1) as u64,
            token: id,
            at: chrono::DateTime::<Utc>::from(mtime).to_rfc3339(),
            by: "RouteHub".into(),
            note: "Сохранена перед заменой плана маршрутизации".into(),
            changes: 0,
            result: "ok".into(),
        });
    }
    entries.reverse();
    let active_seq = entries.len() as u64 + 1;
    let index = RevisionIndex {
        next: active_seq + 1,
        active: RevisionMeta {
            seq: active_seq,
            token: token.to_owned(),
            at: now,
            by: "RouteHub".into(),
            note: "Активная конфигурация".into(),
            changes: 0,
            result: "ok".into(),
        },
        entries,
        config_hash: hash,
    };
    write_index(dir, &index)?;
    Ok(index)
}

pub fn record_commit(
    dir: &Path,
    config_path: &Path,
    new_plan: &crate::config::Plan,
    new_token: &str,
    by: String,
    note: String,
    changes: usize,
    result: String,
) -> Result<RevisionIndex> {
    let mut index = match read_index(dir)? {
        Some(existing) if existing.active.seq > 0 => existing,
        _ => init_index(dir, config_path, new_plan, new_token)?,
    };
    let archived = index.active.clone();
    if !archived.token.is_empty() && archived.token != new_token {
        index.entries.retain(|entry| entry.token != archived.token);
        index.entries.insert(0, archived);
    }
    let seq = index.next.max(index.active.seq + 1);
    index.next = seq + 1;
    index.active = RevisionMeta {
        seq,
        token: new_token.to_owned(),
        at: Utc::now().to_rfc3339(),
        by,
        note,
        changes,
        result,
    };
    index.config_hash = config_fingerprint(config_path, new_plan);
    prune_with_index(dir, Some(&index));
    sync_entries_with_disk(dir, &mut index.entries);
    write_index(dir, &index)?;
    Ok(index)
}

pub fn refresh_config_hash(dir: &Path, config_path: &Path, plan: &crate::config::Plan) {
    if let Ok(Some(mut index)) = read_index(dir) {
        index.config_hash = config_fingerprint(config_path, plan);
        let _ = write_index(dir, &index);
    }
}

pub fn resolve_revision_path(dir: &Path, reference: &str) -> Result<PathBuf> {
    if let Ok(path) = revision_path(dir, reference) {
        return Ok(path);
    }
    let trimmed = reference.trim();
    let seq_str = trimmed
        .strip_prefix('r')
        .or_else(|| trimmed.strip_prefix('R'))
        .unwrap_or(trimmed);
    let seq: u64 = seq_str
        .parse()
        .ok()
        .filter(|value| *value > 0)
        .context("некорректная ревизия")?;
    let index = read_index(dir)?.context("ревизия недоступна")?;
    let entry = index
        .entries
        .iter()
        .find(|entry| entry.seq == seq)
        .context("ревизия недоступна")?;
    revision_path(dir, &entry.token)
}

pub fn prune(dir: &Path) {
    let index = read_index(dir).ok().flatten();
    prune_with_index(dir, index.as_ref());
}

fn sorted_revisions(
    dir: &Path,
    index: Option<&RevisionIndex>,
) -> Vec<(Option<u64>, SystemTime, PathBuf, u64)> {
    let seq_by_token: std::collections::HashMap<&str, u64> = index
        .map(|idx| {
            idx.entries
                .iter()
                .map(|entry| (entry.token.as_str(), entry.seq))
                .collect()
        })
        .unwrap_or_default();
    let mut revisions: Vec<_> = scan_revision_files(dir)
        .into_iter()
        .map(|(time, id, path, len)| {
            let seq = seq_by_token.get(id.as_str()).copied();
            (seq, time, path, len)
        })
        .collect();
    revisions.sort_unstable_by(|a, b| {
        match (a.0, b.0) {
            (Some(sa), Some(sb)) => sb.cmp(&sa),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => b.1.cmp(&a.1),
        }
        .then_with(|| b.1.cmp(&a.1))
        .then_with(|| b.2.cmp(&a.2))
    });
    revisions
}

pub fn prunable_bytes(dir: &Path, keep: usize) -> u64 {
    let index = read_index(dir).ok().flatten();
    sorted_revisions(dir, index.as_ref())
        .into_iter()
        .skip(keep)
        .map(|(_, _, _, len)| len)
        .sum()
}

pub fn prune_keep(dir: &Path, keep: usize) -> Result<u64> {
    let mut index = read_index(dir).ok().flatten();
    let revisions = sorted_revisions(dir, index.as_ref());
    let mut freed = 0_u64;
    for (_, _, path, len) in revisions.into_iter().skip(keep) {
        if fs::remove_file(&path).is_ok() {
            freed = freed.saturating_add(len);
        }
    }
    if let Some(ref mut idx) = index {
        let before = serde_json::to_vec(&idx.entries).ok();
        sync_entries_with_disk(dir, &mut idx.entries);
        let changed = before.as_deref() != serde_json::to_vec(&idx.entries).ok().as_deref();
        if freed > 0 || changed {
            write_index(dir, idx)?;
        }
    }
    Ok(freed)
}

fn prune_with_index(dir: &Path, index: Option<&RevisionIndex>) {
    let revisions = sorted_revisions(dir, index);
    let mut total = 0_u64;
    for (index, (_, _, path, length)) in revisions.into_iter().enumerate() {
        total = total.saturating_add(length);
        if index >= MAX_REVISIONS || total > MAX_PLAN_BYTES * 2 {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_file_preserves_old_data_until_commit() {
        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("config.json");
        fs::write(&config, b"before").unwrap();
        {
            let pending = stage(&config, &[1, 2]).unwrap();
            assert_eq!(
                pending.as_file().metadata().unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(fs::read(&config).unwrap(), b"before");
        }
        assert_eq!(fs::read(&config).unwrap(), b"before");
        stage(&config, &[1, 2]).unwrap().persist(&config).unwrap();
        assert_eq!(fs::read(&config).unwrap(), b"[1,2]\n");
    }

    #[test]
    fn sequential_revisions_bootstrap_reuse_and_resolve() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        let rev_dir = dir.path().join("revisions");
        let plan = crate::config::Plan::default();
        stage(&config_path, &plan)
            .unwrap()
            .persist(&config_path)
            .unwrap();

        let tok_old = "00000000000000000000000000000001";
        let tok_mid = "00000000000000000000000000000002";
        let p_old = archive(&rev_dir, tok_old, &plan).unwrap();
        let p_mid = archive(&rev_dir, tok_mid, &plan).unwrap();
        let old_time = std::time::SystemTime::now() - std::time::Duration::from_secs(2);
        fs::OpenOptions::new()
            .write(true)
            .open(&p_old)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
        assert!(p_old.exists() && p_mid.exists());

        let tok_cur = "00000000000000000000000000000003";
        let idx = init_index(&rev_dir, &config_path, &plan, tok_cur).unwrap();
        assert_eq!(idx.active.seq, 3);
        assert_eq!(idx.next, 4);
        assert_eq!(idx.entries.len(), 2);
        assert_eq!(idx.entries[0].token, tok_mid);
        assert_eq!(idx.entries[0].seq, 2);
        assert_eq!(idx.entries[1].token, tok_old);
        assert_eq!(idx.entries[1].seq, 1);
        assert_eq!(
            fs::metadata(rev_dir.join(INDEX_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Restart with unchanged config.json reuses active.seq with a new token.
        let tok_restart = "00000000000000000000000000000004";
        let idx_restarted = init_index(&rev_dir, &config_path, &plan, tok_restart).unwrap();
        assert_eq!(idx_restarted.active.seq, 3);
        assert_eq!(idx_restarted.active.token, tok_restart);
        assert_eq!(idx_restarted.next, 4);

        // Commit allocates r4 and archives r3.
        archive(&rev_dir, tok_restart, &plan).unwrap();
        let mut next_plan = plan.clone();
        next_plan.default_target = "@block".into();
        stage(&config_path, &next_plan)
            .unwrap()
            .persist(&config_path)
            .unwrap();
        let tok_commit = "00000000000000000000000000000005";
        let idx_committed = record_commit(
            &rev_dir,
            &config_path,
            &next_plan,
            tok_commit,
            "Панель".into(),
            "Обновлены правила".into(),
            1,
            "ok".into(),
        )
        .unwrap();
        assert_eq!(idx_committed.active.seq, 4);
        assert_eq!(idx_committed.next, 5);
        assert_eq!(idx_committed.entries[0].seq, 3);
        assert_eq!(idx_committed.entries[0].token, tok_restart);

        // Lookup by token, rN, RN, and N.
        assert_eq!(resolve_revision_path(&rev_dir, tok_old).unwrap(), p_old);
        assert_eq!(resolve_revision_path(&rev_dir, "r1").unwrap(), p_old);
        assert_eq!(resolve_revision_path(&rev_dir, "R2").unwrap(), p_mid);
        assert_eq!(
            resolve_revision_path(&rev_dir, "3").unwrap(),
            rev_dir.join(format!("{tok_restart}.json"))
        );
        assert!(resolve_revision_path(&rev_dir, "r4").is_err());

        // External edit to config.json bumps seq on next startup.
        let mut external = next_plan.clone();
        external.default_target = "direct".into();
        stage(&config_path, &external)
            .unwrap()
            .persist(&config_path)
            .unwrap();
        let tok_ext = "00000000000000000000000000000006";
        let idx_ext = init_index(&rev_dir, &config_path, &external, tok_ext).unwrap();
        assert_eq!(idx_ext.active.seq, 5);
        assert_eq!(idx_ext.next, 6);
    }

    #[test]
    fn prune_orders_tracked_revisions_by_seq_even_if_older_seq_has_newer_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let rev_dir = dir.path().join("revisions");
        let plan = crate::config::Plan::default();
        let tokens: Vec<String> = (1..=8).map(|i| format!("{i:032x}")).collect();
        for tok in &tokens[..7] {
            archive(&rev_dir, tok, &plan).unwrap();
        }
        // Give token 1 a strictly newer mtime than tokens 2..=7 without relying on clock sleeps.
        let older_time = std::time::SystemTime::now() - std::time::Duration::from_secs(5);
        for tok in &tokens[1..7] {
            let path = revision_path(&rev_dir, tok).unwrap();
            fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(older_time)
                .unwrap();
        }
        fs::remove_file(revision_path(&rev_dir, &tokens[0]).unwrap()).unwrap();
        archive(&rev_dir, &tokens[0], &plan).unwrap();

        let entries: Vec<RevisionMeta> = (1..=7)
            .rev()
            .map(|seq| RevisionMeta {
                seq: seq as u64,
                token: tokens[seq - 1].clone(),
                ..Default::default()
            })
            .collect();
        let index = RevisionIndex {
            next: 9,
            active: RevisionMeta {
                seq: 8,
                token: tokens[7].clone(),
                ..Default::default()
            },
            entries,
            config_hash: String::new(),
        };
        write_index(&rev_dir, &index).unwrap();

        prune(&rev_dir);
        assert!(
            !revision_path(&rev_dir, &tokens[0]).unwrap().exists(),
            "lowest seq=1 should be pruned despite newer mtime"
        );
        for tok in &tokens[1..7] {
            assert!(
                revision_path(&rev_dir, tok).unwrap().exists(),
                "newer seq {tok} should be retained"
            );
        }

        // prune_keep(3) retains only the 3 newest archived revisions and updates index.json.
        let freed = prune_keep(&rev_dir, 3).unwrap();
        assert!(freed > 0);
        for tok in &tokens[1..4] {
            assert!(!revision_path(&rev_dir, tok).unwrap().exists());
        }
        for tok in &tokens[4..7] {
            assert!(revision_path(&rev_dir, tok).unwrap().exists());
        }
        let updated_idx = read_index(&rev_dir).unwrap().unwrap();
        assert_eq!(updated_idx.entries.len(), 3);
        assert_eq!(updated_idx.entries[0].seq, 7);
        assert_eq!(updated_idx.entries[2].seq, 5);
    }
}
