use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use erust_cas::{
    CasError, CasStore, ERUST_DIR, TreeEntry, atomic_write_replace, clear_readonly_if_needed,
    diff_manifests, hash_bytes, is_excluded_component, is_link_or_reparse, resolve_no_reparse_path,
    scan_dir_manifest, truncate_utf8, validate_workspace_relative_path,
};
use erust_ledger::{Ledger, LedgerError, LedgerEvent, NewLedgerEntry};
use serde::{Deserialize, Serialize};
use similar::{ChangeTag, TextDiff};
use thiserror::Error;

pub const TX_DIR: &str = "tx";
pub const META_FILE: &str = "meta.json";
pub const STAGE_DIR: &str = "stage";

const BINARY_CHECK_LEN: usize = 8 * 1024;

static TX_ID_COUNTER: AtomicU64 = AtomicU64::new(0);

pub type Result<T> = std::result::Result<T, StageError>;

#[derive(Debug, Error)]
pub enum StageError {
    #[error("a transaction is already active: '{tx_id}'")]
    TransactionAlreadyActive { tx_id: String },

    #[error("multiple active transactions found ({}); store is inconsistent", ids.join(", "))]
    MultipleActiveTransactions { ids: Vec<String> },

    #[error("transaction not found: '{tx_id}'")]
    TransactionNotFound { tx_id: String },

    #[error("transaction '{tx_id}' is not active (status: {status})")]
    TransactionNotActive { tx_id: String, status: TxStatus },

    #[error("invalid transaction id '{tx_id}'")]
    InvalidTxId { tx_id: String },

    #[error("unsafe path '{path}': {reason}")]
    UnsafePath { path: String, reason: String },

    #[error(
        "staged tree hash changed after verification (expected {expected}, actual {actual}); re-run verify"
    )]
    StageModifiedAfterVerify { expected: String, actual: String },

    #[error("{0}")]
    WorkspaceConflict(Box<WorkspaceConflict>),

    #[error("staging directory missing for transaction '{tx_id}': '{path}'")]
    StageMissing { tx_id: String, path: PathBuf },

    #[error("ledger not found at '{path}'; run `erust init` first")]
    LedgerNotFound { path: PathBuf },

    #[error("background staging worker panicked")]
    WorkerPanicked,

    #[error("CAS error: {0}")]
    Cas(#[from] CasError),

    #[error("ledger error: {0}")]
    Ledger(#[from] LedgerError),

    #[error("system clock error: {0}")]
    Clock(#[from] std::time::SystemTimeError),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceConflict {
    pub tx_id: String,
    pub pre_tree_hash: String,
    pub live_tree_hash: String,
    pub changed_files: Vec<String>,
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
}

impl fmt::Display for WorkspaceConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "workspace conflict on commit for '{}': live workspace changed since tx begin (pre={}, live={}, changed={})",
            self.tx_id,
            self.pre_tree_hash,
            self.live_tree_hash,
            self.changed_files.join(", ")
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxStatus {
    Active,
    Verified,
    Committed,
    Aborted,
    Rejected,
}

impl TxStatus {
    pub fn is_open(self) -> bool {
        matches!(self, Self::Active | Self::Verified)
    }
}

impl fmt::Display for TxStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Active => "active",
            Self::Verified => "verified",
            Self::Committed => "committed",
            Self::Aborted => "aborted",
            Self::Rejected => "rejected",
        };
        f.write_str(label)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxMeta {
    pub tx_id: String,
    pub status: TxStatus,
    pub created_ms: u128,
    pub pre_tree_hash: String,
    pub post_tree_hash: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileChangeKind {
    Added,
    Modified,
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiff {
    pub path: String,
    pub kind: FileChangeKind,
    pub is_binary: bool,
    pub lines_added: usize,
    pub lines_deleted: usize,
    pub unified_diff: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageDiff {
    pub tx_id: String,
    pub pre_tree_hash: String,
    pub stage_tree_hash: String,
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
    pub files: Vec<FileDiff>,
    pub total_lines_added: usize,
    pub total_lines_deleted: usize,
}

impl StageDiff {
    pub fn changed_file_count(&self) -> usize {
        self.added.len() + self.modified.len() + self.deleted.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxCommitReport {
    pub meta: TxMeta,
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
}

/// Returns the path to `.erust/tx/<tx_id>`.
pub fn tx_dir(root: &Path, tx_id: &str) -> Result<PathBuf> {
    validate_tx_id(tx_id)?;
    Ok(root.join(ERUST_DIR).join(TX_DIR).join(tx_id))
}

/// Returns the path to `.erust/tx/<tx_id>/stage`.
pub fn stage_dir(root: &Path, tx_id: &str) -> Result<PathBuf> {
    Ok(tx_dir(root, tx_id)?.join(STAGE_DIR))
}

/// Returns the path to `.erust/tx/<tx_id>/meta.json`.
pub fn meta_path(root: &Path, tx_id: &str) -> Result<PathBuf> {
    Ok(tx_dir(root, tx_id)?.join(META_FILE))
}

/// Loads `meta.json` for `tx_id`.
pub fn load_tx_meta(root: &Path, tx_id: &str) -> Result<TxMeta> {
    let path = meta_path(root, tx_id)?;
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            return Err(StageError::TransactionNotFound {
                tx_id: tx_id.to_owned(),
            });
        }
        Err(source) => return Err(StageError::Io { path, source }),
    };
    Ok(serde_json::from_slice(&bytes)?)
}

/// Atomically updates the persisted status in `meta.json` for `tx_id`.
pub fn set_tx_status(root: &Path, tx_id: &str, status: TxStatus) -> Result<TxMeta> {
    let mut meta = load_tx_meta(root, tx_id)?;
    meta.status = status;
    write_meta_atomic(&meta_path(root, tx_id)?, &meta)?;
    Ok(meta)
}

/// Returns the single open (`Active` or `Verified`) transaction in `root`, if any.
pub fn active_tx(root: &Path) -> Result<Option<TxMeta>> {
    let tx_root = root.join(ERUST_DIR).join(TX_DIR);
    let entries = match fs::read_dir(&tx_root) {
        Ok(entries) => entries,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(StageError::Io {
                path: tx_root,
                source,
            });
        }
    };

    let mut open = Vec::new();
    for item in entries {
        let item = item.map_err(|source| StageError::Io {
            path: tx_root.clone(),
            source,
        })?;
        let candidate_meta = item.path().join(META_FILE);
        if !candidate_meta.is_file() {
            continue;
        }
        let bytes = fs::read(&candidate_meta).map_err(|source| StageError::Io {
            path: candidate_meta.clone(),
            source,
        })?;
        let meta: TxMeta = serde_json::from_slice(&bytes)?;
        if meta.status.is_open() {
            open.push(meta);
        }
    }

    match open.len() {
        0 => Ok(None),
        1 => Ok(open.into_iter().next()),
        _ => {
            let mut ids: Vec<String> = open.into_iter().map(|m| m.tx_id).collect();
            ids.sort();
            Err(StageError::MultipleActiveTransactions { ids })
        }
    }
}

/// Begins a new isolated CoW transaction by snapshotting the live workspace and
/// populating `.erust/tx/<tx_id>/stage/` with `reflink_or_copy`.
pub fn tx_begin(root: &Path, description: &str) -> Result<TxMeta> {
    let store = CasStore::open(root)?;
    let ledger = Ledger::open(root);
    if !ledger.path().exists() {
        return Err(StageError::LedgerNotFound {
            path: ledger.path().to_path_buf(),
        });
    }

    if let Some(existing) = active_tx(root)? {
        return Err(StageError::TransactionAlreadyActive {
            tx_id: existing.tx_id,
        });
    }

    let pre_manifest = store.snapshot_dir(root)?;
    let created_ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let tx_root = root.join(ERUST_DIR).join(TX_DIR);
    create_dir_all(&tx_root)?;

    let tx_id = generate_unique_tx_id(&tx_root, created_ms, &pre_manifest.tree_hash);
    let tx_path = tx_root.join(&tx_id);
    let stage_path = tx_path.join(STAGE_DIR);

    let setup_result = (|| -> Result<TxMeta> {
        create_dir_all(&stage_path)?;

        let mut copy_pairs = Vec::with_capacity(pre_manifest.entries.len());
        let mut created_dirs = BTreeSet::new();
        for entry in &pre_manifest.entries {
            let src = safe_join(root, &entry.path)?;
            let dst = safe_join(&stage_path, &entry.path)?;
            if let Some(parent) = dst.parent()
                && created_dirs.insert(parent.to_path_buf())
            {
                create_dir_all(parent)?;
            }
            copy_pairs.push((src, dst));
        }

        if copy_pairs.len() < 16 {
            for (src, dst) in &copy_pairs {
                reflink_copy::reflink_or_copy(src, dst).map_err(|source| StageError::Io {
                    path: dst.clone(),
                    source,
                })?;
            }
        } else {
            let workers = std::thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(4)
                .clamp(2, 8)
                .min(copy_pairs.len());
            let chunk_size = copy_pairs.len().div_ceil(workers);
            let results: Vec<Result<()>> = std::thread::scope(|scope| {
                let handles: Vec<_> = copy_pairs
                    .chunks(chunk_size)
                    .map(|chunk| {
                        scope.spawn(move || -> Result<()> {
                            for (src, dst) in chunk {
                                reflink_copy::reflink_or_copy(src, dst).map_err(|source| {
                                    StageError::Io {
                                        path: dst.clone(),
                                        source,
                                    }
                                })?;
                            }
                            Ok(())
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or(Err(StageError::WorkerPanicked)))
                    .collect()
            });
            for res in results {
                res?;
            }
        }

        let safe_desc = truncate_utf8(&sanitize_log_text(description), 256);
        let meta = TxMeta {
            tx_id: tx_id.clone(),
            status: TxStatus::Active,
            created_ms,
            pre_tree_hash: pre_manifest.tree_hash.clone(),
            post_tree_hash: None,
            description: safe_desc.clone(),
        };
        write_meta_atomic(&tx_path.join(META_FILE), &meta)?;

        ledger.append(NewLedgerEntry {
            tx_id: Some(tx_id.clone()),
            event: LedgerEvent::TxBegin,
            pre_tree_hash: Some(pre_manifest.tree_hash.clone()),
            post_tree_hash: None,
            summary: safe_desc,
        })?;

        Ok(meta)
    })();

    if let Err(err) = setup_result {
        let _ = fs::remove_dir_all(&tx_path);
        return Err(err);
    }

    setup_result
}

/// Scans `stage/` in memory and computes added/modified/deleted files,
/// binary detection, line counts, and unified text diffs against `pre_tree_hash`.
pub fn tx_diff(root: &Path, tx_id: &str) -> Result<StageDiff> {
    let store = CasStore::open(root)?;
    let meta = load_tx_meta(root, tx_id)?;
    if !meta.status.is_open() {
        return Err(StageError::TransactionNotActive {
            tx_id: meta.tx_id,
            status: meta.status,
        });
    }

    let stage_path = stage_dir(root, tx_id)?;
    if !stage_path.is_dir() {
        return Err(StageError::StageMissing {
            tx_id: meta.tx_id,
            path: stage_path,
        });
    }

    let pre_manifest = store.get_manifest(&meta.pre_tree_hash)?;
    let stage_manifest = scan_dir_manifest(&stage_path)?;
    let tree_diff = diff_manifests(&pre_manifest, &stage_manifest);

    let pre_map: BTreeMap<&str, &TreeEntry> = pre_manifest
        .entries
        .iter()
        .map(|e| (e.path.as_str(), e))
        .collect();

    let mut change_list: Vec<(&str, FileChangeKind)> = Vec::with_capacity(
        tree_diff.added.len() + tree_diff.modified.len() + tree_diff.deleted.len(),
    );
    for path in &tree_diff.added {
        change_list.push((path.as_str(), FileChangeKind::Added));
    }
    for path in &tree_diff.modified {
        change_list.push((path.as_str(), FileChangeKind::Modified));
    }
    for path in &tree_diff.deleted {
        change_list.push((path.as_str(), FileChangeKind::Deleted));
    }
    change_list.sort_by_key(|(path, _)| *path);

    let mut files = Vec::with_capacity(change_list.len());
    let mut total_lines_added = 0usize;
    let mut total_lines_deleted = 0usize;

    for (path, kind) in change_list {
        let old_bytes = match kind {
            FileChangeKind::Added => Vec::new(),
            FileChangeKind::Modified | FileChangeKind::Deleted => {
                let base_entry = pre_map[path];
                store.get_blob(&base_entry.blake3)?
            }
        };
        let new_bytes = match kind {
            FileChangeKind::Deleted => Vec::new(),
            FileChangeKind::Added | FileChangeKind::Modified => {
                let (staged_file, _) = resolve_no_reparse_path(&stage_path, path)?;
                fs::read(&staged_file).map_err(|source| StageError::Io {
                    path: staged_file,
                    source,
                })?
            }
        };

        let file_diff = compute_file_diff(path, kind, &old_bytes, &new_bytes);
        total_lines_added += file_diff.lines_added;
        total_lines_deleted += file_diff.lines_deleted;
        files.push(file_diff);
    }

    Ok(StageDiff {
        tx_id: meta.tx_id,
        pre_tree_hash: meta.pre_tree_hash,
        stage_tree_hash: stage_manifest.tree_hash,
        added: tree_diff.added,
        modified: tree_diff.modified,
        deleted: tree_diff.deleted,
        files,
        total_lines_added,
        total_lines_deleted,
    })
}

/// Commits the staged delta atomically into the live workspace after an OCC check.
pub fn tx_commit(root: &Path, tx_id: &str, force: bool) -> Result<TxCommitReport> {
    tx_commit_checked(root, tx_id, force, None)
}

/// Commits the staged delta atomically after checking OCC and optionally verifying that
/// `stage/`'s `tree_hash` still matches `expected_stage_tree_hash` (closing verify→commit TOCTOU).
pub fn tx_commit_checked(
    root: &Path,
    tx_id: &str,
    force: bool,
    expected_stage_tree_hash: Option<&str>,
) -> Result<TxCommitReport> {
    let store = CasStore::open(root)?;
    let ledger = Ledger::open(root);
    if !ledger.path().exists() {
        return Err(StageError::LedgerNotFound {
            path: ledger.path().to_path_buf(),
        });
    }

    let mut meta = load_tx_meta(root, tx_id)?;
    if !meta.status.is_open() {
        return Err(StageError::TransactionNotActive {
            tx_id: meta.tx_id,
            status: meta.status,
        });
    }

    let stage_path = stage_dir(root, tx_id)?;
    if !stage_path.is_dir() {
        return Err(StageError::StageMissing {
            tx_id: meta.tx_id,
            path: stage_path,
        });
    }

    let pre_manifest = store.get_manifest(&meta.pre_tree_hash)?;
    // Perform OCC check in memory so uncommitted live edits are never persisted to CAS on conflict.
    let live_manifest = scan_dir_manifest(root)?;
    if live_manifest.tree_hash != meta.pre_tree_hash && !force {
        let conflict = diff_manifests(&pre_manifest, &live_manifest);
        let mut changed_files = Vec::with_capacity(
            conflict.added.len() + conflict.modified.len() + conflict.deleted.len(),
        );
        changed_files.extend(conflict.added.iter().cloned());
        changed_files.extend(conflict.modified.iter().cloned());
        changed_files.extend(conflict.deleted.iter().cloned());
        changed_files.sort();
        changed_files.dedup();

        return Err(StageError::WorkspaceConflict(Box::new(WorkspaceConflict {
            tx_id: meta.tx_id,
            pre_tree_hash: meta.pre_tree_hash,
            live_tree_hash: live_manifest.tree_hash,
            changed_files,
            added: conflict.added,
            modified: conflict.modified,
            deleted: conflict.deleted,
        })));
    }

    let post_manifest = store.snapshot_dir(&stage_path)?;
    if let Some(expected) = expected_stage_tree_hash
        && post_manifest.tree_hash != expected
    {
        return Err(StageError::StageModifiedAfterVerify {
            expected: expected.to_owned(),
            actual: post_manifest.tree_hash,
        });
    }

    let delta = diff_manifests(&pre_manifest, &post_manifest);

    // Pre-validate every staged source and live destination (plus ancestor dirs) against
    // unsafe path syntax and symlink/junction/reparse-point swaps before mutating anything.
    for rel in &delta.deleted {
        resolve_no_reparse_path(root, rel)?;
    }
    for rel in delta.added.iter().chain(delta.modified.iter()) {
        resolve_no_reparse_path(&stage_path, rel)?;
        resolve_no_reparse_path(root, rel)?;
    }

    let post_map: BTreeMap<&str, &TreeEntry> = post_manifest
        .entries
        .iter()
        .map(|e| (e.path.as_str(), e))
        .collect();

    // Process deletions first so file<->directory transitions apply cleanly.
    for rel in &delta.deleted {
        let (dst, _) = resolve_no_reparse_path(root, rel)?;
        if let Ok(dst_meta) = fs::symlink_metadata(&dst) {
            if is_link_or_reparse(&dst_meta) {
                return Err(CasError::ReparsePointRejected { path: dst }.into());
            }
            clear_readonly_if_needed(&dst, &dst_meta);
        }
        match fs::remove_file(&dst) {
            Ok(()) => {}
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => return Err(StageError::Io { path: dst, source }),
        }
        prune_empty_parents(&dst, root);
    }

    for rel in delta.added.iter().chain(delta.modified.iter()) {
        let entry = post_map[rel.as_str()];
        let bytes = store.get_blob(&entry.blake3)?;
        let (dst, _) = resolve_no_reparse_path(root, rel)?;
        atomic_write_replace(&dst, &bytes, entry.executable)?;
    }

    meta.status = TxStatus::Committed;
    meta.post_tree_hash = Some(post_manifest.tree_hash.clone());
    write_meta_atomic(&meta_path(root, tx_id)?, &meta)?;

    let summary = format!(
        "commit {} (+{} ~{} -{})",
        meta.description,
        delta.added.len(),
        delta.modified.len(),
        delta.deleted.len()
    );
    ledger.append(NewLedgerEntry {
        tx_id: Some(meta.tx_id.clone()),
        event: LedgerEvent::TxCommit,
        pre_tree_hash: Some(meta.pre_tree_hash.clone()),
        post_tree_hash: Some(post_manifest.tree_hash),
        summary,
    })?;

    fs::remove_dir_all(&stage_path).map_err(|source| StageError::Io {
        path: stage_path,
        source,
    })?;

    Ok(TxCommitReport {
        meta,
        added: delta.added,
        modified: delta.modified,
        deleted: delta.deleted,
    })
}

/// Aborts an active transaction, removing `stage/` and leaving the live workspace untouched.
pub fn tx_abort(root: &Path, tx_id: &str) -> Result<TxMeta> {
    let ledger = Ledger::open(root);
    if !ledger.path().exists() {
        return Err(StageError::LedgerNotFound {
            path: ledger.path().to_path_buf(),
        });
    }

    let mut meta = load_tx_meta(root, tx_id)?;
    if !meta.status.is_open() {
        return Err(StageError::TransactionNotActive {
            tx_id: meta.tx_id,
            status: meta.status,
        });
    }

    let stage_path = stage_dir(root, tx_id)?;
    if stage_path.exists() {
        fs::remove_dir_all(&stage_path).map_err(|source| StageError::Io {
            path: stage_path,
            source,
        })?;
    }

    meta.status = TxStatus::Aborted;
    write_meta_atomic(&meta_path(root, tx_id)?, &meta)?;

    ledger.append(NewLedgerEntry {
        tx_id: Some(meta.tx_id.clone()),
        event: LedgerEvent::TxAbort,
        pre_tree_hash: Some(meta.pre_tree_hash.clone()),
        post_tree_hash: None,
        summary: format!("abort {}", meta.description),
    })?;

    Ok(meta)
}

fn generate_unique_tx_id(tx_root: &Path, created_ms: u128, pre_tree_hash: &str) -> String {
    let short_hash = &pre_tree_hash[..8];
    let first = format!("{created_ms}-{short_hash}");
    if !tx_root.join(&first).exists() {
        return first;
    }

    loop {
        let seq = TX_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
        let salt = hash_bytes(format!("{created_ms}:{pre_tree_hash}:{seq}").as_bytes());
        let candidate = format!("{created_ms}-{}", &salt[..8]);
        if !tx_root.join(&candidate).exists() {
            return candidate;
        }
    }
}

fn validate_tx_id(tx_id: &str) -> Result<()> {
    if tx_id.is_empty()
        || tx_id.contains('/')
        || tx_id.contains('\\')
        || tx_id.contains(':')
        || tx_id.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(StageError::InvalidTxId {
            tx_id: tx_id.to_owned(),
        });
    }
    let mut components = Path::new(tx_id).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(StageError::InvalidTxId {
            tx_id: tx_id.to_owned(),
        }),
    }
}

fn safe_join(base: &Path, rel_path: &str) -> Result<PathBuf> {
    let normalized = validate_workspace_relative_path(rel_path).map_err(|err| match err {
        CasError::UnsafePath { path, reason } => StageError::UnsafePath { path, reason },
        other => StageError::Cas(other),
    })?;
    let mut result = base.to_path_buf();
    for segment in normalized.split('/') {
        result.push(segment);
    }
    Ok(result)
}

fn compute_file_diff(
    path: &str,
    kind: FileChangeKind,
    old_bytes: &[u8],
    new_bytes: &[u8],
) -> FileDiff {
    if is_binary_bytes(old_bytes) || is_binary_bytes(new_bytes) {
        return FileDiff {
            path: path.to_owned(),
            kind,
            is_binary: true,
            lines_added: 0,
            lines_deleted: 0,
            unified_diff: None,
        };
    }

    let (Ok(old_text), Ok(new_text)) = (
        std::str::from_utf8(old_bytes),
        std::str::from_utf8(new_bytes),
    ) else {
        return FileDiff {
            path: path.to_owned(),
            kind,
            is_binary: true,
            lines_added: 0,
            lines_deleted: 0,
            unified_diff: None,
        };
    };

    let diff = TextDiff::from_lines(old_text, new_text);
    let mut lines_added = 0usize;
    let mut lines_deleted = 0usize;
    for change in diff.iter_all_changes() {
        match change.tag() {
            ChangeTag::Insert => lines_added += 1,
            ChangeTag::Delete => lines_deleted += 1,
            ChangeTag::Equal => {}
        }
    }

    let old_header = match kind {
        FileChangeKind::Added => "/dev/null".to_owned(),
        FileChangeKind::Modified | FileChangeKind::Deleted => format!("a/{path}"),
    };
    let new_header = match kind {
        FileChangeKind::Deleted => "/dev/null".to_owned(),
        FileChangeKind::Added | FileChangeKind::Modified => format!("b/{path}"),
    };

    let unified = diff
        .unified_diff()
        .context_radius(3)
        .header(&old_header, &new_header)
        .to_string();
    let unified_diff = if unified.is_empty() {
        None
    } else {
        Some(unified)
    };

    FileDiff {
        path: path.to_owned(),
        kind,
        is_binary: false,
        lines_added,
        lines_deleted,
        unified_diff,
    }
}

fn is_binary_bytes(bytes: &[u8]) -> bool {
    let sample_len = bytes.len().min(BINARY_CHECK_LEN);
    bytes[..sample_len].contains(&0)
}

fn write_meta_atomic(path: &Path, meta: &TxMeta) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(meta)?;
    atomic_write_replace(path, &bytes, false)?;
    Ok(())
}

fn prune_empty_parents(file_path: &Path, root: &Path) {
    let mut current = file_path.parent();
    while let Some(dir) = current {
        if dir == root || !dir.starts_with(root) {
            break;
        }
        if dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_excluded_component)
        {
            break;
        }
        match fs::remove_dir(dir) {
            Ok(()) => current = dir.parent(),
            Err(_) => break,
        }
    }
}

fn sanitize_log_text(input: &str) -> String {
    input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn create_dir_all(path: &Path) -> Result<()> {
    fs::create_dir_all(path).map_err(|source| StageError::Io {
        path: path.to_path_buf(),
        source,
    })
}
