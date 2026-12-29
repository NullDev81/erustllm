use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, Metadata, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const ERUST_DIR: &str = ".erust";
pub const OBJECTS_DIR: &str = "objects";
pub const MANIFESTS_DIR: &str = "manifests";
pub const LOCK_FILE: &str = "lock";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub type Result<T> = std::result::Result<T, CasError>;

#[derive(Debug, Error)]
pub enum CasError {
    #[error("invalid blake3 hash '{hash}': expected 64 lowercase hex characters")]
    InvalidHash { hash: String },

    #[error("blob not found in store: {hash}")]
    BlobNotFound { hash: String },

    #[error("blob corruption detected: expected {expected}, actual {actual}")]
    BlobCorrupted { expected: String, actual: String },

    #[error("manifest not found in store: {hash}")]
    ManifestNotFound { hash: String },

    #[error("manifest corruption detected for {expected}: computed {actual}")]
    ManifestCorrupted { expected: String, actual: String },

    #[error("snapshot directory is not a directory: {path}")]
    NotADirectory { path: PathBuf },

    #[error("workspace lock '{path}' is already held by another erust process")]
    WorkspaceLocked { path: PathBuf },

    #[error("symlink or reparse point '{path}' escapes root '{root}' (target: '{target}')")]
    SymlinkEscape {
        path: PathBuf,
        target: PathBuf,
        root: PathBuf,
    },

    #[error("symlink or reparse point '{path}' is not permitted here")]
    ReparsePointRejected { path: PathBuf },

    #[error("symlink '{path}' points into excluded directory (target: '{target}')")]
    ExcludedSymlinkTarget { path: PathBuf, target: PathBuf },

    #[error("invalid or dangling symlink '{path}': {source}")]
    InvalidSymlink {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("unsafe relative path '{path}': {reason}")]
    UnsafePath { path: String, reason: String },

    #[error("path is not valid UTF-8: {path}")]
    NonUtf8Path { path: PathBuf },

    #[error("path '{path}' is not inside snapshot root '{root}'")]
    PathOutsideRoot { path: PathBuf, root: PathBuf },

    #[error("background snapshot worker panicked")]
    WorkerPanicked,

    #[error("directory walk failed: {0}")]
    Walk(#[from] ignore::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeEntry {
    pub path: String,
    pub blake3: String,
    pub size: u64,
    pub executable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeManifest {
    pub tree_hash: String,
    pub entries: Vec<TreeEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeDiff {
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutResult {
    pub hash: String,
    pub created: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotResult {
    pub manifest: TreeManifest,
    pub new_blobs: u64,
    pub deduplicated_blobs: u64,
}

/// Exclusive non-blocking OS file lock on `<workspace>/.erust/lock`.
///
/// Uses `.read(true).write(true).create(true)` (never append-only) so Windows
/// `LockFileEx` and POSIX `flock`/`fcntl` behave consistently. The lock is
/// released automatically when this guard is dropped.
#[derive(Debug)]
pub struct WorkspaceLock {
    path: PathBuf,
    _file: File,
}

impl WorkspaceLock {
    /// Acquires an exclusive non-blocking lock on `<root>/.erust/lock`.
    /// Call this once at CLI/server entry boundaries around mutating operations.
    pub fn acquire(root: &Path) -> Result<Self> {
        let erust_dir = root.join(ERUST_DIR);
        if !erust_dir.is_dir() {
            return Err(CasError::NotADirectory { path: erust_dir });
        }
        let path = erust_dir.join(LOCK_FILE);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|source| CasError::Io {
                path: path.clone(),
                source,
            })?;

        match file.try_lock() {
            Ok(()) => Ok(Self { path, _file: file }),
            Err(TryLockError::WouldBlock) => Err(CasError::WorkspaceLocked { path }),
            Err(TryLockError::Error(source)) => Err(CasError::Io { path, source }),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[derive(Debug, Clone)]
pub struct CasStore {
    root: PathBuf,
}

impl CasStore {
    /// Initializes `.erust/`, `.erust/objects/`, and `.erust/manifests/` idempotently.
    pub fn init(root: &Path) -> Result<Self> {
        let erust_dir = root.join(ERUST_DIR);
        let objects_dir = erust_dir.join(OBJECTS_DIR);
        let manifests_dir = erust_dir.join(MANIFESTS_DIR);

        create_dir_all(&objects_dir)?;
        create_dir_all(&manifests_dir)?;

        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    /// Opens an existing store rooted at `root`.
    pub fn open(root: &Path) -> Result<Self> {
        let store = Self {
            root: root.to_path_buf(),
        };
        let objects_dir = store.objects_dir();
        let manifests_dir = store.manifests_dir();
        if !objects_dir.is_dir() || !manifests_dir.is_dir() {
            return Err(CasError::NotADirectory {
                path: store.erust_dir(),
            });
        }
        Ok(store)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn erust_dir(&self) -> PathBuf {
        self.root.join(ERUST_DIR)
    }

    pub fn objects_dir(&self) -> PathBuf {
        self.erust_dir().join(OBJECTS_DIR)
    }

    pub fn manifests_dir(&self) -> PathBuf {
        self.erust_dir().join(MANIFESTS_DIR)
    }

    pub fn object_path(&self, hash: &str) -> Result<PathBuf> {
        validate_hash(hash)?;
        Ok(self.objects_dir().join(&hash[..2]).join(hash))
    }

    pub fn manifest_path(&self, tree_hash: &str) -> Result<PathBuf> {
        validate_hash(tree_hash)?;
        Ok(self.manifests_dir().join(format!("{tree_hash}.json")))
    }

    /// Stores `bytes` under its BLAKE3 digest using an atomic temp-file write + rename.
    /// Skips writing if the object already exists.
    pub fn put_blob(&self, bytes: &[u8]) -> Result<String> {
        self.put_blob_tracked(bytes).map(|r| r.hash)
    }

    /// Stores `bytes` and reports whether a new blob was written (`created == true`)
    /// or deduplicated against an existing blob (`created == false`).
    pub fn put_blob_tracked(&self, bytes: &[u8]) -> Result<PutResult> {
        let hash = hash_bytes(bytes);
        let path = self.object_path(&hash)?;
        let created = atomic_write_if_absent(&path, bytes)?;
        Ok(PutResult { hash, created })
    }

    /// Reads the blob for `hash` and re-verifies its BLAKE3 digest to detect corruption.
    pub fn get_blob(&self, hash: &str) -> Result<Vec<u8>> {
        let path = self.object_path(hash)?;
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                return Err(CasError::BlobNotFound {
                    hash: hash.to_owned(),
                });
            }
            Err(source) => return Err(CasError::Io { path, source }),
        };

        let actual = hash_bytes(&bytes);
        if actual != hash {
            return Err(CasError::BlobCorrupted {
                expected: hash.to_owned(),
                actual,
            });
        }

        Ok(bytes)
    }

    /// Loads and integrity-checks a persisted `TreeManifest` by `tree_hash`.
    pub fn get_manifest(&self, tree_hash: &str) -> Result<TreeManifest> {
        let path = self.manifest_path(tree_hash)?;
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                return Err(CasError::ManifestNotFound {
                    hash: tree_hash.to_owned(),
                });
            }
            Err(source) => return Err(CasError::Io { path, source }),
        };

        let manifest: TreeManifest = serde_json::from_slice(&bytes)?;
        let computed = compute_tree_hash(&manifest.entries)?;
        if computed != tree_hash || manifest.tree_hash != tree_hash {
            return Err(CasError::ManifestCorrupted {
                expected: tree_hash.to_owned(),
                actual: computed,
            });
        }

        Ok(manifest)
    }

    /// Snapshots `dir` into the store and persists `.erust/manifests/<tree_hash>.json`.
    pub fn snapshot_dir(&self, dir: &Path) -> Result<TreeManifest> {
        self.snapshot_dir_with_stats(dir).map(|r| r.manifest)
    }

    /// Snapshots `dir` and returns the persisted manifest along with blob deduplication counts.
    pub fn snapshot_dir_with_stats(&self, dir: &Path) -> Result<SnapshotResult> {
        let (canonical_root, files_to_ingest) = collect_workspace_files(dir)?;

        let ingested = if files_to_ingest.len() < 16 {
            let mut out = Vec::with_capacity(files_to_ingest.len());
            for (entry_path, read_path, meta) in &files_to_ingest {
                out.push(self.ingest_file(entry_path, read_path, meta, &canonical_root)?);
            }
            out
        } else {
            let workers = std::thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(4)
                .clamp(2, 8)
                .min(files_to_ingest.len());
            let chunk_size = files_to_ingest.len().div_ceil(workers);
            let root_ref = &canonical_root;
            let results: Vec<Result<Vec<(TreeEntry, bool)>>> = std::thread::scope(|scope| {
                let handles: Vec<_> = files_to_ingest
                    .chunks(chunk_size)
                    .map(|chunk| {
                        scope.spawn(move || -> Result<Vec<(TreeEntry, bool)>> {
                            let mut local = Vec::with_capacity(chunk.len());
                            for (entry_path, read_path, meta) in chunk {
                                local
                                    .push(self.ingest_file(entry_path, read_path, meta, root_ref)?);
                            }
                            Ok(local)
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or(Err(CasError::WorkerPanicked)))
                    .collect()
            });
            let mut out = Vec::with_capacity(files_to_ingest.len());
            for res in results {
                out.extend(res?);
            }
            out
        };

        let mut entries = Vec::with_capacity(ingested.len());
        let mut new_blobs = 0u64;
        let mut deduplicated_blobs = 0u64;
        let mut seen_new = HashSet::new();
        for (tree_entry, created) in ingested {
            if created && seen_new.insert(tree_entry.blake3.clone()) {
                new_blobs += 1;
            } else {
                deduplicated_blobs += 1;
            }
            entries.push(tree_entry);
        }

        entries.sort_by(|a, b| a.path.cmp(&b.path));
        let tree_hash = compute_tree_hash(&entries)?;
        let manifest = TreeManifest { tree_hash, entries };

        let manifest_path = self.manifest_path(&manifest.tree_hash)?;
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        atomic_write_if_absent(&manifest_path, &manifest_bytes)?;

        Ok(SnapshotResult {
            manifest,
            new_blobs,
            deduplicated_blobs,
        })
    }

    fn ingest_file(
        &self,
        entry_path: &Path,
        read_path: &Path,
        meta: &Metadata,
        canonical_root: &Path,
    ) -> Result<(TreeEntry, bool)> {
        let rel_path = normalize_relative_path(entry_path, canonical_root)?;
        let bytes = fs::read(read_path).map_err(|source| CasError::Io {
            path: read_path.to_path_buf(),
            source,
        })?;
        let put = self.put_blob_tracked(&bytes)?;
        let tree_entry = TreeEntry {
            path: rel_path,
            blake3: put.hash,
            size: bytes.len() as u64,
            executable: is_executable(meta),
        };
        Ok((tree_entry, put.created))
    }
}

/// Scans `dir` into an in-memory `TreeManifest` without writing blobs or manifests to CAS.
pub fn scan_dir_manifest(dir: &Path) -> Result<TreeManifest> {
    let (canonical_root, files_to_scan) = collect_workspace_files(dir)?;

    let mut entries = if files_to_scan.len() < 16 {
        let mut out = Vec::with_capacity(files_to_scan.len());
        for (entry_path, read_path, meta) in &files_to_scan {
            out.push(build_tree_entry(
                entry_path,
                read_path,
                meta,
                &canonical_root,
            )?);
        }
        out
    } else {
        let workers = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(4)
            .clamp(2, 8)
            .min(files_to_scan.len());
        let chunk_size = files_to_scan.len().div_ceil(workers);
        let root_ref = &canonical_root;
        let results: Vec<Result<Vec<TreeEntry>>> = std::thread::scope(|scope| {
            let handles: Vec<_> = files_to_scan
                .chunks(chunk_size)
                .map(|chunk| {
                    scope.spawn(move || -> Result<Vec<TreeEntry>> {
                        let mut local = Vec::with_capacity(chunk.len());
                        for (entry_path, read_path, meta) in chunk {
                            local.push(build_tree_entry(entry_path, read_path, meta, root_ref)?);
                        }
                        Ok(local)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or(Err(CasError::WorkerPanicked)))
                .collect()
        });
        let mut out = Vec::with_capacity(files_to_scan.len());
        for res in results {
            out.extend(res?);
        }
        out
    };

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let tree_hash = compute_tree_hash(&entries)?;
    Ok(TreeManifest { tree_hash, entries })
}

type CollectedFiles = Vec<(PathBuf, PathBuf, Metadata)>;

fn collect_workspace_files(dir: &Path) -> Result<(PathBuf, CollectedFiles)> {
    let canonical_root = fs::canonicalize(dir).map_err(|source| CasError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    if !canonical_root.is_dir() {
        return Err(CasError::NotADirectory {
            path: dir.to_path_buf(),
        });
    }

    let mut walker = WalkBuilder::new(&canonical_root);
    walker
        .hidden(false)
        .git_ignore(true)
        .git_exclude(true)
        .ignore(true)
        .git_global(false)
        .parents(false)
        .require_git(false)
        .follow_links(false)
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            !entry
                .file_name()
                .to_str()
                .is_some_and(is_excluded_component)
        });

    let mut files = Vec::new();
    for result in walker.build() {
        let entry = result?;
        if entry.depth() == 0 {
            continue;
        }

        let path = entry.path();
        let meta = fs::symlink_metadata(path).map_err(|source| CasError::Io {
            path: path.to_path_buf(),
            source,
        })?;

        if is_link_or_reparse(&meta) {
            let target = fs::canonicalize(path).map_err(|source| CasError::InvalidSymlink {
                path: path.to_path_buf(),
                source,
            })?;

            if !target.starts_with(&canonical_root) {
                return Err(CasError::SymlinkEscape {
                    path: path.to_path_buf(),
                    target,
                    root: canonical_root,
                });
            }

            if points_into_excluded_dir(&target, &canonical_root) {
                return Err(CasError::ExcludedSymlinkTarget {
                    path: path.to_path_buf(),
                    target,
                });
            }

            let target_meta = fs::metadata(&target).map_err(|source| CasError::Io {
                path: target.clone(),
                source,
            })?;
            if target_meta.is_dir() {
                // Safe internal directory symlink; do not descend to prevent cycles.
                continue;
            }
            if target_meta.is_file() {
                files.push((path.to_path_buf(), target, target_meta));
            }
        } else if meta.is_file() {
            files.push((path.to_path_buf(), path.to_path_buf(), meta));
        }
    }

    Ok((canonical_root, files))
}

fn build_tree_entry(
    entry_path: &Path,
    read_path: &Path,
    meta: &Metadata,
    canonical_root: &Path,
) -> Result<TreeEntry> {
    let rel_path = normalize_relative_path(entry_path, canonical_root)?;
    let bytes = fs::read(read_path).map_err(|source| CasError::Io {
        path: read_path.to_path_buf(),
        source,
    })?;
    Ok(TreeEntry {
        path: rel_path,
        blake3: hash_bytes(&bytes),
        size: bytes.len() as u64,
        executable: is_executable(meta),
    })
}

/// Computes the lowercase 64-character BLAKE3 hex digest for `bytes`.
pub fn hash_bytes(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Computes the canonical BLAKE3 tree hash over the sorted `entries` list.
pub fn compute_tree_hash(entries: &[TreeEntry]) -> Result<String> {
    let canonical_json = serde_json::to_vec(entries)?;
    Ok(hash_bytes(&canonical_json))
}

/// Computes sorted `added`, `modified`, and `deleted` path lists between two manifests.
pub fn diff_manifests(base: &TreeManifest, target: &TreeManifest) -> TreeDiff {
    let base_map: BTreeMap<&str, &TreeEntry> =
        base.entries.iter().map(|e| (e.path.as_str(), e)).collect();
    let target_map: BTreeMap<&str, &TreeEntry> = target
        .entries
        .iter()
        .map(|e| (e.path.as_str(), e))
        .collect();

    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut deleted = Vec::new();

    for (path, base_entry) in &base_map {
        match target_map.get(path) {
            None => deleted.push((*path).to_owned()),
            Some(target_entry) => {
                if base_entry != target_entry {
                    modified.push((*path).to_owned());
                }
            }
        }
    }

    for path in target_map.keys() {
        if !base_map.contains_key(path) {
            added.push((*path).to_owned());
        }
    }

    TreeDiff {
        added,
        modified,
        deleted,
    }
}

/// Returns `true` if `segment` matches `.git` or `.erust` case-insensitively.
pub fn is_excluded_component(segment: &str) -> bool {
    segment.eq_ignore_ascii_case(".git") || segment.eq_ignore_ascii_case(".erust")
}

/// Strict, cross-platform relative path validator shared by all ErustLLM crates.
///
/// Rejects empty paths, null bytes, ASCII control chars (`< 0x20` or `0x7f`),
/// backslashes, leading `/`, `.` / `..` segments, `:` (Windows drives, UNC, and
/// NTFS Alternate Data Streams), trailing spaces/dots on any component, and
/// Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`,
/// `LPT1`–`LPT9`, with or without extensions, case-insensitive).
pub fn validate_relative_path(raw: &str) -> Result<String> {
    if raw.is_empty() {
        return Err(CasError::UnsafePath {
            path: raw.to_owned(),
            reason: "path must not be empty".to_owned(),
        });
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(CasError::UnsafePath {
            path: raw.to_owned(),
            reason: "path contains null or control characters".to_owned(),
        });
    }
    if raw.contains('\\') {
        return Err(CasError::UnsafePath {
            path: raw.to_owned(),
            reason: "backslashes are not permitted; use forward slashes '/'".to_owned(),
        });
    }
    if raw.starts_with('/') {
        return Err(CasError::UnsafePath {
            path: raw.to_owned(),
            reason: "absolute paths are not permitted".to_owned(),
        });
    }

    let mut segments = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(CasError::UnsafePath {
                path: raw.to_owned(),
                reason: format!("disallowed path segment '{segment}'"),
            });
        }
        if segment.contains(':') {
            return Err(CasError::UnsafePath {
                path: raw.to_owned(),
                reason: "colons (Windows drive letters / NTFS ADS) are not permitted".to_owned(),
            });
        }
        if segment.ends_with(' ') || segment.ends_with('.') {
            return Err(CasError::UnsafePath {
                path: raw.to_owned(),
                reason: format!("path component '{segment}' must not end with a space or dot"),
            });
        }
        if is_windows_reserved_name(segment) {
            return Err(CasError::UnsafePath {
                path: raw.to_owned(),
                reason: format!("'{segment}' is a reserved Windows device name"),
            });
        }
        segments.push(segment);
    }

    Ok(segments.join("/"))
}

/// Validates a relative path and additionally forbids `.git` and `.erust` components
/// (case-insensitive).
pub fn validate_workspace_relative_path(raw: &str) -> Result<String> {
    let normalized = validate_relative_path(raw)?;
    for segment in normalized.split('/') {
        if is_excluded_component(segment) {
            return Err(CasError::UnsafePath {
                path: raw.to_owned(),
                reason: format!("path touches excluded directory '{segment}'"),
            });
        }
    }
    Ok(normalized)
}

/// Safely joins `rel_path` onto `root` after validating `rel_path` and checking
/// that no existing ancestor or target component under `root` is a symlink/junction/reparse point.
pub fn resolve_no_reparse_path(root: &Path, rel_path: &str) -> Result<(PathBuf, String)> {
    let normalized = validate_workspace_relative_path(rel_path)?;
    let canonical_root = fs::canonicalize(root).map_err(|source| CasError::Io {
        path: root.to_path_buf(),
        source,
    })?;

    let mut current = root.to_path_buf();
    for segment in normalized.split('/') {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_link_or_reparse(&meta) {
                    return Err(CasError::ReparsePointRejected { path: current });
                }
                let resolved =
                    fs::canonicalize(&current).map_err(|source| CasError::InvalidSymlink {
                        path: current.clone(),
                        source,
                    })?;
                if !resolved.starts_with(&canonical_root) {
                    return Err(CasError::SymlinkEscape {
                        path: current,
                        target: resolved,
                        root: canonical_root,
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Remaining components do not exist yet; syntax was already validated above.
                break;
            }
            Err(source) => {
                return Err(CasError::Io {
                    path: current,
                    source,
                });
            }
        }
    }

    let mut full = root.to_path_buf();
    for segment in normalized.split('/') {
        full.push(segment);
    }
    Ok((full, normalized))
}

fn is_windows_reserved_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    let trimmed = stem.trim_end_matches(' ');
    let upper = trimmed.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub fn validate_hash(hash: &str) -> Result<()> {
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(CasError::InvalidHash {
            hash: hash.to_owned(),
        });
    }

    let mut digest = [0u8; 32];
    hex::decode_to_slice(hash, &mut digest).map_err(|_| CasError::InvalidHash {
        hash: hash.to_owned(),
    })?;
    Ok(())
}

fn points_into_excluded_dir(target: &Path, canonical_root: &Path) -> bool {
    let Ok(rel) = target.strip_prefix(canonical_root) else {
        return false;
    };
    rel.components().any(|component| match component {
        Component::Normal(name) => name.to_str().is_some_and(is_excluded_component),
        _ => false,
    })
}

fn normalize_relative_path(path: &Path, canonical_root: &Path) -> Result<String> {
    let rel = path
        .strip_prefix(canonical_root)
        .map_err(|_| CasError::PathOutsideRoot {
            path: path.to_path_buf(),
            root: canonical_root.to_path_buf(),
        })?;

    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(segment) => {
                let text = segment.to_str().ok_or_else(|| CasError::NonUtf8Path {
                    path: path.to_path_buf(),
                })?;
                parts.push(text);
            }
            _ => {
                return Err(CasError::PathOutsideRoot {
                    path: path.to_path_buf(),
                    root: canonical_root.to_path_buf(),
                });
            }
        }
    }

    validate_workspace_relative_path(&parts.join("/"))
}

#[cfg(unix)]
fn is_executable(meta: &Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_meta: &Metadata) -> bool {
    false
}

/// Returns `true` if `meta` represents a symbolic link or (on Windows) any NTFS reparse point.
#[cfg(windows)]
pub fn is_link_or_reparse(meta: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

/// Returns `true` if `meta` represents a symbolic link.
#[cfg(not(windows))]
pub fn is_link_or_reparse(meta: &Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Truncates `input` at a UTF-8 char boundary no longer than `max_bytes`, reporting truncation.
pub fn truncate_utf8_tracked(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    (format!("{}...(truncated)", &input[..end]), true)
}

/// Truncates `input` safely on a UTF-8 char boundary to at most `max_bytes` bytes (plus suffix).
pub fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    truncate_utf8_tracked(input, max_bytes).0
}

/// Reads from `reader` into a bounded buffer of at most `max_bytes`, returning `(bytes, truncated)`.
/// Drains remaining bytes to EOF so child process pipes never deadlock.
pub fn read_bounded_and_drain<R: Read>(mut reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let mut captured = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if captured.len() < max_bytes {
                    let remaining = max_bytes - captured.len();
                    captured.extend_from_slice(&buf[..n.min(remaining)]);
                    if n > remaining {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (captured, truncated)
}

/// Atomically writes `bytes` to `dst` via temp file + `sync_data()` + rename, skipping if present.
pub fn atomic_write_if_absent(dst: &Path, bytes: &[u8]) -> Result<bool> {
    if dst.exists() {
        return Ok(false);
    }

    let parent = dst.parent().ok_or_else(|| CasError::Io {
        path: dst.to_path_buf(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent"),
    })?;
    create_dir_all(parent)?;

    let (tmp_path, mut tmp_file) = create_unique_temp_file(parent)?;
    let write_result = (|| -> Result<()> {
        tmp_file.write_all(bytes).map_err(|source| CasError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        tmp_file.sync_data().map_err(|source| CasError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        Ok(())
    })();
    drop(tmp_file);

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if dst.exists() {
        let _ = fs::remove_file(&tmp_path);
        return Ok(false);
    }

    match fs::rename(&tmp_path, dst) {
        Ok(()) => Ok(true),
        Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists || dst.exists() => {
            let _ = fs::remove_file(&tmp_path);
            Ok(false)
        }
        Err(source) => {
            let _ = fs::remove_file(&tmp_path);
            Err(CasError::Io {
                path: dst.to_path_buf(),
                source,
            })
        }
    }
}

/// Atomically replaces `dst` with `bytes` via temp file + `sync_data()` + rename.
/// Clears Windows read-only attribute on an existing regular target before replacement.
/// Never removes `dst` prior to rename (preserving atomic replace semantics).
pub fn atomic_write_replace(dst: &Path, bytes: &[u8], executable: bool) -> Result<()> {
    let parent = dst.parent().ok_or_else(|| CasError::Io {
        path: dst.to_path_buf(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent"),
    })?;
    create_dir_all(parent)?;

    if let Ok(meta) = fs::symlink_metadata(dst) {
        if is_link_or_reparse(&meta) {
            return Err(CasError::ReparsePointRejected {
                path: dst.to_path_buf(),
            });
        }
        clear_readonly_if_needed(dst, &meta);
    }

    let (tmp_path, mut tmp_file) = create_unique_temp_file(parent)?;
    let write_result = (|| -> Result<()> {
        tmp_file.write_all(bytes).map_err(|source| CasError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        apply_executable_bit(&tmp_file, &tmp_path, executable)?;
        tmp_file.sync_data().map_err(|source| CasError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        Ok(())
    })();
    drop(tmp_file);

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(source) = fs::rename(&tmp_path, dst) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CasError::Io {
            path: dst.to_path_buf(),
            source,
        });
    }

    Ok(())
}

/// Clears the Windows `FILE_ATTRIBUTE_READONLY` bit on an existing regular file.
/// No-op on Unix so files are never made world-writable.
#[cfg(windows)]
#[allow(clippy::permissions_set_readonly_false)]
pub fn clear_readonly_if_needed(path: &Path, meta: &Metadata) {
    let mut perms = meta.permissions();
    if perms.readonly() {
        perms.set_readonly(false);
        let _ = fs::set_permissions(path, perms);
    }
}

#[cfg(not(windows))]
pub fn clear_readonly_if_needed(_path: &Path, _meta: &Metadata) {}

#[cfg(unix)]
fn apply_executable_bit(file: &File, path: &Path, executable: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = file
        .metadata()
        .map_err(|source| CasError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .permissions();
    let mode = perms.mode();
    let next_mode = if executable {
        mode | 0o111
    } else {
        mode & !0o111
    };
    if next_mode != mode {
        perms.set_mode(next_mode);
        file.set_permissions(perms).map_err(|source| CasError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn apply_executable_bit(_file: &File, _path: &Path, _executable: bool) -> Result<()> {
    Ok(())
}

fn create_dir_all(path: &Path) -> Result<()> {
    fs::create_dir_all(path).map_err(|source| CasError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn create_unique_temp_file(dir: &Path) -> Result<(PathBuf, File)> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    loop {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!(".erust-tmp-{pid}-{nanos}-{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(CasError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    }
}
