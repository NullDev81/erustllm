use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const ERUST_DIR: &str = ".erust";
pub const LEDGER_FILE: &str = "ledger.jsonl";
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
const MAX_LINE_BYTES: usize = 1024 * 1024; // 1 MiB hard cap per JSONL line

pub type Result<T> = std::result::Result<T, LedgerError>;

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("ledger file not found at '{path}'")]
    NotFound { path: PathBuf },

    #[error("invalid UTF-8 on ledger line {line}: {source}")]
    InvalidUtf8 {
        line: usize,
        #[source]
        source: std::str::Utf8Error,
    },

    #[error("malformed ledger entry on line {line}: {reason}")]
    MalformedLine { line: usize, reason: String },

    #[error("sequence mismatch on ledger line {line}: expected seq {expected}, found {actual}")]
    SequenceMismatch {
        line: usize,
        expected: u64,
        actual: u64,
    },

    #[error(
        "prev_hash mismatch on ledger line {line} (seq {seq}): expected {expected}, found {actual}"
    )]
    PrevHashMismatch {
        line: usize,
        seq: u64,
        expected: String,
        actual: String,
    },

    #[error(
        "entry_hash mismatch on ledger line {line} (seq {seq}): expected {expected}, found {actual}"
    )]
    EntryHashMismatch {
        line: usize,
        seq: u64,
        expected: String,
        actual: String,
    },

    #[error("sequence overflow beyond u64::MAX")]
    SequenceOverflow,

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LedgerEvent {
    Init,
    Snapshot,
    TxBegin,
    TxCommit,
    TxAbort,
    TxRejected,
    ToolCall,
}

impl fmt::Display for LedgerEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Init => "init",
            Self::Snapshot => "snapshot",
            Self::TxBegin => "tx_begin",
            Self::TxCommit => "tx_commit",
            Self::TxAbort => "tx_abort",
            Self::TxRejected => "tx_rejected",
            Self::ToolCall => "tool_call",
        };
        f.write_str(label)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub seq: u64,
    pub timestamp_ms: u128,
    pub prev_hash: String,
    pub tx_id: Option<String>,
    pub event: LedgerEvent,
    pub pre_tree_hash: Option<String>,
    pub post_tree_hash: Option<String>,
    pub summary: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewLedgerEntry {
    pub tx_id: Option<String>,
    pub event: LedgerEvent,
    pub pre_tree_hash: Option<String>,
    pub post_tree_hash: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub entries_verified: usize,
    pub head_seq: Option<u64>,
    pub head_hash: Option<String>,
}

#[derive(Serialize)]
struct LedgerEntryPayload<'a> {
    seq: u64,
    timestamp_ms: u128,
    prev_hash: &'a str,
    tx_id: Option<&'a str>,
    event: LedgerEvent,
    pre_tree_hash: Option<&'a str>,
    post_tree_hash: Option<&'a str>,
    summary: &'a str,
}

#[derive(Debug, Clone)]
pub struct Ledger {
    path: PathBuf,
}

impl Ledger {
    /// Opens a ledger handle for `<workspace_root>/.erust/ledger.jsonl`.
    pub fn open(workspace_root: &Path) -> Self {
        Self {
            path: workspace_root.join(ERUST_DIR).join(LEDGER_FILE),
        }
    }

    /// Opens a ledger handle at an explicit JSONL file path.
    pub fn at_path(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends a new hash-chained entry to the JSONL log and flushes it with `sync_data()`.
    pub fn append(&self, input: NewLedgerEntry) -> Result<LedgerEntry> {
        let (next_seq, prev_hash) = self.next_chain_link()?;
        let timestamp_ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();

        let entry_hash = compute_entry_hash(
            next_seq,
            timestamp_ms,
            &prev_hash,
            input.tx_id.as_deref(),
            input.event,
            input.pre_tree_hash.as_deref(),
            input.post_tree_hash.as_deref(),
            &input.summary,
        )?;

        let entry = LedgerEntry {
            seq: next_seq,
            timestamp_ms,
            prev_hash,
            tx_id: input.tx_id,
            event: input.event,
            pre_tree_hash: input.pre_tree_hash,
            post_tree_hash: input.post_tree_hash,
            summary: input.summary,
            entry_hash,
        };

        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|source| LedgerError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        let mut line = serde_json::to_string(&entry)?;
        line.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|source| LedgerError::Io {
                path: self.path.clone(),
                source,
            })?;

        file.write_all(line.as_bytes())
            .map_err(|source| LedgerError::Io {
                path: self.path.clone(),
                source,
            })?;
        file.sync_data().map_err(|source| LedgerError::Io {
            path: self.path.clone(),
            source,
        })?;

        Ok(entry)
    }

    /// Reads all entries from the ledger file without checking hash links.
    /// Returns an empty vector if the file does not exist yet.
    pub fn read_all(&self) -> Result<Vec<LedgerEntry>> {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => {
                return Err(LedgerError::Io {
                    path: self.path.clone(),
                    source,
                });
            }
        };

        parse_entries(&bytes, false)
    }

    /// Verifies sequence monotonicity, `prev_hash` linkage, and `entry_hash` for every line
    /// using bounded streaming I/O (1 MiB cap per line) to avoid loading huge logs into memory.
    pub fn verify(&self) -> Result<VerifyReport> {
        let file = match fs::File::open(&self.path) {
            Ok(file) => file,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                return Err(LedgerError::NotFound {
                    path: self.path.clone(),
                });
            }
            Err(source) => {
                return Err(LedgerError::Io {
                    path: self.path.clone(),
                    source,
                });
            }
        };

        let mut reader = BufReader::new(file);
        let mut expected_seq = 1u64;
        let mut expected_prev_hash = GENESIS_PREV_HASH.to_owned();
        let mut head_seq = None;
        let mut head_hash = None;
        let mut line_num = 0usize;
        let mut entries_verified = 0usize;
        let mut line_buf = Vec::new();

        loop {
            line_buf.clear();
            let read_n = reader
                .by_ref()
                .take((MAX_LINE_BYTES + 1) as u64)
                .read_until(b'\n', &mut line_buf)
                .map_err(|source| LedgerError::Io {
                    path: self.path.clone(),
                    source,
                })?;
            if read_n == 0 {
                break;
            }
            line_num += 1;

            if read_n > MAX_LINE_BYTES && !line_buf.ends_with(b"\n") {
                return Err(LedgerError::MalformedLine {
                    line: line_num,
                    reason: format!("line exceeds maximum size ({MAX_LINE_BYTES} bytes)"),
                });
            }

            if !line_buf.ends_with(b"\n") {
                return Err(LedgerError::MalformedLine {
                    line: line_num,
                    reason: "missing trailing newline".to_owned(),
                });
            }

            let trimmed = line_buf.strip_suffix(b"\n").unwrap_or(&line_buf);
            let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
            let text = std::str::from_utf8(trimmed).map_err(|source| LedgerError::InvalidUtf8 {
                line: line_num,
                source,
            })?;

            if text.is_empty() {
                return Err(LedgerError::MalformedLine {
                    line: line_num,
                    reason: "unexpected blank line".to_owned(),
                });
            }

            let entry: LedgerEntry =
                serde_json::from_str(text).map_err(|err| LedgerError::MalformedLine {
                    line: line_num,
                    reason: err.to_string(),
                })?;

            if entry.seq != expected_seq {
                return Err(LedgerError::SequenceMismatch {
                    line: line_num,
                    expected: expected_seq,
                    actual: entry.seq,
                });
            }

            if entry.prev_hash != expected_prev_hash {
                return Err(LedgerError::PrevHashMismatch {
                    line: line_num,
                    seq: entry.seq,
                    expected: expected_prev_hash,
                    actual: entry.prev_hash.clone(),
                });
            }

            let computed_hash = compute_entry_hash(
                entry.seq,
                entry.timestamp_ms,
                &entry.prev_hash,
                entry.tx_id.as_deref(),
                entry.event,
                entry.pre_tree_hash.as_deref(),
                entry.post_tree_hash.as_deref(),
                &entry.summary,
            )?;

            if computed_hash != entry.entry_hash {
                return Err(LedgerError::EntryHashMismatch {
                    line: line_num,
                    seq: entry.seq,
                    expected: computed_hash,
                    actual: entry.entry_hash.clone(),
                });
            }

            expected_prev_hash = entry.entry_hash.clone();
            head_seq = Some(entry.seq);
            head_hash = Some(entry.entry_hash);
            expected_seq = entry
                .seq
                .checked_add(1)
                .ok_or(LedgerError::SequenceOverflow)?;
            entries_verified += 1;
        }

        Ok(VerifyReport {
            entries_verified,
            head_seq,
            head_hash,
        })
    }

    fn next_chain_link(&self) -> Result<(u64, String)> {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                return Ok((1, GENESIS_PREV_HASH.to_owned()));
            }
            Err(source) => {
                return Err(LedgerError::Io {
                    path: self.path.clone(),
                    source,
                });
            }
        };

        let entries = parse_entries(&bytes, true)?;
        let Some(last) = entries.last() else {
            return Ok((1, GENESIS_PREV_HASH.to_owned()));
        };

        let next_seq = last
            .seq
            .checked_add(1)
            .ok_or(LedgerError::SequenceOverflow)?;
        Ok((next_seq, last.entry_hash.clone()))
    }
}

#[allow(clippy::too_many_arguments)]
pub fn compute_entry_hash(
    seq: u64,
    timestamp_ms: u128,
    prev_hash: &str,
    tx_id: Option<&str>,
    event: LedgerEvent,
    pre_tree_hash: Option<&str>,
    post_tree_hash: Option<&str>,
    summary: &str,
) -> Result<String> {
    let payload = LedgerEntryPayload {
        seq,
        timestamp_ms,
        prev_hash,
        tx_id,
        event,
        pre_tree_hash,
        post_tree_hash,
        summary,
    };
    let canonical_json = serde_json::to_vec(&payload)?;
    Ok(blake3::hash(&canonical_json).to_hex().to_string())
}

fn parse_entries(bytes: &[u8], require_trailing_newline: bool) -> Result<Vec<LedgerEntry>> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }

    let mut raw_lines: Vec<&[u8]> = bytes.split(|&b| b == b'\n').collect();
    if bytes.ends_with(b"\n") {
        raw_lines.pop();
    } else if require_trailing_newline {
        return Err(LedgerError::MalformedLine {
            line: raw_lines.len(),
            reason: "missing trailing newline".to_owned(),
        });
    }

    let mut entries = Vec::with_capacity(raw_lines.len());
    for (idx, raw_line) in raw_lines.iter().enumerate() {
        let line_num = idx + 1;
        let trimmed_bytes = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let text =
            std::str::from_utf8(trimmed_bytes).map_err(|source| LedgerError::InvalidUtf8 {
                line: line_num,
                source,
            })?;

        if text.is_empty() {
            return Err(LedgerError::MalformedLine {
                line: line_num,
                reason: "unexpected blank line".to_owned(),
            });
        }

        let entry: LedgerEntry =
            serde_json::from_str(text).map_err(|err| LedgerError::MalformedLine {
                line: line_num,
                reason: err.to_string(),
            })?;
        entries.push(entry);
    }

    Ok(entries)
}
