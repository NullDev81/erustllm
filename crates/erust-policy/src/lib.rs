use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use erust_cas::{read_bounded_and_drain, truncate_utf8, validate_relative_path};
use erust_ledger::{Ledger, LedgerError, LedgerEvent, NewLedgerEntry};
use erust_stage::{
    FileChangeKind, StageDiff, StageError, TxStatus, load_tx_meta, set_tx_status, stage_dir,
    tx_diff,
};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const POLICY_FILE: &str = "erust.toml";
const GATE_POLL_INTERVAL: Duration = Duration::from_millis(20);
const MAX_GATE_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_LEDGER_SUMMARY_BYTES: usize = 512;

/// Hardcoded non-overridable deny patterns enforced during `erust run` and by default
/// on manual `tx verify` / `tx commit` (unless `--allow-policy-edit` is explicitly passed).
pub const HARDCODED_DENY_PATTERNS: &[&str] = &[".git/**", ".erust/**", "erust.toml"];

/// Explicit parent environment allowlist forwarded to spawned child processes.
/// Secrets such as `ERUST_API_KEY` are never inherited.
pub const ALLOWED_CHILD_ENV_VARS: &[&str] = &[
    "PATH",
    "SYSTEMROOT",
    "HOME",
    "USERPROFILE",
    "TEMP",
    "TMP",
    "TMPDIR",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUST_BACKTRACE",
    "LANG",
    "LC_ALL",
];

const SHELL_WRAPPER_NAMES: &[&str] = &[
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "wscript",
    "wscript.exe",
    "cscript",
    "cscript.exe",
];

const SCRIPT_EXTENSIONS: &[&str] = &[".bat", ".cmd", ".ps1", ".vbs", ".sh"];

const FORBIDDEN_GIT_FLAGS: &[&str] = &[
    "-c",
    "--config-env",
    "--exec-path",
    "--ext-diff",
    "--upload-pack",
    "--git-dir",
    "--work-tree",
    "--no-index",
];

const FORBIDDEN_CARGO_FLAGS: &[&str] = &["--config"];
const FORBIDDEN_CARGO_SUBCOMMANDS: &[&str] = &["run", "install"];

pub const DEFAULT_POLICY_TOML: &str = r#"[paths]
allow = ["**"]
# Deny secret material, runtime metadata, policy config, Cargo config, and build hooks
# to prevent self-modification of security rules or code execution via build scripts.
deny = [
    ".git/**",
    ".erust/**",
    "erust.toml",
    ".cargo/**",
    "**/.cargo/config*",
    "build.rs",
    "**/build.rs",
    ".env",
    ".env.*",
    "**/*.pem",
    "**/*.key",
    "**/id_rsa*",
]

[limits]
max_files_changed = 50
max_lines_added = 2000
max_lines_deleted = 2000
max_file_bytes = 5242880
allow_binary_writes = false

[commands]
allow_prefixes = ["cargo ", "rustc ", "git status", "git diff"]
deny_substrings = ["rm -rf", "del /f", "format ", "curl ", "wget ", "Invoke-WebRequest", "iex ", "&&", "||", ";", "|", "`", "$("]
timeout_secs = 120

[gates]
# Shell-free command argv arrays executed inside the staging directory before commit
pre_commit = []

[agent]
max_turns = 12
max_gate_retries = 2
max_context_bytes = 65536

[router]
default_profile = "coder"

[router.profiles.coder]
base_url = "http://127.0.0.1:11434/v1"
model = "qwen2.5-coder:7b"
api_key_env = "ERUST_API_KEY"
temperature = 0.1
max_tokens = 4096

[mcp]
# Optional external MCP servers over stdio:
# [[mcp.servers]]
# name = "docs"
# command = "npx"
# args = ["-y", "some-mcp-server"]
"#;

pub type Result<T> = std::result::Result<T, PolicyError>;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to parse policy file '{path}': {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: Box<toml::de::Error>,
    },

    #[error("invalid glob pattern '{pattern}': {source}")]
    InvalidGlob {
        pattern: String,
        #[source]
        source: globset::Error,
    },

    #[error("command rejected ('{command}'): {reason}")]
    CommandRejected { command: String, reason: String },

    #[error("transaction '{tx_id}' is not active (status: {status})")]
    TransactionNotActive { tx_id: String, status: TxStatus },

    #[error("ledger not found at '{path}'; run `erust init` first")]
    LedgerNotFound { path: PathBuf },

    #[error("stage error: {0}")]
    Stage(#[from] Box<StageError>),

    #[error("ledger error: {0}")]
    Ledger(#[from] LedgerError),

    #[error("I/O error at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

impl From<StageError> for PolicyError {
    fn from(err: StageError) -> Self {
        Self::Stage(Box::new(err))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VerifyOptions {
    /// When `true` (allowed ONLY via explicit `--allow-policy-edit` on manual `tx` commands,
    /// NEVER in `erust run`), relaxes the hardcoded deny on `erust.toml`.
    /// `.git/**` and `.erust/**` are always non-overridably denied.
    pub allow_policy_edit: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    pub paths: PathsPolicy,
    pub limits: LimitsPolicy,
    pub commands: CommandsPolicy,
    pub gates: GatesPolicy,
    pub agent: AgentConfig,
    pub router: RouterConfig,
    pub mcp: McpConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PathsPolicy {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

impl Default for PathsPolicy {
    fn default() -> Self {
        Self {
            allow: vec!["**".to_owned()],
            deny: vec![
                ".git/**".to_owned(),
                ".erust/**".to_owned(),
                "erust.toml".to_owned(),
                ".cargo/**".to_owned(),
                "**/.cargo/config*".to_owned(),
                "build.rs".to_owned(),
                "**/build.rs".to_owned(),
                ".env".to_owned(),
                ".env.*".to_owned(),
                "**/*.pem".to_owned(),
                "**/*.key".to_owned(),
                "**/id_rsa*".to_owned(),
            ],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsPolicy {
    pub max_files_changed: usize,
    pub max_lines_added: usize,
    pub max_lines_deleted: usize,
    pub max_file_bytes: u64,
    pub allow_binary_writes: bool,
}

impl Default for LimitsPolicy {
    fn default() -> Self {
        Self {
            max_files_changed: 50,
            max_lines_added: 2000,
            max_lines_deleted: 2000,
            max_file_bytes: 5_242_880,
            allow_binary_writes: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CommandsPolicy {
    pub allow_prefixes: Vec<String>,
    pub deny_substrings: Vec<String>,
    pub timeout_secs: u64,
}

impl Default for CommandsPolicy {
    fn default() -> Self {
        Self {
            allow_prefixes: vec![
                "cargo ".to_owned(),
                "rustc ".to_owned(),
                "git status".to_owned(),
                "git diff".to_owned(),
            ],
            deny_substrings: vec![
                "rm -rf".to_owned(),
                "del /f".to_owned(),
                "format ".to_owned(),
                "curl ".to_owned(),
                "wget ".to_owned(),
                "Invoke-WebRequest".to_owned(),
                "iex ".to_owned(),
                "&&".to_owned(),
                "||".to_owned(),
                ";".to_owned(),
                "|".to_owned(),
                "`".to_owned(),
                "$(".to_owned(),
            ],
            timeout_secs: 120,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GatesPolicy {
    pub pre_commit: Vec<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentConfig {
    pub max_turns: usize,
    pub max_gate_retries: usize,
    pub max_context_bytes: usize,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            max_turns: 12,
            max_gate_retries: 2,
            max_context_bytes: 65_536,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RouterConfig {
    pub default_profile: String,
    pub profiles: BTreeMap<String, RouterProfile>,
}

impl Default for RouterConfig {
    fn default() -> Self {
        let mut profiles = BTreeMap::new();
        profiles.insert("coder".to_owned(), RouterProfile::default());
        Self {
            default_profile: "coder".to_owned(),
            profiles,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RouterProfile {
    pub base_url: String,
    pub model: String,
    pub api_key_env: Option<String>,
    pub temperature: f64,
    pub max_tokens: u32,
}

impl Default for RouterProfile {
    fn default() -> Self {
        Self {
            base_url: "http://127.0.0.1:11434/v1".to_owned(),
            model: "qwen2.5-coder:7b".to_owned(),
            api_key_env: Some("ERUST_API_KEY".to_owned()),
            temperature: 0.1,
            max_tokens: 4096,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpConfig {
    pub servers: Vec<McpServerConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerConfig {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyViolationKind {
    PathDenied,
    PathNotAllowed,
    TooManyFilesChanged,
    TooManyLinesAdded,
    TooManyLinesDeleted,
    FileTooLarge,
    BinaryWriteDenied,
    GateInvalidArgv,
    GateSpawnFailed,
    GateFailed,
    GateTimedOut,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyViolation {
    pub kind: PolicyViolationKind,
    pub message: String,
}

impl fmt::Display for PolicyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateResult {
    pub argv: Vec<String>,
    pub passed: bool,
    pub timed_out: bool,
    pub exit_code: Option<i32>,
    pub duration_ms: u128,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub tx_id: String,
    pub stage_tree_hash: String,
    pub passed: bool,
    pub diff: StageDiff,
    pub violations: Vec<PolicyViolation>,
    pub gate_results: Vec<GateResult>,
}

struct CompiledPaths {
    allow: GlobSet,
    allow_patterns: Vec<String>,
    deny: GlobSet,
    deny_patterns: Vec<String>,
    hardcoded_deny: GlobSet,
    hardcoded_patterns: Vec<String>,
}

impl CompiledPaths {
    fn compile(policy: &PathsPolicy, options: VerifyOptions) -> Result<Self> {
        let (allow, allow_patterns) = build_glob_set(&policy.allow, false)?;
        let filtered_deny: Vec<String> = policy
            .deny
            .iter()
            .filter(|pat| !(options.allow_policy_edit && pat.eq_ignore_ascii_case(POLICY_FILE)))
            .cloned()
            .collect();
        let (deny, deny_patterns) = build_glob_set(&filtered_deny, true)?;
        let hc_list: Vec<String> = HARDCODED_DENY_PATTERNS
            .iter()
            .filter(|pat| !(options.allow_policy_edit && **pat == POLICY_FILE))
            .map(|pat| (*pat).to_owned())
            .collect();
        let (hardcoded_deny, hardcoded_patterns) = build_glob_set(&hc_list, true)?;

        Ok(Self {
            allow,
            allow_patterns,
            deny,
            deny_patterns,
            hardcoded_deny,
            hardcoded_patterns,
        })
    }

    fn check(&self, rel_path: &str) -> Option<PolicyViolation> {
        let normalized = match validate_relative_path(rel_path) {
            Ok(p) => p,
            Err(err) => {
                return Some(PolicyViolation {
                    kind: PolicyViolationKind::PathDenied,
                    message: err.to_string(),
                });
            }
        };

        if let Some(idx) = self.hardcoded_deny.matches(&normalized).into_iter().next() {
            return Some(PolicyViolation {
                kind: PolicyViolationKind::PathDenied,
                message: format!(
                    "path '{normalized}' matches protected runtime rule '{}'",
                    self.hardcoded_patterns[idx]
                ),
            });
        }

        if let Some(idx) = self.deny.matches(&normalized).into_iter().next() {
            return Some(PolicyViolation {
                kind: PolicyViolationKind::PathDenied,
                message: format!(
                    "path '{normalized}' matches deny rule '{}'",
                    self.deny_patterns[idx]
                ),
            });
        }

        if !self.allow.is_match(&normalized) {
            let allow_list = if self.allow_patterns.is_empty() {
                "<none>".to_owned()
            } else {
                self.allow_patterns.join(", ")
            };
            return Some(PolicyViolation {
                kind: PolicyViolationKind::PathNotAllowed,
                message: format!("path '{normalized}' does not match allow rules ({allow_list})"),
            });
        }

        None
    }
}

impl PolicyConfig {
    /// Loads `erust.toml` from the live workspace root (never from `stage/`).
    /// Returns strict defaults if `erust.toml` does not exist yet.
    pub fn load(root: &Path) -> Result<Self> {
        let path = root.join(POLICY_FILE);
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(source) => return Err(PolicyError::Io { path, source }),
        };

        let config: Self = toml::from_str(&text).map_err(|source| PolicyError::Parse {
            path,
            source: Box::new(source),
        })?;
        // Validate glob patterns eagerly on load.
        let _ = CompiledPaths::compile(&config.paths, VerifyOptions::default())?;
        Ok(config)
    }

    /// Validates a single relative path against hardcoded denies, `paths.deny` (case-insensitive),
    /// and `paths.allow`.
    pub fn check_path(&self, rel_path: &str) -> Result<Option<PolicyViolation>> {
        self.check_path_with_options(rel_path, VerifyOptions::default())
    }

    pub fn check_path_with_options(
        &self,
        rel_path: &str,
        options: VerifyOptions,
    ) -> Result<Option<PolicyViolation>> {
        let compiled = CompiledPaths::compile(&self.paths, options)?;
        Ok(compiled.check(rel_path))
    }

    /// Validates a command string against control/non-ASCII whitespace checks,
    /// `commands.deny_substrings`, `commands.allow_prefixes` (with word-boundary check),
    /// shell/script wrapper blocks, and `git`/`cargo` flag-smuggling defenses.
    pub fn validate_command(&self, command: &str) -> std::result::Result<(), PolicyError> {
        if command.trim().is_empty() {
            return Err(cmd_rejected(command, "command is empty"));
        }
        if command
            .chars()
            .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
        {
            return Err(cmd_rejected(
                command,
                "command contains control characters or non-space whitespace",
            ));
        }

        let lowered = command.to_ascii_lowercase();
        for forbidden in &self.commands.deny_substrings {
            if lowered.contains(&forbidden.to_ascii_lowercase()) {
                return Err(cmd_rejected(
                    command,
                    &format!("contains denied substring '{forbidden}'"),
                ));
            }
        }

        let prefix_ok = self.commands.allow_prefixes.iter().any(|prefix| {
            if !command.starts_with(prefix) {
                return false;
            }
            if prefix.ends_with(' ') || command.len() == prefix.len() {
                true
            } else {
                command.as_bytes().get(prefix.len()) == Some(&b' ')
            }
        });
        if !prefix_ok {
            return Err(cmd_rejected(
                command,
                "does not start with any allowed prefix",
            ));
        }

        let argv = split_command_args(command).map_err(|reason| cmd_rejected(command, &reason))?;
        let Some((program, args)) = argv.split_first() else {
            return Err(cmd_rejected(command, "command is empty"));
        };

        validate_program_and_flags(command, program, args)
    }
}

/// Clears the child process environment and forwards ONLY `ALLOWED_CHILD_ENV_VARS`
/// plus optional explicit key/value entries (e.g., per-server `env` from `[[mcp.servers]]`).
/// Prevents leaking parent secrets such as `ERUST_API_KEY`.
pub fn sanitize_command_env(cmd: &mut Command, extra_env: Option<&BTreeMap<String, String>>) {
    cmd.env_clear();
    for key in ALLOWED_CHILD_ENV_VARS {
        if let Some(val) = env::var_os(key) {
            cmd.env(key, val);
        }
    }
    if let Some(extra) = extra_env {
        for (k, v) in extra {
            cmd.env(k, v);
        }
    }
}

/// Tokenizes a command string into argv without invoking a shell.
/// Supports `'...'` and `"..."` quotes (keeping backslashes literal outside `\"`).
pub fn split_command_args(command: &str) -> std::result::Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut in_token = false;
    let mut chars = command.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else if q == '"' && ch == '\\' && chars.peek() == Some(&'"') {
                    current.push('"');
                    let _ = chars.next();
                } else {
                    current.push(ch);
                }
            }
            None => match ch {
                '\'' | '"' => {
                    quote = Some(ch);
                    in_token = true;
                }
                ' ' => {
                    if in_token {
                        args.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                c if c.is_whitespace() => {
                    return Err("command contains non-space whitespace".to_owned());
                }
                c => {
                    current.push(c);
                    in_token = true;
                }
            },
        }
    }

    if quote.is_some() {
        return Err("unclosed quote in command".to_owned());
    }
    if in_token {
        args.push(current);
    }
    Ok(args)
}

fn validate_program_and_flags(
    raw_command: &str,
    program: &str,
    args: &[String],
) -> std::result::Result<(), PolicyError> {
    let file_name = Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase();

    if SHELL_WRAPPER_NAMES.contains(&file_name.as_str()) {
        return Err(cmd_rejected(
            raw_command,
            &format!("shell wrapper '{program}' is forbidden"),
        ));
    }
    if SCRIPT_EXTENSIONS.iter().any(|ext| file_name.ends_with(ext)) {
        return Err(cmd_rejected(
            raw_command,
            &format!("script wrapper '{program}' is forbidden"),
        ));
    }

    let base_stem = file_name.strip_suffix(".exe").unwrap_or(&file_name);
    if base_stem == "git" {
        for arg in args {
            let lower = arg.to_ascii_lowercase();
            for flag in FORBIDDEN_GIT_FLAGS {
                if lower == *flag || lower.starts_with(&format!("{flag}=")) {
                    return Err(cmd_rejected(
                        raw_command,
                        &format!("forbidden git flag '{arg}'"),
                    ));
                }
            }
            if lower.starts_with("-c") && lower.len() > 2 && !lower.starts_with("--") {
                return Err(cmd_rejected(
                    raw_command,
                    &format!("forbidden git config override flag '{arg}'"),
                ));
            }
        }
    } else if base_stem == "cargo" {
        let mut subcmd_seen = false;
        let mut expect_manifest_path = false;
        for arg in args {
            if expect_manifest_path {
                validate_relative_path(arg).map_err(|err| {
                    cmd_rejected(raw_command, &format!("invalid --manifest-path: {err}"))
                })?;
                expect_manifest_path = false;
                continue;
            }
            if arg.starts_with('+') {
                return Err(cmd_rejected(
                    raw_command,
                    &format!("cargo toolchain override '{arg}' is forbidden"),
                ));
            }
            for flag in FORBIDDEN_CARGO_FLAGS {
                if arg == flag || arg.starts_with(&format!("{flag}=")) {
                    return Err(cmd_rejected(
                        raw_command,
                        &format!("forbidden cargo flag '{arg}'"),
                    ));
                }
            }
            if arg == "--manifest-path" {
                expect_manifest_path = true;
                continue;
            }
            if let Some(val) = arg.strip_prefix("--manifest-path=") {
                validate_relative_path(val).map_err(|err| {
                    cmd_rejected(raw_command, &format!("invalid --manifest-path: {err}"))
                })?;
                continue;
            }
            if !subcmd_seen && !arg.starts_with('-') {
                subcmd_seen = true;
                if FORBIDDEN_CARGO_SUBCOMMANDS.contains(&arg.as_str()) {
                    return Err(cmd_rejected(
                        raw_command,
                        &format!("cargo subcommand '{arg}' is forbidden"),
                    ));
                }
            }
        }
        if expect_manifest_path {
            return Err(cmd_rejected(
                raw_command,
                "missing value for --manifest-path",
            ));
        }
    }

    Ok(())
}

fn cmd_rejected(command: &str, reason: &str) -> PolicyError {
    PolicyError::CommandRejected {
        command: truncate_utf8(command, 256),
        reason: reason.to_owned(),
    }
}

/// Writes the default `erust.toml` into `root` if it does not already exist.
/// Returns `Ok(true)` if created, `Ok(false)` if an `erust.toml` was already present.
pub fn write_default_policy_if_absent(root: &Path) -> Result<bool> {
    let path = root.join(POLICY_FILE);
    match OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(mut file) => {
            file.write_all(DEFAULT_POLICY_TOML.as_bytes())
                .map_err(|source| PolicyError::Io {
                    path: path.clone(),
                    source,
                })?;
            file.sync_data().map_err(|source| PolicyError::Io {
                path: path.clone(),
                source,
            })?;
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(source) => Err(PolicyError::Io { path, source }),
    }
}

/// Runs all static policy checks and shell-free `pre_commit` gates against an open transaction.
///
/// Always loads `erust.toml` from the **live** workspace root so staged edits cannot weaken policy.
/// On pass, sets `meta.json` status to `Verified`.
/// On failure, sets `meta.json` status to `Rejected` and appends `LedgerEvent::TxRejected`.
pub fn verify_tx(root: &Path, tx_id: &str) -> Result<VerifyReport> {
    verify_tx_with_options(root, tx_id, VerifyOptions::default())
}

pub fn verify_tx_with_options(
    root: &Path,
    tx_id: &str,
    options: VerifyOptions,
) -> Result<VerifyReport> {
    let config = PolicyConfig::load(root)?;
    verify_tx_with_config_and_options(root, tx_id, &config, options)
}

/// Same as `verify_tx`, using an explicit `PolicyConfig`.
pub fn verify_tx_with_config(
    root: &Path,
    tx_id: &str,
    config: &PolicyConfig,
) -> Result<VerifyReport> {
    verify_tx_with_config_and_options(root, tx_id, config, VerifyOptions::default())
}

pub fn verify_tx_with_config_and_options(
    root: &Path,
    tx_id: &str,
    config: &PolicyConfig,
    options: VerifyOptions,
) -> Result<VerifyReport> {
    let ledger = Ledger::open(root);
    if !ledger.path().exists() {
        return Err(PolicyError::LedgerNotFound {
            path: ledger.path().to_path_buf(),
        });
    }

    let meta = load_tx_meta(root, tx_id)?;
    if !meta.status.is_open() {
        return Err(PolicyError::TransactionNotActive {
            tx_id: meta.tx_id,
            status: meta.status,
        });
    }

    let diff = tx_diff(root, tx_id)?;
    let stage_path = stage_dir(root, tx_id)?;
    let compiled_paths = CompiledPaths::compile(&config.paths, options)?;

    let mut violations = evaluate_static_policy(&diff, &stage_path, config, &compiled_paths)?;
    if !violations.is_empty() {
        reject_tx(root, &ledger, &meta, &diff, &violations)?;
        return Ok(VerifyReport {
            tx_id: meta.tx_id,
            stage_tree_hash: diff.stage_tree_hash.clone(),
            passed: false,
            diff,
            violations,
            gate_results: Vec::new(),
        });
    }

    let timeout = Duration::from_secs(config.commands.timeout_secs);
    let mut gate_results = Vec::with_capacity(config.gates.pre_commit.len());

    for argv in &config.gates.pre_commit {
        match run_gate(argv, &stage_path, timeout) {
            GateOutcome::Completed(result) => {
                let passed = result.passed;
                if !passed {
                    let cmd_display = argv.join(" ");
                    let violation = if result.timed_out {
                        PolicyViolation {
                            kind: PolicyViolationKind::GateTimedOut,
                            message: format!(
                                "pre_commit gate '{cmd_display}' timed out after {}s",
                                config.commands.timeout_secs
                            ),
                        }
                    } else {
                        PolicyViolation {
                            kind: PolicyViolationKind::GateFailed,
                            message: format!(
                                "pre_commit gate '{cmd_display}' failed with exit code {:?}",
                                result.exit_code
                            ),
                        }
                    };
                    violations.push(violation);
                }
                gate_results.push(result);
                if !passed {
                    break;
                }
            }
            GateOutcome::Violation(violation) => {
                violations.push(violation);
                break;
            }
        }
    }

    if !violations.is_empty() {
        reject_tx(root, &ledger, &meta, &diff, &violations)?;
        return Ok(VerifyReport {
            tx_id: meta.tx_id,
            stage_tree_hash: diff.stage_tree_hash.clone(),
            passed: false,
            diff,
            violations,
            gate_results,
        });
    }

    set_tx_status(root, tx_id, TxStatus::Verified)?;
    Ok(VerifyReport {
        tx_id: meta.tx_id,
        stage_tree_hash: diff.stage_tree_hash.clone(),
        passed: true,
        diff,
        violations: Vec::new(),
        gate_results,
    })
}

fn evaluate_static_policy(
    diff: &StageDiff,
    stage_path: &Path,
    config: &PolicyConfig,
    compiled_paths: &CompiledPaths,
) -> Result<Vec<PolicyViolation>> {
    let mut violations = Vec::new();

    for file in &diff.files {
        if let Some(violation) = compiled_paths.check(&file.path) {
            violations.push(violation);
            continue;
        }

        if matches!(file.kind, FileChangeKind::Added | FileChangeKind::Modified) {
            if file.is_binary && !config.limits.allow_binary_writes {
                violations.push(PolicyViolation {
                    kind: PolicyViolationKind::BinaryWriteDenied,
                    message: format!("binary write denied for '{}'", file.path),
                });
            }

            let file_path = join_rel(stage_path, &file.path);
            let meta = fs::metadata(&file_path).map_err(|source| PolicyError::Io {
                path: file_path,
                source,
            })?;
            if meta.len() > config.limits.max_file_bytes {
                violations.push(PolicyViolation {
                    kind: PolicyViolationKind::FileTooLarge,
                    message: format!(
                        "file '{}' size {} bytes exceeds max_file_bytes {}",
                        file.path,
                        meta.len(),
                        config.limits.max_file_bytes
                    ),
                });
            }
        }
    }

    let changed = diff.changed_file_count();
    if changed > config.limits.max_files_changed {
        violations.push(PolicyViolation {
            kind: PolicyViolationKind::TooManyFilesChanged,
            message: format!(
                "{changed} files changed exceeds max_files_changed {}",
                config.limits.max_files_changed
            ),
        });
    }

    if diff.total_lines_added > config.limits.max_lines_added {
        violations.push(PolicyViolation {
            kind: PolicyViolationKind::TooManyLinesAdded,
            message: format!(
                "{} lines added exceeds max_lines_added {}",
                diff.total_lines_added, config.limits.max_lines_added
            ),
        });
    }

    if diff.total_lines_deleted > config.limits.max_lines_deleted {
        violations.push(PolicyViolation {
            kind: PolicyViolationKind::TooManyLinesDeleted,
            message: format!(
                "{} lines deleted exceeds max_lines_deleted {}",
                diff.total_lines_deleted, config.limits.max_lines_deleted
            ),
        });
    }

    Ok(violations)
}

fn reject_tx(
    root: &Path,
    ledger: &Ledger,
    meta: &erust_stage::TxMeta,
    diff: &StageDiff,
    violations: &[PolicyViolation],
) -> Result<()> {
    set_tx_status(root, &meta.tx_id, TxStatus::Rejected)?;

    let first = violations
        .first()
        .map(|v| v.message.as_str())
        .unwrap_or("policy check failed");
    let raw_summary = if violations.len() == 1 {
        format!("rejected: {first}")
    } else {
        format!("rejected ({} violations): {first}", violations.len())
    };
    let clean: String = raw_summary
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let summary = truncate_utf8(&clean, MAX_LEDGER_SUMMARY_BYTES);

    ledger.append(NewLedgerEntry {
        tx_id: Some(meta.tx_id.clone()),
        event: LedgerEvent::TxRejected,
        pre_tree_hash: Some(meta.pre_tree_hash.clone()),
        post_tree_hash: Some(diff.stage_tree_hash.clone()),
        summary,
    })?;
    Ok(())
}

enum GateOutcome {
    Completed(GateResult),
    Violation(PolicyViolation),
}

fn run_gate(argv: &[String], cwd: &Path, timeout: Duration) -> GateOutcome {
    let Some((program, args)) = argv.split_first() else {
        return GateOutcome::Violation(PolicyViolation {
            kind: PolicyViolationKind::GateInvalidArgv,
            message: "pre_commit gate argv array must not be empty".to_owned(),
        });
    };
    if program.is_empty() {
        return GateOutcome::Violation(PolicyViolation {
            kind: PolicyViolationKind::GateInvalidArgv,
            message: "pre_commit gate program name must not be empty".to_owned(),
        });
    }

    let start = Instant::now();
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    sanitize_command_env(&mut cmd, None);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            return GateOutcome::Violation(PolicyViolation {
                kind: PolicyViolationKind::GateSpawnFailed,
                message: format!(
                    "failed to spawn pre_commit gate '{}': {err}",
                    argv.join(" ")
                ),
            });
        }
    };

    let stdout_handle = child.stdout.take().map(|r| {
        thread::spawn(move || {
            let (bytes, _) = read_bounded_and_drain(r, MAX_GATE_OUTPUT_BYTES);
            String::from_utf8_lossy(&bytes).into_owned()
        })
    });
    let stderr_handle = child.stderr.take().map(|r| {
        thread::spawn(move || {
            let (bytes, _) = read_bounded_and_drain(r, MAX_GATE_OUTPUT_BYTES);
            String::from_utf8_lossy(&bytes).into_owned()
        })
    });

    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(GATE_POLL_INTERVAL);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let duration_ms = start.elapsed().as_millis();
    // On timeout, detach pipe readers so a grandchild inheriting stdout/stderr cannot hang erust.
    let stdout = if timed_out {
        String::new()
    } else {
        stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default()
    };
    let stderr = if timed_out {
        String::new()
    } else {
        stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default()
    };

    let exit_code = status.and_then(|s| s.code());
    let passed = !timed_out && status.is_some_and(|s| s.success());

    GateOutcome::Completed(GateResult {
        argv: argv.to_vec(),
        passed,
        timed_out,
        exit_code,
        duration_ms,
        stdout,
        stderr,
    })
}

fn build_glob_set(patterns: &[String], case_insensitive: bool) -> Result<(GlobSet, Vec<String>)> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = GlobBuilder::new(pattern)
            .literal_separator(true)
            .case_insensitive(case_insensitive)
            .build()
            .map_err(|source| PolicyError::InvalidGlob {
                pattern: pattern.clone(),
                source,
            })?;
        builder.add(glob);
    }
    let set = builder.build().map_err(|source| PolicyError::InvalidGlob {
        pattern: patterns.join(", "),
        source,
    })?;
    Ok((set, patterns.to_vec()))
}

fn join_rel(base: &Path, rel_path: &str) -> PathBuf {
    let mut path = base.to_path_buf();
    for segment in rel_path.split('/') {
        path.push(segment);
    }
    path
}
