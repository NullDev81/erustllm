use std::env;
use std::fs;
use std::path::Path;

#[cfg(feature = "server")]
mod server;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use erust_cas::{CasStore, ERUST_DIR, WorkspaceLock, truncate_utf8};
use erust_ledger::{Ledger, LedgerEvent, NewLedgerEntry};
use erust_mcp::ToolRegistry;
use erust_policy::{
    POLICY_FILE, PolicyConfig, VerifyOptions, VerifyReport, verify_tx_with_options,
    write_default_policy_if_absent,
};
use erust_router::{ChatMessage, ProfileConfig, Role, RouterClient, ToolSpec};
use erust_stage::{
    FileChangeKind, META_FILE, STAGE_DIR, TX_DIR, TxMeta, TxStatus, active_tx, set_tx_status,
    stage_dir, tx_abort, tx_begin, tx_commit_checked, tx_diff,
};

#[derive(Debug, Parser)]
#[command(
    name = "erust",
    version,
    about = "Transactional agent runtime workspace CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize .erust/ state and write the genesis ledger entry
    Init,
    /// Snapshot the workspace into the content-addressed store
    Snap {
        /// Optional summary message recorded in the ledger
        #[arg(long, short = 'm')]
        message: Option<String>,
    },
    /// Inspect or verify the tamper-evident audit ledger
    Ledger {
        #[command(subcommand)]
        command: LedgerCommands,
    },
    /// Manage isolated transactional staging sandboxes
    Tx {
        #[command(subcommand)]
        command: TxCommands,
    },
    /// Run an LLM agent inside an isolated transaction with policy-gated commit
    Run {
        /// Task prompt describing the desired workspace changes
        task: String,
        /// Router profile name from erust.toml (defaults to router.default_profile)
        #[arg(long)]
        profile: Option<String>,
        /// Verify changes inside stage/ without committing to the live workspace
        #[arg(long)]
        dry_run: bool,
        /// Override agent.max_turns from erust.toml
        #[arg(long)]
        max_turns: Option<usize>,
    },
    /// Inspect workspace health, policy defaults, ledger, lock, and reflink support
    Doctor,
    /// Start the localhost-only JSON API server (requires --features server)
    #[cfg(feature = "server")]
    Serve {
        /// IP address to bind (loopback only unless --allow-remote is passed)
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// TCP port to listen on
        #[arg(long, default_value_t = 7331)]
        port: u16,
        /// Allow binding to a non-loopback address (still requires bearer token)
        #[arg(long)]
        allow_remote: bool,
    },
}

#[derive(Debug, Subcommand)]
enum TxCommands {
    /// Create a new CoW staging transaction from the live workspace
    Begin {
        /// Optional description recorded in transaction metadata and ledger
        #[arg(long, short = 'm')]
        message: Option<String>,
    },
    /// Show the active transaction, stage path, and changed file count
    Status,
    /// Show staged changes relative to the pre-transaction snapshot
    Diff {
        /// Print per-file summary stats instead of full unified diff
        #[arg(long)]
        stat: bool,
    },
    /// Verify staged changes against erust.toml policy and pre_commit gates
    Verify {
        /// Allow manual edits to erust.toml (never permitted inside `erust run`)
        #[arg(long)]
        allow_policy_edit: bool,
    },
    /// Atomically commit the active transaction into the live workspace
    Commit {
        /// Bypass optimistic concurrency check when the live workspace changed
        /// (never bypasses policy verification)
        #[arg(long)]
        force: bool,
        /// Allow manual edits to erust.toml (never permitted inside `erust run`)
        #[arg(long)]
        allow_policy_edit: bool,
    },
    /// Abort the active transaction and discard staged changes
    Abort,
}

#[derive(Debug, Subcommand)]
enum LedgerCommands {
    /// Display recent ledger entries
    Log {
        /// Maximum number of recent entries to display
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Verify full hash chain integrity of ledger.jsonl
    Verify,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let cwd = env::current_dir().context("failed to determine current directory")?;

    match cli.command {
        Commands::Init => cmd_init(&cwd),
        Commands::Snap { message } => cmd_snap(&cwd, message),
        Commands::Ledger { command } => match command {
            LedgerCommands::Log { limit } => cmd_ledger_log(&cwd, limit),
            LedgerCommands::Verify => cmd_ledger_verify(&cwd),
        },
        Commands::Tx { command } => match command {
            TxCommands::Begin { message } => cmd_tx_begin(&cwd, message),
            TxCommands::Status => cmd_tx_status(&cwd),
            TxCommands::Diff { stat } => cmd_tx_diff(&cwd, stat),
            TxCommands::Verify { allow_policy_edit } => cmd_tx_verify(&cwd, allow_policy_edit),
            TxCommands::Commit {
                force,
                allow_policy_edit,
            } => cmd_tx_commit(&cwd, force, allow_policy_edit),
            TxCommands::Abort => cmd_tx_abort(&cwd),
        },
        Commands::Run {
            task,
            profile,
            dry_run,
            max_turns,
        } => cmd_run(&cwd, &task, profile.as_deref(), dry_run, max_turns),
        Commands::Doctor => cmd_doctor(&cwd),
        #[cfg(feature = "server")]
        Commands::Serve {
            host,
            port,
            allow_remote,
        } => server::run_serve(&cwd, &host, port, allow_remote),
    }
}

fn cmd_init(root: &Path) -> Result<()> {
    let store = CasStore::init(root).context("failed to initialize .erust store")?;
    let _lock = WorkspaceLock::acquire(root).context("failed to acquire workspace lock")?;
    let ledger = Ledger::open(root);

    if ledger.path().exists() {
        let existing = ledger
            .read_all()
            .context("failed to read existing ledger")?;
        if !existing.is_empty() {
            let created_policy = write_default_policy_if_absent(root)
                .context("failed to write default erust.toml")?;
            if created_policy {
                println!(
                    "Created default policy at {}",
                    root.join(POLICY_FILE).display()
                );
            }
            println!(
                "Already initialized at {} ({} ledger entries)",
                store.erust_dir().display(),
                existing.len()
            );
            return Ok(());
        }
    }

    let created_policy =
        write_default_policy_if_absent(root).context("failed to write default erust.toml")?;
    let entry = ledger
        .append(NewLedgerEntry {
            tx_id: None,
            event: LedgerEvent::Init,
            pre_tree_hash: None,
            post_tree_hash: None,
            summary: "initialized erust workspace".to_owned(),
        })
        .context("failed to write genesis ledger entry")?;

    println!(
        "Initialized Erust workspace at {} (genesis seq={}, hash={})",
        store.erust_dir().display(),
        entry.seq,
        entry.entry_hash
    );
    if created_policy {
        println!(
            "Created default policy at {}",
            root.join(POLICY_FILE).display()
        );
    }
    Ok(())
}

fn cmd_snap(root: &Path, message: Option<String>) -> Result<()> {
    let _lock = WorkspaceLock::acquire(root).context("failed to acquire workspace lock")?;
    let store =
        CasStore::open(root).context("workspace not initialized; run `erust init` first")?;
    let ledger = Ledger::open(root);
    if !ledger.path().exists() {
        bail!(
            "ledger not found at '{}'; run `erust init` first",
            ledger.path().display()
        );
    }

    let prev_entries = ledger
        .read_all()
        .context("failed to read existing ledger entries")?;
    let pre_tree_hash = prev_entries
        .iter()
        .rev()
        .find_map(|entry| entry.post_tree_hash.clone());

    let snap = store
        .snapshot_dir_with_stats(root)
        .context("failed to snapshot workspace")?;
    let file_count = snap.manifest.entries.len();
    let summary = message.unwrap_or_else(|| format!("snapshot {file_count} files"));

    let entry = ledger
        .append(NewLedgerEntry {
            tx_id: None,
            event: LedgerEvent::Snapshot,
            pre_tree_hash,
            post_tree_hash: Some(snap.manifest.tree_hash.clone()),
            summary,
        })
        .context("failed to append snapshot ledger entry")?;

    println!("tree_hash: {}", snap.manifest.tree_hash);
    println!("files: {file_count}");
    println!("blobs_new: {}", snap.new_blobs);
    println!("blobs_deduplicated: {}", snap.deduplicated_blobs);
    println!("ledger_seq: {}", entry.seq);
    Ok(())
}

fn cmd_ledger_log(root: &Path, limit: Option<usize>) -> Result<()> {
    let ledger = Ledger::open(root);
    if !ledger.path().exists() {
        bail!(
            "ledger not found at '{}'; run `erust init` first",
            ledger.path().display()
        );
    }

    let entries = ledger.read_all().context("failed to read ledger entries")?;
    let take_count = limit.unwrap_or(entries.len());

    for entry in entries.iter().rev().take(take_count) {
        println!(
            "#{} [{}] ts={} hash={} prev={}",
            entry.seq, entry.event, entry.timestamp_ms, entry.entry_hash, entry.prev_hash
        );
        if let Some(tx_id) = &entry.tx_id {
            println!("  tx_id: {tx_id}");
        }
        if entry.pre_tree_hash.is_some() || entry.post_tree_hash.is_some() {
            println!(
                "  tree: {} -> {}",
                entry.pre_tree_hash.as_deref().unwrap_or("none"),
                entry.post_tree_hash.as_deref().unwrap_or("none")
            );
        }
        println!("  summary: {}", entry.summary);
    }

    Ok(())
}

fn cmd_ledger_verify(root: &Path) -> Result<()> {
    let ledger = Ledger::open(root);
    let report = ledger.verify().context("ledger verification failed")?;

    if report.entries_verified == 0 {
        bail!(
            "ledger verification failed: '{}' is empty (missing genesis entry)",
            ledger.path().display()
        );
    }

    println!(
        "OK: verified {} ledger entries (head seq={}, hash={})",
        report.entries_verified,
        report.head_seq.unwrap_or(0),
        report.head_hash.as_deref().unwrap_or("none")
    );
    Ok(())
}

fn cmd_tx_begin(root: &Path, message: Option<String>) -> Result<()> {
    let _lock = WorkspaceLock::acquire(root).context("failed to acquire workspace lock")?;
    let description = message.unwrap_or_else(|| "transaction".to_owned());
    let meta = tx_begin(root, &description).context("failed to begin transaction")?;
    let raw_stage = stage_dir(root, &meta.tx_id).context("failed to resolve stage path")?;
    let abs_stage = std::path::absolute(&raw_stage).unwrap_or(raw_stage);

    println!("tx_id: {}", meta.tx_id);
    println!("stage: {}", abs_stage.display());
    println!("pre_tree_hash: {}", meta.pre_tree_hash);
    Ok(())
}

fn cmd_tx_status(root: &Path) -> Result<()> {
    let Some(meta) = active_tx(root).context("failed to inspect active transaction")? else {
        println!("No active transaction");
        return Ok(());
    };

    let diff = tx_diff(root, &meta.tx_id).context("failed to compute staged diff")?;
    let raw_stage = stage_dir(root, &meta.tx_id).context("failed to resolve stage path")?;
    let abs_stage = std::path::absolute(&raw_stage).unwrap_or(raw_stage);

    println!("tx_id: {}", meta.tx_id);
    println!("status: {}", meta.status);
    println!("stage: {}", abs_stage.display());
    println!("pre_tree_hash: {}", meta.pre_tree_hash);
    println!(
        "changed_files: {} (+{} ~{} -{})",
        diff.changed_file_count(),
        diff.added.len(),
        diff.modified.len(),
        diff.deleted.len()
    );
    println!("description: {}", meta.description);
    Ok(())
}

fn cmd_tx_diff(root: &Path, stat: bool) -> Result<()> {
    let meta = require_active_tx(root)?;
    let diff = tx_diff(root, &meta.tx_id).context("failed to compute staged diff")?;

    if diff.files.is_empty() {
        println!("No changes in staging area.");
        return Ok(());
    }

    if stat {
        for file in &diff.files {
            let code = match file.kind {
                FileChangeKind::Added => "A",
                FileChangeKind::Modified => "M",
                FileChangeKind::Deleted => "D",
            };
            if file.is_binary {
                println!("{code} {} (binary)", file.path);
            } else {
                println!(
                    "{code} {} (+{} -{})",
                    file.path, file.lines_added, file.lines_deleted
                );
            }
        }
        println!(
            "Total: {} files changed, +{} -{} lines",
            diff.changed_file_count(),
            diff.total_lines_added,
            diff.total_lines_deleted
        );
        return Ok(());
    }

    for file in &diff.files {
        if file.is_binary {
            println!("Binary file {} changed", file.path);
        } else if let Some(unified) = &file.unified_diff {
            print!("{unified}");
            if !unified.ends_with('\n') {
                println!();
            }
        } else {
            println!("Mode changed: {}", file.path);
        }
    }
    Ok(())
}

fn cmd_tx_verify(root: &Path, allow_policy_edit: bool) -> Result<()> {
    let _lock = WorkspaceLock::acquire(root).context("failed to acquire workspace lock")?;
    let meta = require_active_tx(root)?;
    let options = VerifyOptions { allow_policy_edit };
    let report = verify_tx_with_options(root, &meta.tx_id, options)
        .context("failed to verify transaction policy")?;

    if !report.passed {
        print_verify_failure(&report);
        bail!(
            "transaction {} rejected by policy ({} violation(s))",
            report.tx_id,
            report.violations.len()
        );
    }

    println!(
        "OK: transaction {} verified ({} files changed, {} gates passed)",
        report.tx_id,
        report.diff.changed_file_count(),
        report.gate_results.len()
    );
    Ok(())
}

fn cmd_tx_commit(root: &Path, force: bool, allow_policy_edit: bool) -> Result<()> {
    let _lock = WorkspaceLock::acquire(root).context("failed to acquire workspace lock")?;
    let meta = require_active_tx(root)?;
    let options = VerifyOptions { allow_policy_edit };
    let verify_report = verify_tx_with_options(root, &meta.tx_id, options)
        .context("failed to verify transaction policy")?;
    if !verify_report.passed {
        print_verify_failure(&verify_report);
        bail!(
            "commit blocked: transaction {} rejected by policy ({} violation(s))",
            verify_report.tx_id,
            verify_report.violations.len()
        );
    }

    let report = tx_commit_checked(
        root,
        &meta.tx_id,
        force,
        Some(&verify_report.stage_tree_hash),
    )
    .context("failed to commit transaction")?;

    println!("Committed transaction {}", report.meta.tx_id);
    println!("pre_tree_hash: {}", report.meta.pre_tree_hash);
    println!(
        "post_tree_hash: {}",
        report.meta.post_tree_hash.as_deref().unwrap_or("none")
    );
    println!(
        "changes: +{} ~{} -{}",
        report.added.len(),
        report.modified.len(),
        report.deleted.len()
    );
    Ok(())
}

fn print_verify_failure(report: &VerifyReport) {
    for violation in &report.violations {
        eprintln!("POLICY VIOLATION: {violation}");
    }
    for gate in &report.gate_results {
        if !gate.passed {
            if !gate.stdout.is_empty() {
                eprintln!(
                    "--- gate stdout ({}) ---\n{}",
                    gate.argv.join(" "),
                    gate.stdout
                );
            }
            if !gate.stderr.is_empty() {
                eprintln!(
                    "--- gate stderr ({}) ---\n{}",
                    gate.argv.join(" "),
                    gate.stderr
                );
            }
        }
    }
}

fn cmd_tx_abort(root: &Path) -> Result<()> {
    let _lock = WorkspaceLock::acquire(root).context("failed to acquire workspace lock")?;
    let meta = require_active_tx(root)?;
    let aborted = tx_abort(root, &meta.tx_id).context("failed to abort transaction")?;
    println!(
        "Aborted transaction {} (live workspace unchanged)",
        aborted.tx_id
    );
    Ok(())
}

fn cmd_doctor(root: &Path) -> Result<()> {
    let mut issues = 0usize;
    let erust_dir = root.join(ERUST_DIR);
    if !erust_dir.is_dir() {
        bail!(
            "workspace not initialized (missing '{}'); run `erust init`",
            erust_dir.display()
        );
    }

    match WorkspaceLock::acquire(root) {
        Ok(_guard) => println!("lock: ok (unlocked)"),
        Err(err) => {
            println!("lock: WARN ({err})");
            issues += 1;
        }
    }

    match PolicyConfig::load(root) {
        Ok(cfg) => {
            let required_denies = ["erust.toml", ".cargo/**", "build.rs", ".env"];
            let missing: Vec<&str> = required_denies
                .iter()
                .copied()
                .filter(|pat| !cfg.paths.deny.iter().any(|d| d.eq_ignore_ascii_case(pat)))
                .collect();
            if missing.is_empty() {
                println!("policy: ok (security defaults present)");
            } else {
                println!(
                    "policy: WARN (missing recommended deny rules: {})",
                    missing.join(", ")
                );
                issues += 1;
            }
        }
        Err(err) => {
            println!("policy: ERROR ({err})");
            issues += 1;
        }
    }

    match Ledger::open(root).verify() {
        Ok(report) if report.entries_verified > 0 => {
            println!(
                "ledger: ok ({} entries verified, head seq={})",
                report.entries_verified,
                report.head_seq.unwrap_or(0)
            );
        }
        Ok(_) => {
            println!("ledger: ERROR (empty ledger, missing genesis entry)");
            issues += 1;
        }
        Err(err) => {
            println!("ledger: ERROR ({err})");
            issues += 1;
        }
    }

    match active_tx(root) {
        Ok(Some(meta)) => println!("active_tx: {} (status={})", meta.tx_id, meta.status),
        Ok(None) => println!("active_tx: none"),
        Err(err) => {
            println!("active_tx: ERROR ({err})");
            issues += 1;
        }
    }

    let mut orphaned_stages = Vec::new();
    let tx_root = erust_dir.join(TX_DIR);
    if let Ok(entries) = fs::read_dir(&tx_root) {
        for entry in entries.flatten() {
            let p = entry.path();
            let meta_file = p.join(META_FILE);
            let stage_path = p.join(STAGE_DIR);
            if !meta_file.is_file() || !stage_path.exists() {
                continue;
            }
            if let Ok(bytes) = fs::read(&meta_file)
                && let Ok(meta) = serde_json::from_slice::<TxMeta>(&bytes)
                && !meta.status.is_open()
            {
                orphaned_stages.push(format!("{} ({})", meta.tx_id, meta.status));
            }
        }
    }
    if orphaned_stages.is_empty() {
        println!("orphaned_stages: none");
    } else {
        println!("orphaned_stages: WARN ({})", orphaned_stages.join(", "));
        issues += 1;
    }

    let mut stale_tmps = 0usize;
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(".erust-tmp-"))
            {
                stale_tmps += 1;
            }
        }
    }
    if stale_tmps == 0 {
        println!("stale_temp_files: none");
    } else {
        println!("stale_temp_files: WARN ({stale_tmps} found in root)");
        issues += 1;
    }

    let src = erust_dir.join(".reflink_probe_src");
    let dst = erust_dir.join(".reflink_probe_dst");
    let reflink_ok = fs::write(&src, b"probe")
        .ok()
        .and_then(|()| reflink_copy::reflink(&src, &dst).ok())
        .is_some();
    let _ = fs::remove_file(&src);
    let _ = fs::remove_file(&dst);
    println!(
        "reflink: {}",
        if reflink_ok {
            "supported (CoW cloning)"
        } else {
            "unavailable (copy fallback)"
        }
    );

    if issues > 0 {
        bail!("doctor reported {issues} issue(s)");
    }
    Ok(())
}

fn require_active_tx(root: &Path) -> Result<TxMeta> {
    active_tx(root)
        .context("failed to inspect active transaction")?
        .context("no active transaction; run `erust tx begin` first")
}

fn cmd_run(
    root: &Path,
    task: &str,
    profile_override: Option<&str>,
    dry_run: bool,
    max_turns_override: Option<usize>,
) -> Result<()> {
    let _lock = WorkspaceLock::acquire(root).context("failed to acquire workspace lock")?;
    let config = PolicyConfig::load(root).context("failed to load erust.toml")?;
    let profile_name = profile_override.unwrap_or(config.router.default_profile.as_str());
    let selected = config.router.profiles.get(profile_name).ok_or_else(|| {
        let available: Vec<&str> = config.router.profiles.keys().map(String::as_str).collect();
        anyhow::anyhow!(
            "router profile '{}' not found in erust.toml (available: {})",
            profile_name,
            available.join(", ")
        )
    })?;

    let router = RouterClient::new(ProfileConfig {
        base_url: selected.base_url.clone(),
        model: selected.model.clone(),
        api_key_env: selected.api_key_env.clone(),
        temperature: selected.temperature,
        max_tokens: selected.max_tokens,
    })
    .context("failed to initialize LLM router")?
    .with_timeout(std::time::Duration::from_secs(
        config.commands.timeout_secs.max(1),
    ));

    let tx_desc = format!("run: {}", truncate_utf8(task, 80));
    let meta = tx_begin(root, &tx_desc).context("failed to begin transaction for agent run")?;
    let stage = stage_dir(root, &meta.tx_id).context("failed to resolve stage path")?;

    let mut registry = ToolRegistry::new(root, &stage, config.clone());
    if let Err(err) = registry.connect_configured_servers() {
        drop(registry);
        let _ = tx_abort(root, &meta.tx_id);
        return Err(err).context("failed to connect configured MCP server");
    }

    let tool_specs: Vec<ToolSpec> = registry
        .definitions()
        .iter()
        .map(|def| ToolSpec::function(&def.name, &def.description, def.input_schema.clone()))
        .collect();

    let system_prompt = "You are ErustLLM's coding agent operating inside an isolated staging copy \
of the workspace. Use the provided tools to inspect files, make minimal edits, and run allowed \
checks. Never attempt to weaken erust.toml or access .git/, .erust/, or secret files. When the \
task is complete and ready for policy/gate verification, respond with a concise plain-text \
summary without tool calls.";

    let max_turns = max_turns_override.unwrap_or(config.agent.max_turns).max(1);
    let max_gate_retries = config.agent.max_gate_retries;
    let max_context_bytes = config.agent.max_context_bytes.max(1024);
    let tool_output_cap = (max_context_bytes / 2).max(1024);

    let initial_budget = max_context_bytes
        .saturating_sub(system_prompt.len() + task.len() + 256)
        .max(256);
    let initial_context = build_initial_context(root, &meta.pre_tree_hash, &config, initial_budget);
    let initial_user_msg = format!("{task}\n\n{initial_context}");
    let mut messages = vec![
        ChatMessage::system(system_prompt),
        ChatMessage::user(initial_user_msg),
    ];

    let mut turns = 0usize;
    let mut gate_retries = 0usize;
    // `erust run` NEVER allows overriding the hardcoded deny on erust.toml / .git / .erust.
    let run_verify_opts = VerifyOptions {
        allow_policy_edit: false,
    };

    while turns < max_turns {
        turns += 1;
        trim_messages(&mut messages, max_context_bytes);

        let response = match router.chat(&messages, &tool_specs) {
            Ok(resp) => resp,
            Err(err) => {
                drop(registry);
                let _ = tx_abort(root, &meta.tx_id);
                return Err(err).context("LLM router request failed");
            }
        };

        let tool_calls = response
            .message
            .tool_calls
            .clone()
            .filter(|calls| !calls.is_empty());

        if let Some(calls) = tool_calls {
            messages.push(response.message);
            for call in calls {
                let parsed_args = if call.function.arguments.trim().is_empty() {
                    Ok(serde_json::json!({}))
                } else {
                    serde_json::from_str::<serde_json::Value>(&call.function.arguments)
                };

                let tool_text = match parsed_args {
                    Ok(args) => match registry.execute(&meta.tx_id, &call.function.name, args) {
                        Ok(out) => {
                            if out.is_error {
                                format!("ERROR:\n{}", out.content)
                            } else {
                                out.content
                            }
                        }
                        Err(err) => {
                            drop(registry);
                            let _ = tx_abort(root, &meta.tx_id);
                            return Err(err).context("tool execution failed");
                        }
                    },
                    Err(err) => {
                        format!(
                            "ERROR: invalid JSON arguments for tool '{}': {err}",
                            call.function.name
                        )
                    }
                };

                messages.push(ChatMessage::tool_result(
                    call.id,
                    truncate_utf8(&tool_text, tool_output_cap),
                ));
            }
            continue;
        }

        let final_summary = response.message.content.clone().unwrap_or_default();
        messages.push(response.message);

        let verify_report = verify_tx_with_options(root, &meta.tx_id, run_verify_opts)
            .context("failed to verify transaction policy")?;
        if verify_report.passed {
            drop(registry);
            if dry_run {
                let abs_stage = std::path::absolute(&stage).unwrap_or(stage);
                println!(
                    "DRY RUN: transaction {} verified (not committed)",
                    meta.tx_id
                );
                println!("profile: {profile_name}");
                println!("stage: {}", abs_stage.display());
                println!("turns: {turns}");
                println!("gate_retries: {gate_retries}");
                println!(
                    "changes: +{} ~{} -{} (lines +{} -{})",
                    verify_report.diff.added.len(),
                    verify_report.diff.modified.len(),
                    verify_report.diff.deleted.len(),
                    verify_report.diff.total_lines_added,
                    verify_report.diff.total_lines_deleted
                );
                if !final_summary.trim().is_empty() {
                    println!("summary: {}", final_summary.trim());
                }
                return Ok(());
            }

            let committed = tx_commit_checked(
                root,
                &meta.tx_id,
                false,
                Some(&verify_report.stage_tree_hash),
            )
            .context("failed to commit transaction")?;
            println!("Committed transaction {}", committed.meta.tx_id);
            println!("profile: {profile_name}");
            println!("turns: {turns}");
            println!("gate_retries: {gate_retries}");
            println!("pre_tree_hash: {}", committed.meta.pre_tree_hash);
            println!(
                "post_tree_hash: {}",
                committed.meta.post_tree_hash.as_deref().unwrap_or("none")
            );
            println!(
                "changes: +{} ~{} -{}",
                committed.added.len(),
                committed.modified.len(),
                committed.deleted.len()
            );
            if !final_summary.trim().is_empty() {
                println!("summary: {}", final_summary.trim());
            }
            return Ok(());
        }

        print_verify_failure(&verify_report);
        if gate_retries < max_gate_retries && turns < max_turns {
            gate_retries += 1;
            set_tx_status(root, &meta.tx_id, TxStatus::Active)
                .context("failed to reopen transaction for retry")?;
            let feedback = format_verify_feedback(&verify_report, gate_retries, max_gate_retries);
            messages.push(ChatMessage::user(truncate_utf8(&feedback, tool_output_cap)));
            continue;
        }

        drop(registry);
        bail!(
            "transaction {} rejected after {} gate retry attempt(s) ({} violation(s))",
            verify_report.tx_id,
            gate_retries,
            verify_report.violations.len()
        );
    }

    drop(registry);
    let _ = tx_abort(root, &meta.tx_id);
    bail!("agent exceeded max_turns ({max_turns}) without passing verification");
}

fn trim_messages(messages: &mut Vec<ChatMessage>, max_context_bytes: usize) {
    while messages.len() > 2 && messages_byte_len(messages) > max_context_bytes {
        let mut remove_end = 3;
        while remove_end < messages.len() && messages[remove_end].role == Role::Tool {
            remove_end += 1;
        }
        if remove_end >= messages.len() {
            break;
        }
        messages.drain(2..remove_end);
    }
}

fn messages_byte_len(messages: &[ChatMessage]) -> usize {
    serde_json::to_vec(messages).map(|v| v.len()).unwrap_or(0)
}

fn format_verify_feedback(report: &VerifyReport, attempt: usize, max_retries: usize) -> String {
    let mut out = format!(
        "Verification failed (retry {attempt}/{max_retries}). Fix the issues inside the staging \
workspace and respond without tool calls once ready to re-verify.\nViolations:\n"
    );
    for v in &report.violations {
        out.push_str(&format!("- {v}\n"));
    }
    for gate in &report.gate_results {
        if !gate.passed {
            if !gate.stdout.is_empty() {
                out.push_str(&format!(
                    "\nGate stdout ({}):\n{}\n",
                    gate.argv.join(" "),
                    gate.stdout
                ));
            }
            if !gate.stderr.is_empty() {
                out.push_str(&format!(
                    "\nGate stderr ({}):\n{}\n",
                    gate.argv.join(" "),
                    gate.stderr
                ));
            }
        }
    }
    out
}

fn build_initial_context(
    root: &Path,
    pre_tree_hash: &str,
    config: &PolicyConfig,
    max_bytes: usize,
) -> String {
    let mut out = String::from("Workspace policy constraints (erust.toml):\n");
    out.push_str(&format!(
        "- paths.allow: {}\n- paths.deny: {}\n",
        config.paths.allow.join(", "),
        config.paths.deny.join(", ")
    ));
    out.push_str(&format!(
        "- limits: max_files_changed={}, max_lines_added={}, max_lines_deleted={}, max_file_bytes={}, allow_binary_writes={}\n",
        config.limits.max_files_changed,
        config.limits.max_lines_added,
        config.limits.max_lines_deleted,
        config.limits.max_file_bytes,
        config.limits.allow_binary_writes
    ));
    out.push_str(&format!(
        "- commands.allow_prefixes: {}\n- gates.pre_commit: {} gate(s)\n",
        config.commands.allow_prefixes.join(", "),
        config.gates.pre_commit.len()
    ));

    if let Ok(store) = CasStore::open(root)
        && let Ok(manifest) = store.get_manifest(pre_tree_hash)
    {
        // Filter out policy-denied filenames (e.g., .env, *.key) so secret inventories are not leaked.
        let visible: Vec<&str> = manifest
            .entries
            .iter()
            .filter(|e| config.check_path(&e.path).ok().flatten().is_none())
            .map(|e| e.path.as_str())
            .collect();
        out.push_str(&format!(
            "\nWorkspace files ({} allowed tracked):\n",
            visible.len()
        ));
        let cap = visible.len().min(200);
        for path in visible.iter().take(cap) {
            if out.len() + path.len() + 4 > max_bytes {
                out.push_str("...(file list truncated to fit context budget)\n");
                break;
            }
            out.push_str(&format!("- {path}\n"));
        }
        if visible.len() > cap {
            out.push_str(&format!(
                "...({} more files omitted)\n",
                visible.len() - cap
            ));
        }
    }

    truncate_utf8(&out, max_bytes)
}
