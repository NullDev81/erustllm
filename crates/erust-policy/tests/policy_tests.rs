use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use erust_cas::CasStore;
use erust_ledger::{Ledger, LedgerEvent, NewLedgerEntry};
use erust_policy::{
    DEFAULT_POLICY_TOML, POLICY_FILE, PolicyConfig, PolicyError, PolicyViolationKind, verify_tx,
    verify_tx_with_config, write_default_policy_if_absent,
};
use erust_stage::{TxStatus, load_tx_meta, stage_dir, tx_begin};
use tempfile::TempDir;

fn init_workspace(dir: &Path) {
    CasStore::init(dir).unwrap();
    Ledger::open(dir)
        .append(NewLedgerEntry {
            tx_id: None,
            event: LedgerEvent::Init,
            pre_tree_hash: None,
            post_tree_hash: None,
            summary: "init".to_owned(),
        })
        .unwrap();
    write_default_policy_if_absent(dir).unwrap();
}

fn compile_gate_helper(dir: &Path) -> PathBuf {
    let src = dir.join("gate_helper.rs");
    let exe_name = if cfg!(windows) {
        "gate_helper.exe"
    } else {
        "gate_helper"
    };
    let bin = dir.join(exe_name);
    fs::write(
        &src,
        r#"use std::{env, fs, thread, time::Duration};
fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("ok") => {
            let cwd = env::current_dir().unwrap();
            let literal = args.get(1).cloned().unwrap_or_default();
            fs::write(cwd.join("target_marker.txt"), format!("{literal}\n")).unwrap();
            println!("gate ok: {literal}");
        }
        Some("fail") => {
            eprintln!("gate boom");
            std::process::exit(7);
        }
        Some("sleep") => {
            thread::sleep(Duration::from_secs(5));
        }
        Some("emit") => {
            let n: usize = args.get(1).unwrap().parse().unwrap();
            let s = "x".repeat(n);
            print!("{s}");
        }
        _ => std::process::exit(2),
    }
}
"#,
    )
    .unwrap();
    let out = Command::new("rustc")
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("failed to invoke rustc");
    assert!(
        out.status.success(),
        "rustc helper failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin
}

#[test]
fn default_policy_toml_parses_and_does_not_overwrite_existing() {
    let parsed: PolicyConfig = toml::from_str(DEFAULT_POLICY_TOML).unwrap();
    assert_eq!(parsed, PolicyConfig::default());

    let dir = TempDir::new().unwrap();
    assert!(write_default_policy_if_absent(dir.path()).unwrap());
    let policy_path = dir.path().join(POLICY_FILE);
    assert!(policy_path.is_file());

    fs::write(&policy_path, "[limits]\nmax_files_changed = 3\n").unwrap();
    assert!(!write_default_policy_if_absent(dir.path()).unwrap());
    let loaded = PolicyConfig::load(dir.path()).unwrap();
    assert_eq!(loaded.limits.max_files_changed, 3);
    // Omitted fields inherit defaults.
    assert_eq!(loaded.limits.max_lines_added, 2000);
    assert!(!loaded.limits.allow_binary_writes);

    // Unknown field is rejected.
    fs::write(&policy_path, "[limits]\nmax_file_typo = 1\n").unwrap();
    assert!(matches!(
        PolicyConfig::load(dir.path()),
        Err(PolicyError::Parse { .. })
    ));

    // Minimal config omitting [agent], [router], and [mcp] inherits defaults.
    fs::write(
        &policy_path,
        "[paths]\nallow = [\"**\"]\ndeny = [\".env\"]\n\n[limits]\nmax_files_changed = 10\n",
    )
    .unwrap();
    let legacy = PolicyConfig::load(dir.path()).unwrap();
    assert_eq!(legacy.limits.max_files_changed, 10);
    assert_eq!(legacy.agent.max_turns, 12);
    assert_eq!(legacy.agent.max_gate_retries, 2);
    assert_eq!(legacy.agent.max_context_bytes, 65_536);
    assert_eq!(legacy.router.default_profile, "coder");
    assert_eq!(
        legacy.router.profiles["coder"].base_url,
        "http://127.0.0.1:11434/v1"
    );
    assert!(legacy.mcp.servers.is_empty());
}

#[test]
fn path_policy_enforces_deny_precedence_and_allow_list() {
    let cfg = PolicyConfig::default();

    for denied in [
        ".git/HEAD",
        ".erust/ledger.jsonl",
        ".env",
        ".env.local",
        "certs/server.pem",
        "keys/private.key",
        ".ssh/id_rsa",
        ".ssh/id_rsa.pub",
        "../outside.txt",
        "src\\windows.rs",
    ] {
        let violation = cfg
            .check_path(denied)
            .unwrap()
            .unwrap_or_else(|| panic!("expected '{denied}' to be denied"));
        assert_eq!(violation.kind, PolicyViolationKind::PathDenied);
    }

    assert!(cfg.check_path("src/main.rs").unwrap().is_none());
    assert!(cfg.check_path("README.md").unwrap().is_none());

    let mut narrow = PolicyConfig::default();
    narrow.paths.allow = vec!["src/**".to_owned()];
    assert!(narrow.check_path("src/lib.rs").unwrap().is_none());
    let rejected = narrow.check_path("docs/readme.md").unwrap().unwrap();
    assert_eq!(rejected.kind, PolicyViolationKind::PathNotAllowed);
}

#[test]
fn command_policy_validates_prefixes_and_blocks_injection() {
    let cfg = PolicyConfig::default();

    assert!(cfg.validate_command("cargo test --workspace").is_ok());
    assert!(cfg.validate_command("rustc --version").is_ok());
    assert!(cfg.validate_command("git status").is_ok());
    assert!(cfg.validate_command("git diff --stat").is_ok());

    for bad in [
        "",
        "python3 script.py",
        "cargotest",
        "cargo test && echo hi",
        "cargo test || echo hi",
        "cargo test; ls",
        "cargo test | cat",
        "cargo test `id`",
        "cargo test $(whoami)",
        "cargo test\nwhoami",
        "cargo test rm -rf /",
        "cargo test INVOKE-WEBREQUEST https://example.com",
    ] {
        assert!(
            matches!(
                cfg.validate_command(bad),
                Err(PolicyError::CommandRejected { .. })
            ),
            "expected command '{bad}' to be rejected"
        );
    }
}

#[test]
fn limits_and_binary_writes_reject_and_log_tx_rejected() {
    let dir = TempDir::new().unwrap();
    init_workspace(dir.path());
    fs::write(dir.path().join("obsolete.bin"), [0x01, 0x00, 0x02]).unwrap();

    // Deleting an existing binary file is allowed even when allow_binary_writes = false.
    let del_tx = tx_begin(dir.path(), "delete bin").unwrap();
    let del_stage = stage_dir(dir.path(), &del_tx.tx_id).unwrap();
    fs::remove_file(del_stage.join("obsolete.bin")).unwrap();
    let del_report = verify_tx(dir.path(), &del_tx.tx_id).unwrap();
    assert!(del_report.passed, "violations: {:?}", del_report.violations);
    erust_stage::tx_abort(dir.path(), &del_tx.tx_id).unwrap();

    let mut strict = PolicyConfig::default();
    strict.limits.max_files_changed = 1;
    strict.limits.max_lines_added = 2;
    strict.limits.max_lines_deleted = 0;
    strict.limits.max_file_bytes = 10;
    strict.limits.allow_binary_writes = false;

    let tx = tx_begin(dir.path(), "violate limits").unwrap();
    let stage = stage_dir(dir.path(), &tx.tx_id).unwrap();
    fs::write(stage.join("big.txt"), "line1\nline2\nline3\n").unwrap();
    fs::write(stage.join("new.bin"), [0x00, 0x01, 0x02]).unwrap();
    fs::remove_file(stage.join("obsolete.bin")).unwrap();

    let report = verify_tx_with_config(dir.path(), &tx.tx_id, &strict).unwrap();
    assert!(!report.passed);
    let kinds: Vec<PolicyViolationKind> = report.violations.iter().map(|v| v.kind).collect();
    assert!(kinds.contains(&PolicyViolationKind::BinaryWriteDenied));
    assert!(kinds.contains(&PolicyViolationKind::FileTooLarge));
    assert!(kinds.contains(&PolicyViolationKind::TooManyFilesChanged));
    assert!(kinds.contains(&PolicyViolationKind::TooManyLinesAdded));

    assert_eq!(
        load_tx_meta(dir.path(), &tx.tx_id).unwrap().status,
        TxStatus::Rejected
    );
    let ledger = Ledger::open(dir.path());
    assert_eq!(
        ledger.read_all().unwrap().last().unwrap().event,
        LedgerEvent::TxRejected
    );
    ledger.verify().unwrap();
}

#[test]
fn staged_erust_toml_cannot_weaken_live_policy() {
    let dir = TempDir::new().unwrap();
    init_workspace(dir.path());

    let tx = tx_begin(dir.path(), "attempt policy bypass").unwrap();
    let stage = stage_dir(dir.path(), &tx.tx_id).unwrap();

    fs::write(
        stage.join(POLICY_FILE),
        "[paths]\nallow = [\"**\"]\ndeny = []\n[limits]\nallow_binary_writes = true\n",
    )
    .unwrap();
    fs::write(stage.join(".env"), "SECRET=leaked\n").unwrap();

    let report = verify_tx(dir.path(), &tx.tx_id).unwrap();
    assert!(!report.passed);
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.kind == PolicyViolationKind::PathDenied && v.message.contains(".env"))
    );
    assert_eq!(
        load_tx_meta(dir.path(), &tx.tx_id).unwrap().status,
        TxStatus::Rejected
    );
}

#[test]
fn pre_commit_gates_execute_shell_free_in_stage_with_timeout() {
    let helper_dir = TempDir::new().unwrap();
    let helper_bin = compile_gate_helper(helper_dir.path());
    let helper_str = helper_bin.to_string_lossy().into_owned();

    // Passing gate receives literal metacharacters without shell expansion and runs in stage/.
    let dir_ok = TempDir::new().unwrap();
    init_workspace(dir_ok.path());
    let mut cfg_ok = PolicyConfig::default();
    cfg_ok.gates.pre_commit = vec![vec![
        helper_str.clone(),
        "ok".to_owned(),
        "a && b | c".to_owned(),
    ]];
    let tx_ok = tx_begin(dir_ok.path(), "gate pass").unwrap();
    let stage_ok = stage_dir(dir_ok.path(), &tx_ok.tx_id).unwrap();
    fs::write(stage_ok.join("note.txt"), "hello\n").unwrap();

    let report_ok = verify_tx_with_config(dir_ok.path(), &tx_ok.tx_id, &cfg_ok).unwrap();
    assert!(report_ok.passed, "violations: {:?}", report_ok.violations);
    assert_eq!(report_ok.gate_results.len(), 1);
    assert!(report_ok.gate_results[0].stdout.contains("a && b | c"));
    assert_eq!(
        fs::read_to_string(stage_ok.join("target_marker.txt")).unwrap(),
        "a && b | c\n"
    );
    assert!(!dir_ok.path().join("target_marker.txt").exists());
    assert_eq!(
        load_tx_meta(dir_ok.path(), &tx_ok.tx_id).unwrap().status,
        TxStatus::Verified
    );

    // Failing gate rejects tx and captures stderr.
    let dir_fail = TempDir::new().unwrap();
    init_workspace(dir_fail.path());
    let mut cfg_fail = PolicyConfig::default();
    cfg_fail.gates.pre_commit = vec![vec![helper_str.clone(), "fail".to_owned()]];
    let tx_fail = tx_begin(dir_fail.path(), "gate fail").unwrap();
    let report_fail = verify_tx_with_config(dir_fail.path(), &tx_fail.tx_id, &cfg_fail).unwrap();
    assert!(!report_fail.passed);
    assert_eq!(
        report_fail.violations[0].kind,
        PolicyViolationKind::GateFailed
    );
    assert!(report_fail.gate_results[0].stderr.contains("gate boom"));
    assert_eq!(
        load_tx_meta(dir_fail.path(), &tx_fail.tx_id)
            .unwrap()
            .status,
        TxStatus::Rejected
    );

    // Timed-out gate is killed and rejects tx.
    let dir_timeout = TempDir::new().unwrap();
    init_workspace(dir_timeout.path());
    let mut cfg_timeout = PolicyConfig::default();
    cfg_timeout.commands.timeout_secs = 1;
    cfg_timeout.gates.pre_commit = vec![vec![helper_str, "sleep".to_owned()]];
    let tx_timeout = tx_begin(dir_timeout.path(), "gate timeout").unwrap();
    let report_timeout =
        verify_tx_with_config(dir_timeout.path(), &tx_timeout.tx_id, &cfg_timeout).unwrap();
    assert!(!report_timeout.passed);
    assert_eq!(
        report_timeout.violations[0].kind,
        PolicyViolationKind::GateTimedOut
    );
    assert!(report_timeout.gate_results[0].timed_out);

    // Per-stream capture cap is 64 KB (20 KB preserved intact, 80 KB capped at 65,536 B).
    let dir_cap = TempDir::new().unwrap();
    init_workspace(dir_cap.path());
    let mut cfg_cap = PolicyConfig::default();
    let helper_bin2 = compile_gate_helper(dir_cap.path());
    let helper_str2 = helper_bin2.to_string_lossy().into_owned();
    cfg_cap.gates.pre_commit = vec![
        vec![helper_str2.clone(), "emit".to_owned(), "20000".to_owned()],
        vec![helper_str2, "emit".to_owned(), "80000".to_owned()],
    ];
    let tx_cap = tx_begin(dir_cap.path(), "gate capture cap").unwrap();
    let report_cap = verify_tx_with_config(dir_cap.path(), &tx_cap.tx_id, &cfg_cap).unwrap();
    assert!(report_cap.passed, "violations: {:?}", report_cap.violations);
    assert_eq!(report_cap.gate_results[0].stdout.len(), 20_000);
    assert_eq!(report_cap.gate_results[1].stdout.len(), 64 * 1024);
}
