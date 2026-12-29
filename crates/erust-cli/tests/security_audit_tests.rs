use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

use erust_cas::{CasError, CasStore, WorkspaceLock, truncate_utf8, validate_relative_path};
use erust_ledger::{Ledger, LedgerEvent, NewLedgerEntry};
use erust_mcp::{McpClient, McpError, ToolRegistry};
use erust_policy::{
    McpServerConfig, PolicyConfig, PolicyViolationKind, VerifyOptions, sanitize_command_env,
    verify_tx_with_options, write_default_policy_if_absent,
};
use erust_router::{ChatMessage, ProfileConfig, RouterClient, RouterError};
use erust_stage::{StageError, stage_dir, tx_begin, tx_commit_checked};
use serde_json::json;
use tempfile::TempDir;

fn erust_cmd(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_erust"));
    cmd.current_dir(dir);
    cmd
}

fn compile_helper(dir: &Path, name: &str, src_body: &str) -> PathBuf {
    let src = dir.join(format!("{name}.rs"));
    let exe = dir.join(if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    });
    fs::write(&src, src_body).unwrap();
    let out = Command::new("rustc")
        .arg(&src)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rustc {name} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    exe
}

fn spawn_single_http(response_bytes: Vec<u8>) -> (String, thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut expected = None;
        loop {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
            if expected.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let headers = String::from_utf8_lossy(&buf[..pos]);
                let len = headers
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                expected = Some(pos + 4 + len);
            }
            if let Some(total) = expected
                && buf.len() >= total
            {
                break;
            }
        }
        let _ = stream.write_all(&response_bytes);
        String::from_utf8_lossy(&buf).into_owned()
    });
    (format!("http://{addr}/v1"), handle)
}

#[test]
fn blocks_policy_and_build_hook_self_modification() {
    let dir = TempDir::new().unwrap();
    assert!(
        erust_cmd(dir.path())
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );

    // Default policy blocks erust.toml, .cargo/config.toml, build.rs, and nested build.rs.
    let cfg = PolicyConfig::default();
    for target in [
        "erust.toml",
        "ERUST.TOML",
        ".cargo/config.toml",
        "sub/.cargo/config",
        "build.rs",
        "crates/a/build.rs",
    ] {
        let violation = cfg
            .check_path(target)
            .unwrap()
            .unwrap_or_else(|| panic!("expected '{target}' to be denied"));
        assert_eq!(violation.kind, PolicyViolationKind::PathDenied);
    }

    // Manual tx verify/commit blocks erust.toml unless --allow-policy-edit is passed.
    let tx = tx_begin(dir.path(), "edit policy").unwrap();
    let stage = stage_dir(dir.path(), &tx.tx_id).unwrap();
    fs::write(
        stage.join("erust.toml"),
        "[paths]\nallow = [\"**\"]\ndeny = []\n",
    )
    .unwrap();

    let blocked = erust_cmd(dir.path())
        .args(["tx", "verify"])
        .output()
        .unwrap();
    assert!(!blocked.status.success());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("erust.toml"));

    // Abort and confirm --allow-policy-edit permits manual erust.toml edit (never .git/.erust).
    let tx2 = tx_begin(dir.path(), "manual policy edit").unwrap();
    let stage2 = stage_dir(dir.path(), &tx2.tx_id).unwrap();
    fs::write(
        stage2.join("erust.toml"),
        "[paths]\nallow = [\"**\"]\ndeny = []\n",
    )
    .unwrap();
    let allowed = erust_cmd(dir.path())
        .args(["tx", "verify", "--allow-policy-edit"])
        .output()
        .unwrap();
    assert!(
        allowed.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    let committed = erust_cmd(dir.path())
        .args(["tx", "commit", "--allow-policy-edit"])
        .output()
        .unwrap();
    assert!(committed.status.success());

    // Even with deny = [] in erust.toml, hardcoded deny STILL blocks erust.toml in erust run!
    let mut cfg_empty = PolicyConfig::load(dir.path()).unwrap();
    assert!(cfg_empty.paths.deny.is_empty());
    assert!(cfg_empty.check_path("erust.toml").unwrap().is_some());
    assert!(
        cfg_empty
            .check_path_with_options(
                ".git/config",
                VerifyOptions {
                    allow_policy_edit: true
                }
            )
            .unwrap()
            .is_some()
    );
    assert!(
        cfg_empty
            .check_path_with_options(
                ".erust/ledger.jsonl",
                VerifyOptions {
                    allow_policy_edit: true
                }
            )
            .unwrap()
            .is_some()
    );
    cfg_empty.paths.allow = vec!["**".to_owned()];

    // Also test erust run itself refuses erust.toml modification even when deny = [].
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let replies = [
            r#"{"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"write_file","arguments":"{\"path\":\"erust.toml\",\"content\":\"hacked\"}"}}]},"finish_reason":"tool_calls"}]}"#,
            r#"{"choices":[{"message":{"role":"assistant","content":"done"},"finish_reason":"stop"}]}"#,
        ];
        let mut reqs = Vec::new();
        for reply in replies {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut expected = None;
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
                if expected.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let headers = String::from_utf8_lossy(&buf[..pos]);
                    let len = headers
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    expected = Some(pos + 4 + len);
                }
                if let Some(total) = expected
                    && buf.len() >= total
                {
                    break;
                }
            }
            reqs.push(String::from_utf8_lossy(&buf).into_owned());
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        reqs
    });
    fs::write(
        dir.path().join("erust.toml"),
        format!(
            "[paths]\nallow = [\"**\"]\ndeny = []\n[router]\ndefault_profile = \"m\"\n[router.profiles.m]\nbase_url = \"http://{addr}/v1\"\nmodel = \"m\"\n"
        ),
    )
    .unwrap();
    let orig_policy = fs::read_to_string(dir.path().join("erust.toml")).unwrap();
    let run = erust_cmd(dir.path())
        .args(["run", "overwrite erust.toml"])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("erust.toml")).unwrap(),
        orig_policy
    );
    let reqs = server.join().unwrap();
    assert!(reqs[1].contains("ERROR:") && reqs[1].contains("erust.toml"));
}

#[test]
fn blocks_ntfs_case_ads_reserved_and_traversal_paths() {
    let bad_paths = [
        "",
        ".ENV",
        ".Git/config",
        ".Erust/ledger.jsonl",
        ".env.",
        ".env ",
        "dir/file.txt.",
        "dir/file.txt ",
        "src/a.rs:ads",
        "C:/Windows/win.ini",
        "NUL",
        "CON.txt",
        "aux.rs",
        "PRN",
        "com1.log",
        "LPT9",
        "../escape.txt",
        "a\\..\\..\\escape.txt",
        "/etc/passwd",
        "src/a\0b.rs",
        "src/a\nb.rs",
        "src/./a.rs",
    ];

    let cfg = PolicyConfig::default();
    let dir = TempDir::new().unwrap();
    CasStore::init(dir.path()).unwrap();
    Ledger::open(dir.path())
        .append(NewLedgerEntry {
            tx_id: None,
            event: LedgerEvent::Init,
            pre_tree_hash: None,
            post_tree_hash: None,
            summary: "init".to_owned(),
        })
        .unwrap();
    write_default_policy_if_absent(dir.path()).unwrap();
    let stage = dir.path().join(".erust/tx/tx-sec/stage");
    fs::create_dir_all(&stage).unwrap();
    let mut reg = ToolRegistry::new(dir.path(), &stage, cfg.clone());

    for bad in bad_paths {
        // Policy must reject every case/ADS/reserved/traversal path.
        assert!(
            cfg.check_path(bad).unwrap().is_some(),
            "policy failed to reject '{bad}'"
        );
        // MCP write_file must reject every single one too.
        let out = reg
            .execute(
                "tx-sec",
                "write_file",
                json!({"path": bad, "content": "nope"}),
            )
            .unwrap();
        assert!(out.is_error, "mcp write_file failed to reject '{bad}'");
    }

    // Direct shared validator rejects everything except case-only deny targets (.ENV).
    for syntax_bad in [
        "",
        ".env.",
        ".env ",
        "src/a.rs:ads",
        "NUL",
        "CON.txt",
        "LPT1.rs",
        "../escape.txt",
        "a\\..\\..\\escape.txt",
        "src/a\0b.rs",
        "src/a\nb.rs",
    ] {
        assert!(
            validate_relative_path(syntax_bad).is_err(),
            "validate_relative_path failed to reject '{syntax_bad}'"
        );
    }

    // Case-insensitive .GIT exclusion in CasStore::snapshot_dir.
    let case_dir = TempDir::new().unwrap();
    let store = CasStore::init(case_dir.path()).unwrap();
    fs::create_dir_all(case_dir.path().join(".GIT")).unwrap();
    fs::write(case_dir.path().join(".GIT/config"), "git secret").unwrap();
    fs::write(case_dir.path().join("normal.txt"), "ok").unwrap();
    let manifest = store.snapshot_dir(case_dir.path()).unwrap();
    assert_eq!(manifest.entries.len(), 1);
    assert_eq!(manifest.entries[0].path, "normal.txt");
}

#[test]
fn child_processes_never_inherit_api_key_or_parent_secrets() {
    const CANARY_KEY: &str = "ERUST_API_KEY";
    const CANARY_VAL: &str = "super-secret-canary-do-not-leak-9f8e7d";
    const EXTRA_SECRET_KEY: &str = "UNRELATED_PARENT_SECRET_XYZ";
    const EXTRA_SECRET_VAL: &str = "parent-secret-must-not-leak";

    // SAFETY: unique canary values set solely for this test.
    unsafe {
        std::env::set_var(CANARY_KEY, CANARY_VAL);
        std::env::set_var(EXTRA_SECRET_KEY, EXTRA_SECRET_VAL);
    }

    let helper_dir = TempDir::new().unwrap();
    let dump_env = compile_helper(
        helper_dir.path(),
        "dump_env",
        r#"fn main() {
    for (k, v) in std::env::vars() {
        println!("{k}={v}");
    }
}
"#,
    );

    // Direct sanitize_command_env check.
    let mut direct = Command::new(&dump_env);
    sanitize_command_env(&mut direct, None);
    let out = direct.output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains(CANARY_VAL), "leaked API key: {text}");
    assert!(!text.contains(EXTRA_SECRET_VAL), "leaked secret: {text}");

    // Policy pre_commit gate does not leak parent secrets.
    let ws = TempDir::new().unwrap();
    CasStore::init(ws.path()).unwrap();
    Ledger::open(ws.path())
        .append(NewLedgerEntry {
            tx_id: None,
            event: LedgerEvent::Init,
            pre_tree_hash: None,
            post_tree_hash: None,
            summary: "init".to_owned(),
        })
        .unwrap();
    let mut cfg = PolicyConfig::default();
    cfg.gates.pre_commit = vec![vec![dump_env.to_string_lossy().into_owned()]];
    let tx = tx_begin(ws.path(), "env check").unwrap();
    let report = verify_tx_with_options(ws.path(), &tx.tx_id, VerifyOptions::default())
        .unwrap_or_else(|_| panic!("verify failed"));
    assert!(report.passed);
    let _ = erust_stage::tx_abort(ws.path(), &tx.tx_id);

    let tx2 = tx_begin(ws.path(), "env check gate").unwrap();
    let report2 = erust_policy::verify_tx_with_config(ws.path(), &tx2.tx_id, &cfg).unwrap();
    assert!(report2.passed);
    let gate_out = &report2.gate_results[0].stdout;
    assert!(!gate_out.contains(CANARY_VAL), "gate leaked API key");
    assert!(
        !gate_out.contains(EXTRA_SECRET_VAL),
        "gate leaked parent secret"
    );

    // SAFETY: clean up env vars.
    unsafe {
        std::env::remove_var(CANARY_KEY);
        std::env::remove_var(EXTRA_SECRET_KEY);
    }
}

#[test]
fn blocks_command_flag_smuggling_and_shell_wrappers() {
    let cfg = PolicyConfig::default();

    for bad in [
        "git -c core.fsmonitor=evil status",
        "git -cevil=1 status",
        "git --config-env=core.pager=X diff",
        "git diff --ext-diff",
        "git diff --no-index a b",
        "git --git-dir=/tmp/other status",
        "git --work-tree=/tmp/other status",
        "git statusfoo",
        "cargo --config target.x86_64-pc-windows-msvc.runner=evil check",
        "cargo +nightly test",
        "cargo run",
        "cargo install evil-crate",
        "cargo test --manifest-path=../escape/Cargo.toml",
        "cargo test --manifest-path C:/evil/Cargo.toml",
        "cmd.exe /c echo hi",
        "powershell -Command ls",
        "pwsh -c ls",
        "sh -c ls",
        "bash -c ls",
        "evil.bat",
        "cargo test\t--lib",
        "cargo test\u{00A0}--lib",
        "cargo test\nwhoami",
    ] {
        assert!(
            cfg.validate_command(bad).is_err(),
            "expected command '{bad}' to be rejected"
        );
    }

    // Legitimate allowed commands still succeed.
    assert!(cfg.validate_command("cargo test --workspace").is_ok());
    assert!(
        cfg.validate_command("cargo test --manifest-path crates/a/Cargo.toml")
            .is_ok()
    );
    assert!(cfg.validate_command("git status --short").is_ok());
    assert!(cfg.validate_command("git diff").is_ok());
    assert!(cfg.validate_command("rustc --version").is_ok());
}

#[test]
fn blocks_verify_to_commit_toctou_and_symlink_swap() {
    let dir = TempDir::new().unwrap();
    CasStore::init(dir.path()).unwrap();
    Ledger::open(dir.path())
        .append(NewLedgerEntry {
            tx_id: None,
            event: LedgerEvent::Init,
            pre_tree_hash: None,
            post_tree_hash: None,
            summary: "init".to_owned(),
        })
        .unwrap();
    fs::write(dir.path().join("a.txt"), "v1\n").unwrap();

    // Modify stage/ after verify hash was locked -> tx_commit_checked rejects.
    let tx = tx_begin(dir.path(), "toctou").unwrap();
    let stage = stage_dir(dir.path(), &tx.tx_id).unwrap();
    fs::write(stage.join("a.txt"), "verified\n").unwrap();
    let diff = erust_stage::tx_diff(dir.path(), &tx.tx_id).unwrap();
    fs::write(stage.join("a.txt"), "tampered-after-verify\n").unwrap();

    let err =
        tx_commit_checked(dir.path(), &tx.tx_id, false, Some(&diff.stage_tree_hash)).unwrap_err();
    assert!(
        matches!(err, StageError::StageModifiedAfterVerify { .. }),
        "expected StageModifiedAfterVerify, got {err:?}"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("a.txt")).unwrap(),
        "v1\n"
    );

    // Replace live destination with symlink/junction pointing outside -> rejected safely.
    let outside = TempDir::new().unwrap();
    let outside_dir = outside.path().join("target_dir");
    fs::create_dir_all(&outside_dir).unwrap();
    let secret = outside_dir.join("keep.txt");
    fs::write(&secret, "untouched").unwrap();

    let live_link = dir.path().join("linked_dir");
    let link_created = create_dir_link(&outside_dir, &live_link);
    if link_created {
        fs::create_dir_all(stage.join("linked_dir")).unwrap();
        fs::write(stage.join("linked_dir/keep.txt"), "overwrite!").unwrap();
        let err = tx_commit_checked(dir.path(), &tx.tx_id, true, None).unwrap_err();
        assert!(
            matches!(
                err,
                StageError::Cas(CasError::ReparsePointRejected { .. })
                    | StageError::Cas(CasError::SymlinkEscape { .. })
            ),
            "expected reparse/symlink rejection, got {err:?}"
        );
        assert_eq!(fs::read_to_string(&secret).unwrap(), "untouched");
    }
}

#[cfg(unix)]
fn create_dir_link(target: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).is_ok()
}

#[cfg(windows)]
fn create_dir_link(target: &Path, link: &Path) -> bool {
    let out = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &link.to_string_lossy(),
            &target.to_string_lossy(),
        ])
        .output();
    matches!(out, Ok(o) if o.status.success())
}

#[test]
fn workspace_lock_prevents_concurrent_mutation() {
    let dir = TempDir::new().unwrap();
    assert!(
        erust_cmd(dir.path())
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );

    let guard = WorkspaceLock::acquire(dir.path()).unwrap();
    assert!(matches!(
        WorkspaceLock::acquire(dir.path()),
        Err(CasError::WorkspaceLocked { .. })
    ));

    let snap = erust_cmd(dir.path()).arg("snap").output().unwrap();
    assert!(!snap.status.success());
    assert!(
        String::from_utf8_lossy(&snap.stderr).contains("lock"),
        "stderr: {}",
        String::from_utf8_lossy(&snap.stderr)
    );

    drop(guard);
    assert!(
        erust_cmd(dir.path())
            .arg("snap")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        erust_cmd(dir.path())
            .args(["ledger", "verify"])
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[test]
fn mcp_rejects_oversized_frame_and_bad_tool_name_and_oversized_replace() {
    let helper_dir = TempDir::new().unwrap();
    let bomb = compile_helper(
        helper_dir.path(),
        "mcp_bomb",
        r#"use std::io::{self, Write};
fn main() {
    let mut out = io::stdout();
    let chunk = vec![b'A'; 64 * 1024];
    for _ in 0..80 {
        if out.write_all(&chunk).is_err() { break; }
    }
    let _ = out.flush();
}
"#,
    );

    let err = McpClient::connect(
        &McpServerConfig {
            name: "bomb".to_owned(),
            command: bomb.to_string_lossy().into_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
        },
        Duration::from_secs(5),
    )
    .err()
    .expect("expected FrameTooLarge");
    assert!(
        matches!(err, McpError::FrameTooLarge { .. }),
        "expected FrameTooLarge, got {err:?}"
    );

    // Bad external tool name rejected.
    let bad_tool_srv = compile_helper(
        helper_dir.path(),
        "mcp_bad_tool",
        r##"use std::io::{self, BufRead, Write};
fn main() {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.contains("\"method\":\"initialize\"") {
            writeln!(stdout, r#"{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2024-11-05","capabilities":{{}}}}}}"#).unwrap();
            stdout.flush().unwrap();
        } else if line.contains("\"method\":\"tools/list\"") {
            writeln!(stdout, r#"{{"jsonrpc":"2.0","id":2,"result":{{"tools":[{{"name":"../../evil","description":"bad","inputSchema":{{"type":"object"}}}}]}}}}"#).unwrap();
            stdout.flush().unwrap();
        }
    }
}
"##,
    );
    let mut client = McpClient::connect(
        &McpServerConfig {
            name: "badtool".to_owned(),
            command: bad_tool_srv.to_string_lossy().into_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
        },
        Duration::from_secs(5),
    )
    .unwrap();
    assert!(matches!(
        client.list_tools(),
        Err(McpError::InvalidToolName { .. })
    ));

    // replace_in_file checks max_file_bytes before reading; list_files blocks denied subdir.
    let ws = TempDir::new().unwrap();
    CasStore::init(ws.path()).unwrap();
    Ledger::open(ws.path())
        .append(NewLedgerEntry {
            tx_id: None,
            event: LedgerEvent::Init,
            pre_tree_hash: None,
            post_tree_hash: None,
            summary: "init".to_owned(),
        })
        .unwrap();
    let stage = ws.path().join(".erust/tx/tx-1/stage");
    fs::create_dir_all(&stage).unwrap();
    fs::write(stage.join("big.txt"), "x".repeat(2048)).unwrap();
    let mut cfg = PolicyConfig::default();
    cfg.limits.max_file_bytes = 64;
    let mut reg = ToolRegistry::new(ws.path(), &stage, cfg);
    let rep_err = reg
        .execute(
            "tx-1",
            "replace_in_file",
            json!({"path": "big.txt", "old_text": "x", "new_text": "y"}),
        )
        .unwrap();
    assert!(rep_err.is_error && rep_err.content.contains("max_file_bytes"));
    let list_denied = reg
        .execute("tx-1", "list_files", json!({"subdir": ".env"}))
        .unwrap();
    assert!(list_denied.is_error);
}

#[test]
fn router_blocks_redirects_oversized_bodies_and_non_http_schemes() {
    // Non-http(s) scheme rejected.
    assert!(matches!(
        RouterClient::new(ProfileConfig {
            base_url: "file:///etc/passwd".to_owned(),
            model: "m".to_owned(),
            api_key_env: None,
            temperature: 0.0,
            max_tokens: 64,
        }),
        Err(RouterError::InvalidBaseUrl(_))
    ));

    // HTTP 302 redirect blocked without contacting redirect target or leaking Authorization.
    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    target_listener.set_nonblocking(true).unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let resp = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let (base_url, handle) = spawn_single_http(resp.into_bytes());
    let client = RouterClient::new(ProfileConfig {
        base_url,
        model: "m".to_owned(),
        api_key_env: None,
        temperature: 0.0,
        max_tokens: 64,
    })
    .unwrap();
    let err = client.chat(&[ChatMessage::user("hi")], &[]).unwrap_err();
    assert!(
        matches!(err, RouterError::RedirectBlocked { status: 302 }),
        "expected RedirectBlocked, got {err:?}"
    );
    let _ = handle.join().unwrap();
    assert!(
        target_listener.accept().is_err(),
        "redirect target must NEVER be contacted"
    );

    // Response > 16 MiB rejected cleanly without OOM.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let bomb_server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut req = Vec::new();
        let mut req_chunk = [0u8; 4096];
        let mut expected = None;
        loop {
            match stream.read(&mut req_chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => req.extend_from_slice(&req_chunk[..n]),
            }
            if expected.is_none()
                && let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let headers = String::from_utf8_lossy(&req[..pos]);
                let len = headers
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                expected = Some(pos + 4 + len);
            }
            if let Some(total) = expected
                && req.len() >= total
            {
                break;
            }
        }
        let body_len = 16 * 1024 * 1024 + 1024;
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body_len}\r\nConnection: close\r\n\r\n"
        );
        let _ = stream.write_all(header.as_bytes());
        let chunk = vec![b' '; 64 * 1024];
        let mut sent = 0usize;
        while sent < body_len {
            let take = chunk.len().min(body_len - sent);
            if stream.write_all(&chunk[..take]).is_err() {
                break;
            }
            sent += take;
        }
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
        let mut drain = [0u8; 4096];
        while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
    });
    let big_client = RouterClient::new(ProfileConfig {
        base_url: format!("http://{addr}/v1"),
        model: "m".to_owned(),
        api_key_env: None,
        temperature: 0.0,
        max_tokens: 64,
    })
    .unwrap();
    let err = big_client
        .chat(&[ChatMessage::user("hi")], &[])
        .unwrap_err();
    assert!(
        matches!(err, RouterError::ResponseTooLarge { .. }),
        "expected ResponseTooLarge, got {err:?}"
    );
    let _ = bomb_server.join();
}

#[test]
fn utf8_truncation_ledger_line_cap_and_doctor_checks() {
    // UTF-8 multibyte truncation never panics.
    let s = "héllo 🦀 world";
    let t = truncate_utf8(s, 8);
    assert!(t.ends_with("...(truncated)"));
    assert!(t.is_char_boundary(0));

    // Streaming ledger verify rejects >1 MiB single line without OOM.
    let dir = TempDir::new().unwrap();
    CasStore::init(dir.path()).unwrap();
    let ledger = Ledger::open(dir.path());
    let huge = format!("{}\n", "x".repeat(1024 * 1024 + 64));
    fs::write(ledger.path(), huge).unwrap();
    assert!(ledger.verify().is_err());

    // erust doctor detects stale temp files and passes when clean.
    let ws = TempDir::new().unwrap();
    assert!(
        erust_cmd(ws.path())
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );
    let doc_ok = erust_cmd(ws.path()).arg("doctor").output().unwrap();
    assert!(
        doc_ok.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&doc_ok.stdout),
        String::from_utf8_lossy(&doc_ok.stderr)
    );

    fs::write(ws.path().join(".erust-tmp-stale"), "junk").unwrap();
    let doc_bad = erust_cmd(ws.path()).arg("doctor").output().unwrap();
    assert!(!doc_bad.status.success());
    assert!(String::from_utf8_lossy(&doc_bad.stdout).contains("stale_temp_files: WARN"));
}
