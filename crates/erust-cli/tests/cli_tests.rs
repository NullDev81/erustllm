use std::fs;
use std::process::Command;

use tempfile::TempDir;

fn erust_cmd(dir: &TempDir) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_erust"));
    cmd.current_dir(dir.path());
    cmd
}

#[test]
fn cli_init_snap_log_and_verify_end_to_end() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("hello.txt"), "hello world\n").unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/lib.rs"),
        "pub fn answer() -> u32 { 42 }\n",
    )
    .unwrap();

    // init
    let init_out = erust_cmd(&dir).arg("init").output().unwrap();
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert!(dir.path().join(".erust/objects").is_dir());
    assert!(dir.path().join(".erust/manifests").is_dir());
    assert!(dir.path().join(".erust/ledger.jsonl").is_file());
    assert!(dir.path().join("erust.toml").is_file());

    // init again is idempotent and does not append a duplicate genesis entry
    let init_again = erust_cmd(&dir).arg("init").output().unwrap();
    assert!(init_again.status.success());

    // first snap (includes erust.toml, hello.txt, src/lib.rs)
    let snap1 = erust_cmd(&dir)
        .args(["snap", "--message", "initial snapshot"])
        .output()
        .unwrap();
    assert!(
        snap1.status.success(),
        "snap1 failed: {}",
        String::from_utf8_lossy(&snap1.stderr)
    );
    let snap1_stdout = String::from_utf8(snap1.stdout).unwrap();
    assert!(snap1_stdout.contains("files: 3"), "stdout: {snap1_stdout}");
    assert!(
        snap1_stdout.contains("blobs_new: 3"),
        "stdout: {snap1_stdout}"
    );
    assert!(
        snap1_stdout.contains("blobs_deduplicated: 0"),
        "stdout: {snap1_stdout}"
    );
    let tree_hash_1 = snap1_stdout
        .lines()
        .find_map(|l| l.strip_prefix("tree_hash: "))
        .expect("missing tree_hash")
        .to_owned();

    // duplicate snap produces identical tree_hash and 0 new blobs
    let snap2 = erust_cmd(&dir)
        .args(["snap", "--message", "repeat snapshot"])
        .output()
        .unwrap();
    assert!(
        snap2.status.success(),
        "snap2 failed: {}",
        String::from_utf8_lossy(&snap2.stderr)
    );
    let snap2_stdout = String::from_utf8(snap2.stdout).unwrap();
    let tree_hash_2 = snap2_stdout
        .lines()
        .find_map(|l| l.strip_prefix("tree_hash: "))
        .expect("missing tree_hash")
        .to_owned();
    assert_eq!(tree_hash_1, tree_hash_2);
    assert!(
        snap2_stdout.contains("blobs_new: 0"),
        "stdout: {snap2_stdout}"
    );
    assert!(
        snap2_stdout.contains("blobs_deduplicated: 3"),
        "stdout: {snap2_stdout}"
    );

    // ledger log with --limit 2 shows only latest two entries
    let log_out = erust_cmd(&dir)
        .args(["ledger", "log", "--limit", "2"])
        .output()
        .unwrap();
    assert!(
        log_out.status.success(),
        "ledger log failed: {}",
        String::from_utf8_lossy(&log_out.stderr)
    );
    let log_stdout = String::from_utf8(log_out.stdout).unwrap();
    assert!(log_stdout.contains("#3 [snapshot]"), "log: {log_stdout}");
    assert!(log_stdout.contains("#2 [snapshot]"), "log: {log_stdout}");
    assert!(!log_stdout.contains("#1 [init]"), "log: {log_stdout}");

    // ledger verify succeeds on valid chain
    let verify_ok = erust_cmd(&dir).args(["ledger", "verify"]).output().unwrap();
    assert!(
        verify_ok.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let verify_stdout = String::from_utf8(verify_ok.stdout).unwrap();
    assert!(
        verify_stdout.contains("verified 3 ledger entries"),
        "stdout: {verify_stdout}"
    );

    // tamper line 2 and verify exits non-zero with exact line/seq details
    let ledger_path = dir.path().join(".erust/ledger.jsonl");
    let raw = fs::read_to_string(&ledger_path).unwrap();
    let tampered = raw.replace("initial snapshot", "tampered snapshot");
    fs::write(&ledger_path, tampered).unwrap();

    let verify_bad = erust_cmd(&dir).args(["ledger", "verify"]).output().unwrap();
    assert!(!verify_bad.status.success(), "expected non-zero exit");
    let verify_stderr = String::from_utf8(verify_bad.stderr).unwrap();
    assert!(
        verify_stderr.contains("line 2") && verify_stderr.contains("seq 2"),
        "stderr: {verify_stderr}"
    );
}

#[test]
fn cli_tx_lifecycle_conflict_and_abort() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("app.txt"), "hello\nworld\n").unwrap();
    fs::write(dir.path().join("drop.txt"), "old\n").unwrap();

    let init = erust_cmd(&dir).arg("init").output().unwrap();
    assert!(init.status.success());

    // Begin transaction
    let begin = erust_cmd(&dir)
        .args(["tx", "begin", "-m", "update app"])
        .output()
        .unwrap();
    assert!(
        begin.status.success(),
        "tx begin failed: {}",
        String::from_utf8_lossy(&begin.stderr)
    );
    let begin_stdout = String::from_utf8(begin.stdout).unwrap();
    let tx_id = begin_stdout
        .lines()
        .find_map(|l| l.strip_prefix("tx_id: "))
        .expect("missing tx_id")
        .to_owned();
    let stage_path = begin_stdout
        .lines()
        .find_map(|l| l.strip_prefix("stage: "))
        .expect("missing stage path")
        .to_owned();
    assert!(std::path::Path::new(&stage_path).is_absolute());
    assert!(std::path::Path::new(&stage_path).is_dir());

    // Modify stage
    fs::write(
        std::path::Path::new(&stage_path).join("app.txt"),
        "hello\nerust\n",
    )
    .unwrap();
    fs::write(
        std::path::Path::new(&stage_path).join("added.txt"),
        "new file\n",
    )
    .unwrap();
    fs::remove_file(std::path::Path::new(&stage_path).join("drop.txt")).unwrap();

    // Status reports 3 changed files
    let status = erust_cmd(&dir).args(["tx", "status"]).output().unwrap();
    assert!(status.status.success());
    let status_stdout = String::from_utf8(status.stdout).unwrap();
    assert!(status_stdout.contains(&tx_id), "status: {status_stdout}");
    assert!(
        status_stdout.contains("changed_files: 3"),
        "status: {status_stdout}"
    );

    // Diff --stat and full unified diff
    let diff_stat = erust_cmd(&dir)
        .args(["tx", "diff", "--stat"])
        .output()
        .unwrap();
    assert!(diff_stat.status.success());
    let stat_stdout = String::from_utf8(diff_stat.stdout).unwrap();
    assert!(stat_stdout.contains("A added.txt (+1 -0)"), "{stat_stdout}");
    assert!(stat_stdout.contains("M app.txt (+1 -1)"), "{stat_stdout}");
    assert!(stat_stdout.contains("D drop.txt (+0 -1)"), "{stat_stdout}");

    let diff_full = erust_cmd(&dir).args(["tx", "diff"]).output().unwrap();
    assert!(diff_full.status.success());
    let full_stdout = String::from_utf8(diff_full.stdout).unwrap();
    assert!(full_stdout.contains("-world"), "{full_stdout}");
    assert!(full_stdout.contains("+erust"), "{full_stdout}");

    // Commit
    let commit = erust_cmd(&dir).args(["tx", "commit"]).output().unwrap();
    assert!(
        commit.status.success(),
        "tx commit failed: {}",
        String::from_utf8_lossy(&commit.stderr)
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("app.txt")).unwrap(),
        "hello\nerust\n"
    );
    assert!(dir.path().join("added.txt").exists());
    assert!(!dir.path().join("drop.txt").exists());

    // Begin second tx, induce OCC conflict, then abort
    let begin2 = erust_cmd(&dir).args(["tx", "begin"]).output().unwrap();
    assert!(begin2.status.success());
    let stage2 = String::from_utf8(begin2.stdout)
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("stage: "))
        .unwrap()
        .to_owned();
    fs::write(std::path::Path::new(&stage2).join("app.txt"), "staged\n").unwrap();
    fs::write(dir.path().join("app.txt"), "live edit\n").unwrap();

    let conflict = erust_cmd(&dir).args(["tx", "commit"]).output().unwrap();
    assert!(!conflict.status.success());
    let conflict_stderr = String::from_utf8(conflict.stderr).unwrap();
    assert!(
        conflict_stderr.contains("app.txt"),
        "stderr: {conflict_stderr}"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("app.txt")).unwrap(),
        "live edit\n"
    );

    let abort = erust_cmd(&dir).args(["tx", "abort"]).output().unwrap();
    assert!(abort.status.success());
    assert_eq!(
        fs::read_to_string(dir.path().join("app.txt")).unwrap(),
        "live edit\n"
    );

    let verify = erust_cmd(&dir).args(["ledger", "verify"]).output().unwrap();
    assert!(
        verify.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn cli_tx_verify_and_policy_gated_commit() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("app.txt"), "base\n").unwrap();

    let init = erust_cmd(&dir).arg("init").output().unwrap();
    assert!(init.status.success());
    assert!(dir.path().join("erust.toml").is_file());

    // --force never bypasses policy verification on denied paths.
    let begin1 = erust_cmd(&dir).args(["tx", "begin"]).output().unwrap();
    assert!(begin1.status.success());
    let stage1 = String::from_utf8(begin1.stdout)
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("stage: "))
        .unwrap()
        .to_owned();
    fs::write(std::path::Path::new(&stage1).join(".env"), "API_KEY=nope\n").unwrap();

    let commit_blocked = erust_cmd(&dir)
        .args(["tx", "commit", "--force"])
        .output()
        .unwrap();
    assert!(!commit_blocked.status.success());
    let blocked_stderr = String::from_utf8(commit_blocked.stderr).unwrap();
    assert!(blocked_stderr.contains(".env"), "stderr: {blocked_stderr}");
    assert!(!dir.path().join(".env").exists());

    // Clean tx passes `erust tx verify` and commits cleanly.
    let begin2 = erust_cmd(&dir).args(["tx", "begin"]).output().unwrap();
    assert!(begin2.status.success());
    let stage2 = String::from_utf8(begin2.stdout)
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("stage: "))
        .unwrap()
        .to_owned();
    fs::write(std::path::Path::new(&stage2).join("ok.txt"), "good\n").unwrap();

    let verify_ok = erust_cmd(&dir).args(["tx", "verify"]).output().unwrap();
    assert!(
        verify_ok.status.success(),
        "tx verify failed: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let commit_ok = erust_cmd(&dir).args(["tx", "commit"]).output().unwrap();
    assert!(
        commit_ok.status.success(),
        "tx commit failed: {}",
        String::from_utf8_lossy(&commit_ok.stderr)
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("ok.txt")).unwrap(),
        "good\n"
    );

    // Post-verify tampering in stage/ is still blocked at commit time.
    let begin3 = erust_cmd(&dir).args(["tx", "begin"]).output().unwrap();
    assert!(begin3.status.success());
    let stage3 = String::from_utf8(begin3.stdout)
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("stage: "))
        .unwrap()
        .to_owned();
    fs::write(std::path::Path::new(&stage3).join("ok2.txt"), "ok\n").unwrap();
    assert!(
        erust_cmd(&dir)
            .args(["tx", "verify"])
            .output()
            .unwrap()
            .status
            .success()
    );

    fs::write(
        std::path::Path::new(&stage3).join("secret.key"),
        "PRIVATE KEY\n",
    )
    .unwrap();
    let commit_tampered = erust_cmd(&dir).args(["tx", "commit"]).output().unwrap();
    assert!(!commit_tampered.status.success());
    assert!(!dir.path().join("ok2.txt").exists());
    assert!(!dir.path().join("secret.key").exists());

    // Ledger remains valid and records tx_rejected events.
    let log_out = erust_cmd(&dir).args(["ledger", "log"]).output().unwrap();
    let log_stdout = String::from_utf8(log_out.stdout).unwrap();
    assert!(
        log_stdout.contains("[tx_rejected]"),
        "expected tx_rejected in log:\n{log_stdout}"
    );
    let ledger_verify = erust_cmd(&dir).args(["ledger", "verify"]).output().unwrap();
    assert!(ledger_verify.status.success());
}

#[test]
fn cli_run_self_corrects_on_gate_failure_and_commits_atomically() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    let gate_dir = TempDir::new().unwrap();
    let gate_src = gate_dir.path().join("check_gate.rs");
    let gate_bin = gate_dir.path().join(if cfg!(windows) {
        "check_gate.exe"
    } else {
        "check_gate"
    });
    fs::write(
        &gate_src,
        r#"use std::fs;
fn main() {
    let text = fs::read_to_string("result.txt").unwrap_or_default();
    if text.contains("OK") {
        println!("gate passed");
    } else {
        eprintln!("expected result.txt to contain OK");
        std::process::exit(1);
    }
}
"#,
    )
    .unwrap();
    let compile = Command::new("rustc")
        .arg(&gate_src)
        .arg("-o")
        .arg(&gate_bin)
        .output()
        .unwrap();
    assert!(
        compile.status.success(),
        "rustc failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    // Mock 4-turn flow: write BUG -> gate fail -> patch to OK -> gate pass + commit.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let replies = [
            r#"{"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"write_file","arguments":"{\"path\":\"result.txt\",\"content\":\"BUG\\n\"}"}}]},"finish_reason":"tool_calls"}]}"#,
            r#"{"choices":[{"message":{"role":"assistant","content":"Initial draft ready."},"finish_reason":"stop"}]}"#,
            r#"{"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c2","type":"function","function":{"name":"replace_in_file","arguments":"{\"path\":\"result.txt\",\"old_text\":\"BUG\",\"new_text\":\"OK\"}"}}]},"finish_reason":"tool_calls"}]}"#,
            r#"{"choices":[{"message":{"role":"assistant","content":"Fixed and verified."},"finish_reason":"stop"}]}"#,
        ];

        let mut received = Vec::new();
        for reply in replies {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut expected = None;
            loop {
                let n = stream.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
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
            received.push(String::from_utf8_lossy(&buf).into_owned());
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
        received
    });

    let dir = TempDir::new().unwrap();
    assert!(
        erust_cmd(&dir)
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );

    let gate_escaped = gate_bin.to_string_lossy().replace('\\', "\\\\");
    fs::write(
        dir.path().join("erust.toml"),
        format!(
            r#"[paths]
allow = ["**"]
deny = [".git/**", ".erust/**", ".env", ".env.*", "**/*.pem", "**/*.key", "**/id_rsa*"]

[limits]
max_files_changed = 50
max_lines_added = 2000
max_lines_deleted = 2000
max_file_bytes = 5242880
allow_binary_writes = false

[commands]
allow_prefixes = ["cargo ", "rustc ", "git status", "git diff"]
deny_substrings = ["rm -rf", "&&", "||", ";", "|", "`", "$("]
timeout_secs = 30

[gates]
pre_commit = [["{gate_escaped}"]]

[agent]
max_turns = 8
max_gate_retries = 2
max_context_bytes = 65536

[router]
default_profile = "mock"

[router.profiles.mock]
base_url = "http://{addr}/v1"
model = "mock-model"
temperature = 0.0
max_tokens = 256
"#
        ),
    )
    .unwrap();

    let run = erust_cmd(&dir)
        .args(["run", "create result.txt containing OK"])
        .output()
        .unwrap();
    let stdout = String::from_utf8(run.stdout).unwrap();
    let stderr = String::from_utf8(run.stderr).unwrap();
    assert!(
        run.status.success(),
        "run failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(stdout.contains("turns: 4"), "stdout: {stdout}");
    assert!(stdout.contains("gate_retries: 1"), "stdout: {stdout}");
    assert!(stdout.contains("Fixed and verified."), "stdout: {stdout}");
    assert_eq!(
        fs::read_to_string(dir.path().join("result.txt")).unwrap(),
        "OK\n"
    );

    let requests = server.join().unwrap();
    assert!(
        requests[2].contains("expected result.txt to contain OK"),
        "expected gate failure feedback in turn 3 request: {}",
        requests[2]
    );

    let log_out = erust_cmd(&dir).args(["ledger", "log"]).output().unwrap();
    let log_stdout = String::from_utf8(log_out.stdout).unwrap();
    assert!(log_stdout.contains("[tool_call]"), "{log_stdout}");
    assert!(log_stdout.contains("[tx_rejected]"), "{log_stdout}");
    assert!(log_stdout.contains("[tx_commit]"), "{log_stdout}");

    let verify = erust_cmd(&dir).args(["ledger", "verify"]).output().unwrap();
    assert!(verify.status.success());
}

fn spawn_mock_llm_server(
    replies: Vec<&'static str>,
) -> (String, std::thread::JoinHandle<Vec<String>>) {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let mut received = Vec::new();
        for reply in replies {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut expected = None;
            loop {
                let n = stream.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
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
            received.push(String::from_utf8_lossy(&buf).into_owned());
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
        received
    });
    (format!("http://{addr}/v1"), handle)
}

fn write_mock_config(dir: &TempDir, base_url: &str, max_turns: usize) {
    fs::write(
        dir.path().join("erust.toml"),
        format!(
            r#"[paths]
allow = ["**"]
deny = [".git/**", ".erust/**", ".env", ".env.*", "**/*.pem", "**/*.key", "**/id_rsa*"]

[limits]
max_files_changed = 50
max_lines_added = 2000
max_lines_deleted = 2000
max_file_bytes = 5242880
allow_binary_writes = false

[commands]
allow_prefixes = ["cargo ", "rustc ", "git status", "git diff"]
deny_substrings = ["rm -rf", "&&", "||", ";", "|", "`", "$("]
timeout_secs = 30

[gates]
pre_commit = []

[agent]
max_turns = {max_turns}
max_gate_retries = 2
max_context_bytes = 65536

[router]
default_profile = "mock"

[router.profiles.mock]
base_url = "{base_url}"
model = "mock-model"
temperature = 0.0
max_tokens = 256
"#
        ),
    )
    .unwrap();
}

#[test]
fn cli_run_refuses_env_write_and_preloads_context() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("existing.rs"), "pub fn ok() {}\n").unwrap();
    assert!(
        erust_cmd(&dir)
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );

    let (base_url, server) = spawn_mock_llm_server(vec![
        r#"{"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"write_file","arguments":"{\"path\":\".env\",\"content\":\"SECRET=oops\\n\"}"}}]},"finish_reason":"tool_calls"}]}"#,
        r#"{"choices":[{"message":{"role":"assistant","content":"Stopped because .env is denied."},"finish_reason":"stop"}]}"#,
    ]);
    write_mock_config(&dir, &base_url, 6);

    let pre_snap = erust_cmd(&dir).arg("snap").output().unwrap();
    let pre_hash = String::from_utf8(pre_snap.stdout)
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("tree_hash: "))
        .unwrap()
        .to_owned();

    let run = erust_cmd(&dir)
        .args(["run", "write secrets to .env"])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "run stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(!dir.path().join(".env").exists());

    let post_snap = erust_cmd(&dir).arg("snap").output().unwrap();
    let post_hash = String::from_utf8(post_snap.stdout)
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("tree_hash: "))
        .unwrap()
        .to_owned();
    assert_eq!(pre_hash, post_hash);

    let requests = server.join().unwrap();
    assert!(
        requests[0].contains("existing.rs") && requests[0].contains(".env"),
        "expected initial context with workspace files and policy constraints: {}",
        requests[0]
    );
    assert!(
        requests[1].contains("ERROR:") && requests[1].contains(".env"),
        "expected .env refusal returned to model in turn 2: {}",
        requests[1]
    );
    assert!(
        erust_cmd(&dir)
            .args(["ledger", "verify"])
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[test]
fn cli_run_max_turns_aborts_and_preserves_live_workspace() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("keep.txt"), "unchanged\n").unwrap();
    assert!(
        erust_cmd(&dir)
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );

    let (base_url, server) = spawn_mock_llm_server(vec![
        r#"{"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"write_file","arguments":"{\"path\":\"draft.txt\",\"content\":\"turn1\\n\"}"}}]},"finish_reason":"tool_calls"}]}"#,
        r#"{"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c2","type":"function","function":{"name":"write_file","arguments":"{\"path\":\"draft.txt\",\"content\":\"turn2\\n\"}"}}]},"finish_reason":"tool_calls"}]}"#,
    ]);
    write_mock_config(&dir, &base_url, 10);

    let pre_snap = erust_cmd(&dir).arg("snap").output().unwrap();
    let pre_hash = String::from_utf8(pre_snap.stdout)
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("tree_hash: "))
        .unwrap()
        .to_owned();

    let run = erust_cmd(&dir)
        .args(["run", "--max-turns", "2", "keep looping"])
        .output()
        .unwrap();
    assert!(!run.status.success());
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(stderr.contains("max_turns"), "stderr: {stderr}");

    assert!(!dir.path().join("draft.txt").exists());
    let post_snap = erust_cmd(&dir).arg("snap").output().unwrap();
    let post_hash = String::from_utf8(post_snap.stdout)
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("tree_hash: "))
        .unwrap()
        .to_owned();
    assert_eq!(pre_hash, post_hash);

    let status = erust_cmd(&dir).args(["tx", "status"]).output().unwrap();
    assert!(String::from_utf8_lossy(&status.stdout).contains("No active transaction"));
    assert_eq!(server.join().unwrap().len(), 2);
    assert!(
        erust_cmd(&dir)
            .args(["ledger", "verify"])
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[test]
fn cli_run_dry_run_leaves_tx_staged_and_verified() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("app.txt"), "base\n").unwrap();
    assert!(
        erust_cmd(&dir)
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );

    let (base_url, server) = spawn_mock_llm_server(vec![
        r#"{"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"write_file","arguments":"{\"path\":\"new.txt\",\"content\":\"staged only\\n\"}"}}]},"finish_reason":"tool_calls"}]}"#,
        r#"{"choices":[{"message":{"role":"assistant","content":"Ready for review."},"finish_reason":"stop"}]}"#,
    ]);
    write_mock_config(&dir, &base_url, 6);

    let run = erust_cmd(&dir)
        .args(["run", "--dry-run", "create new.txt"])
        .output()
        .unwrap();
    let stdout = String::from_utf8(run.stdout).unwrap();
    assert!(
        run.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(stdout.contains("DRY RUN:"), "stdout: {stdout}");
    assert!(!dir.path().join("new.txt").exists());

    let status = erust_cmd(&dir).args(["tx", "status"]).output().unwrap();
    let status_stdout = String::from_utf8_lossy(&status.stdout);
    assert!(
        status_stdout.contains("status: verified"),
        "{status_stdout}"
    );
    assert!(
        status_stdout.contains("changed_files: 1"),
        "{status_stdout}"
    );
    let _ = server.join().unwrap();
}
