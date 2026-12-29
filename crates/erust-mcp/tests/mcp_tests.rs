use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use erust_cas::CasStore;
use erust_ledger::{Ledger, LedgerEvent, NewLedgerEntry};
use erust_mcp::ToolRegistry;
use erust_policy::{McpServerConfig, PolicyConfig, write_default_policy_if_absent};
use serde_json::json;
use tempfile::TempDir;

fn init_workspace(dir: &Path) -> PathBuf {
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
    let stage = dir.join(".erust/tx/tx-test/stage");
    fs::create_dir_all(&stage).unwrap();
    stage
}

fn compile_mock_mcp_server(dir: &Path) -> PathBuf {
    let src = dir.join("mock_mcp.rs");
    let exe = dir.join(if cfg!(windows) {
        "mock_mcp.exe"
    } else {
        "mock_mcp"
    });
    fs::write(
        &src,
        r##"use std::io::{self, BufRead, Write};
fn main() {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let line = match line { Ok(l) => l, Err(_) => break };
        if line.trim().is_empty() { continue; }
        if line.contains("\"method\":\"initialize\"") {
            writeln!(stdout, r#"{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2024-11-05","capabilities":{{}},"serverInfo":{{"name":"mock","version":"0.1.0"}}}}}}"#).unwrap();
            stdout.flush().unwrap();
        } else if line.contains("\"method\":\"tools/list\"") {
            // Emit a notification before the response to verify client skips notifications.
            writeln!(stdout, r#"{{"jsonrpc":"2.0","method":"notifications/log","params":{{}}}}"#).unwrap();
            writeln!(stdout, r#"{{"jsonrpc":"2.0","id":2,"result":{{"tools":[{{"name":"echo","description":"Echo text","inputSchema":{{"type":"object","properties":{{"text":{{"type":"string"}}}},"required":["text"]}}}}]}}}}"#).unwrap();
            stdout.flush().unwrap();
        } else if line.contains("\"method\":\"tools/call\"") {
            writeln!(stdout, r#"{{"jsonrpc":"2.0","id":3,"result":{{"isError":false,"content":[{{"type":"text","text":"mock-echo-ok"}}]}}}}"#).unwrap();
            stdout.flush().unwrap();
        }
    }
}
"##,
    )
    .unwrap();
    let out = Command::new("rustc")
        .arg(&src)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rustc mock mcp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    exe
}

#[test]
fn builtin_tools_operate_inside_stage_enforce_policy_and_audit_ledger() {
    let dir = TempDir::new().unwrap();
    let stage = init_workspace(dir.path());
    fs::write(stage.join(".env"), "TOP_SECRET=1\n").unwrap();

    let policy = PolicyConfig::load(dir.path()).unwrap();
    let mut reg = ToolRegistry::new(dir.path(), &stage, policy);

    // write, read, replace, list, delete
    let w = reg
        .execute(
            "tx-test",
            "write_file",
            json!({"path": "src/app.rs", "content": "fn main() {\n    println!(\"old\");\n}\n"}),
        )
        .unwrap();
    assert!(!w.is_error, "{}", w.content);
    assert!(!w.truncated);
    assert_eq!(w.tool_trace_hash.len(), 64);
    assert!(!dir.path().join("src/app.rs").exists());

    let r = reg
        .execute(
            "tx-test",
            "replace_in_file",
            json!({"path": "src/app.rs", "old_text": "old", "new_text": "new"}),
        )
        .unwrap();
    assert!(!r.is_error, "{}", r.content);

    let read = reg
        .execute(
            "tx-test",
            "read_file",
            json!({"path": "src/app.rs", "start_line": 2, "end_line": 2}),
        )
        .unwrap();
    assert!(!read.is_error);
    assert!(read.content.contains("new"));

    let list = reg.execute("tx-test", "list_files", json!({})).unwrap();
    assert!(!list.is_error);
    assert!(!list.truncated);
    assert!(list.content.contains("src/app.rs"));
    assert!(!list.content.contains(".env"));

    // Verify truncation flag is set when list_files exceeds limit.
    reg.execute(
        "tx-test",
        "write_file",
        json!({"path": "src/extra.rs", "content": "pub fn x() {}\n"}),
    )
    .unwrap();
    let list_trunc = reg
        .execute("tx-test", "list_files", json!({"limit": 1}))
        .unwrap();
    assert!(!list_trunc.is_error);
    assert!(list_trunc.truncated);
    assert_eq!(list_trunc.tool_trace_hash.len(), 64);
    reg.execute("tx-test", "delete_file", json!({"path": "src/extra.rs"}))
        .unwrap();

    // Denied paths & traversal are blocked
    for bad_path in ["../escape.txt", ".env", ".git/HEAD", ".erust/ledger.jsonl"] {
        let blocked = reg
            .execute(
                "tx-test",
                "write_file",
                json!({"path": bad_path, "content": "nope"}),
            )
            .unwrap();
        assert!(blocked.is_error, "expected {bad_path} write blocked");
    }
    let blocked_read = reg
        .execute("tx-test", "read_file", json!({"path": ".env"}))
        .unwrap();
    assert!(blocked_read.is_error);

    // Shell-free allowed command works; injection is rejected
    let cmd_ok = reg
        .execute(
            "tx-test",
            "run_command",
            json!({"command": "rustc --version"}),
        )
        .unwrap();
    assert!(!cmd_ok.is_error, "{}", cmd_ok.content);
    assert!(cmd_ok.content.contains("rustc "));

    let cmd_bad = reg
        .execute(
            "tx-test",
            "run_command",
            json!({"command": "rustc --version && echo pwn"}),
        )
        .unwrap();
    assert!(cmd_bad.is_error);

    let del = reg
        .execute("tx-test", "delete_file", json!({"path": "src/app.rs"}))
        .unwrap();
    assert!(!del.is_error);
    assert!(!stage.join("src/app.rs").exists());

    // Ledger records ToolCall entries with tool_trace_hash bound into summaries and stays valid.
    let ledger = Ledger::open(dir.path());
    let tool_calls: Vec<_> = ledger
        .read_all()
        .unwrap()
        .into_iter()
        .filter(|e| e.event == LedgerEvent::ToolCall)
        .collect();
    assert!(tool_calls.len() >= 10);
    assert!(
        tool_calls
            .iter()
            .any(|e| e.summary.contains(&format!("trace={}", w.tool_trace_hash))),
        "expected write_file trace hash in ledger"
    );
    assert!(
        tool_calls.iter().any(|e| {
            e.summary.contains("truncated")
                && e.summary
                    .contains(&format!("trace={}", list_trunc.tool_trace_hash))
        }),
        "expected truncated flag and trace hash in ledger"
    );
    ledger.verify().unwrap();
}

#[test]
fn external_mcp_stdio_client_handshakes_namespaces_and_calls_tools() {
    let dir = TempDir::new().unwrap();
    let stage = init_workspace(dir.path());
    let server_bin = compile_mock_mcp_server(dir.path());

    let policy = PolicyConfig::load(dir.path()).unwrap();
    let mut reg = ToolRegistry::new(dir.path(), &stage, policy);
    let count = reg
        .connect_mcp_server(&McpServerConfig {
            name: "docs".to_owned(),
            command: server_bin.to_string_lossy().into_owned(),
            args: Vec::new(),
            env: Default::default(),
        })
        .unwrap();
    assert_eq!(count, 1);
    assert!(
        reg.definitions()
            .iter()
            .any(|d| d.name == "mcp__docs__echo")
    );

    let out = reg
        .execute("tx-test", "mcp__docs__echo", json!({"text": "hello"}))
        .unwrap();
    assert!(!out.is_error, "{}", out.content);
    assert_eq!(out.content, "mock-echo-ok");
    Ledger::open(dir.path()).verify().unwrap();
}
