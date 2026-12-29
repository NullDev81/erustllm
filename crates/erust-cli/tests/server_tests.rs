#![cfg(feature = "server")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};

use tempfile::TempDir;

fn erust_cmd(dir: &TempDir) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_erust"));
    cmd.current_dir(dir.path());
    cmd
}

fn http_call(addr: &str, method: &str, path: &str, token: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let auth = match token {
        Some(t) => format!("Authorization: Bearer {t}\r\n"),
        None => String::new(),
    };
    let req =
        format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).unwrap();

    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").expect("missing HTTP separator");
    let status_code = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (status_code, body.to_owned())
}

#[test]
fn serve_rejects_non_loopback_without_allow_remote() {
    let dir = TempDir::new().unwrap();
    assert!(
        erust_cmd(&dir)
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );

    let out = erust_cmd(&dir)
        .args(["serve", "--host", "0.0.0.0", "--port", "0"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("allow-remote") && stderr.contains("0.0.0.0"),
        "stderr: {stderr}"
    );
}

#[test]
fn serve_enforces_bearer_auth_and_handles_v1_endpoints() {
    let dir = TempDir::new().unwrap();
    assert!(
        erust_cmd(&dir)
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        erust_cmd(&dir)
            .args(["tx", "begin", "-m", "server test"])
            .output()
            .unwrap()
            .status
            .success()
    );

    let mut child = erust_cmd(&dir)
        .args(["serve", "--host", "127.0.0.1", "--port", "0"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stderr = BufReader::new(child.stderr.take().unwrap());
    let mut lines = stderr.lines();
    let listen_line = lines.next().unwrap().unwrap();
    let token_line = lines.next().unwrap().unwrap();

    let addr = listen_line
        .strip_prefix("erust serve listening on http://")
        .expect("missing listen URL")
        .to_owned();
    let token = token_line
        .strip_prefix("bearer_token: ")
        .expect("missing bearer token")
        .to_owned();
    assert_eq!(token.len(), 64);

    // 401 when missing or wrong token
    let (code, _) = http_call(&addr, "GET", "/v1/health", None);
    assert_eq!(code, 401);
    let (code, _) = http_call(&addr, "GET", "/v1/health", Some("wrong"));
    assert_eq!(code, 401);

    // GET /v1/health
    let (code, body) = http_call(&addr, "GET", "/v1/health", Some(&token));
    assert_eq!(code, 200);
    assert!(body.contains("\"ok\":true"), "{body}");

    // GET /v1/tx/status (active)
    let (code, body) = http_call(&addr, "GET", "/v1/tx/status", Some(&token));
    assert_eq!(code, 200);
    assert!(body.contains("\"active\":true"), "{body}");

    // GET /v1/ledger/verify
    let (code, body) = http_call(&addr, "GET", "/v1/ledger/verify", Some(&token));
    assert_eq!(code, 200);
    assert!(body.contains("\"entries_verified\":2"), "{body}");

    // Wrong method & unknown route
    let (code, _) = http_call(&addr, "GET", "/v1/tx/abort", Some(&token));
    assert_eq!(code, 405);
    let (code, _) = http_call(&addr, "GET", "/v1/nope", Some(&token));
    assert_eq!(code, 404);

    // POST /v1/tx/abort
    let (code, body) = http_call(&addr, "POST", "/v1/tx/abort", Some(&token));
    assert_eq!(code, 200);
    assert!(body.contains("\"status\":\"aborted\""), "{body}");

    // GET /v1/tx/status (inactive) and second abort returns 404
    let (code, body) = http_call(&addr, "GET", "/v1/tx/status", Some(&token));
    assert_eq!(code, 200);
    assert!(body.contains("\"active\":false"), "{body}");
    let (code, _) = http_call(&addr, "POST", "/v1/tx/abort", Some(&token));
    assert_eq!(code, 404);

    // DNS rebinding / invalid Host / missing Host -> 403 Forbidden
    let bad_host_req = format!(
        "GET /v1/health HTTP/1.1\r\nHost: evil.example:1234\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(raw_http(&addr, bad_host_req.as_bytes()), 403);
    let missing_host_req = format!(
        "GET /v1/health HTTP/1.1\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(raw_http(&addr, missing_host_req.as_bytes()), 403);

    // Oversized header -> 431 Request Header Fields Too Large
    let big_hdr = format!(
        "GET /v1/health HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nX-Pad: {}\r\nConnection: close\r\n\r\n",
        "A".repeat(17 * 1024)
    );
    assert_eq!(raw_http(&addr, big_hdr.as_bytes()), 431);

    // Request smuggling (Transfer-Encoding / duplicate Content-Length) -> 400 Bad Request
    let te_req = format!(
        "POST /v1/tx/abort HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(raw_http(&addr, te_req.as_bytes()), 400);
    let dup_cl = format!(
        "POST /v1/tx/abort HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(raw_http(&addr, dup_cl.as_bytes()), 400);

    // Slow/incomplete client does NOT block a concurrent valid request (bounded thread pool).
    let mut slow = TcpStream::connect(&addr).unwrap();
    slow.write_all(b"GET /v1/health HTTP/1.1\r\nHost: ")
        .unwrap();
    let (fast_code, _) = http_call(&addr, "GET", "/v1/health", Some(&token));
    assert_eq!(fast_code, 200);
    drop(slow);

    let _ = child.kill();
    let _ = child.wait();
}

fn raw_http(addr: &str, bytes: &[u8]) -> u16 {
    let mut stream = TcpStream::connect(addr).unwrap();
    let _ = stream.write_all(bytes);
    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = stream.read(&mut buf) {
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&buf[..n]);
        if resp.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&resp);
    text.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0)
}
