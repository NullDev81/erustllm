use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use erust_cas::{CasError, WorkspaceLock};
use erust_ledger::Ledger;
use erust_stage::{active_tx, stage_dir, tx_abort, tx_diff};
use serde_json::{Value, json};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_CONNECTIONS: usize = 16;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

struct ConnGuard(Arc<AtomicUsize>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn run_serve(root: &Path, host: &str, port: u16, allow_remote: bool) -> Result<()> {
    let ip: IpAddr = host
        .parse()
        .with_context(|| format!("invalid bind IP address '{host}'"))?;

    if !ip.is_loopback() && !allow_remote {
        bail!(
            "refusing to bind non-loopback address '{ip}'; bind to 127.0.0.1 or pass --allow-remote"
        );
    }

    let token = generate_bearer_token()?;
    let listener =
        TcpListener::bind((ip, port)).with_context(|| format!("failed to bind {ip}:{port}"))?;
    let bound_addr = listener
        .local_addr()
        .context("failed to inspect bound address")?;

    eprintln!("erust serve listening on http://{bound_addr}");
    eprintln!("bearer_token: {token}");
    if !ip.is_loopback() {
        eprintln!("warning: remote binding enabled via --allow-remote");
    }

    let root = Arc::new(root.to_path_buf());
    let token = Arc::new(token);
    let active_conns = Arc::new(AtomicUsize::new(0));

    for incoming in listener.incoming() {
        let mut stream = match incoming {
            Ok(s) => s,
            Err(err) => {
                eprintln!("accept error: {err}");
                continue;
            }
        };

        let prev = active_conns.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONCURRENT_CONNECTIONS {
            active_conns.fetch_sub(1, Ordering::AcqRel);
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            let _ = write_json(
                &mut stream,
                503,
                "Service Unavailable",
                &json!({ "ok": false, "error": "too many concurrent connections" }),
            );
            continue;
        }

        let guard = ConnGuard(Arc::clone(&active_conns));
        let root_ref = Arc::clone(&root);
        let token_ref = Arc::clone(&token);

        let spawned = thread::Builder::new().spawn(move || {
            let _guard = guard;
            if let Err(err) =
                handle_connection(stream, &root_ref, &token_ref, bound_addr, allow_remote)
            {
                eprintln!("request error: {err}");
            }
        });
        if let Err(err) = spawned {
            eprintln!("failed to spawn connection handler: {err}");
        }
    }

    Ok(())
}

pub fn generate_bearer_token() -> Result<String> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|err| anyhow::anyhow!("CSPRNG error: {err}"))?;
    let mut hex = String::with_capacity(64);
    for byte in raw {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

fn handle_connection(
    mut stream: TcpStream,
    root: &Path,
    expected_token: &str,
    bound_addr: SocketAddr,
    allow_remote: bool,
) -> Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;

    let req = match read_request(&mut stream) {
        Ok(req) => req,
        Err(HttpReadError::BadRequest(msg)) => {
            return write_json(
                &mut stream,
                400,
                "Bad Request",
                &json!({ "ok": false, "error": msg }),
            );
        }
        Err(HttpReadError::HeadersTooLarge(msg)) => {
            return write_json(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                &json!({ "ok": false, "error": msg }),
            );
        }
        Err(HttpReadError::BodyTooLarge(msg)) => {
            return write_json(
                &mut stream,
                413,
                "Payload Too Large",
                &json!({ "ok": false, "error": msg }),
            );
        }
        Err(HttpReadError::Io(err)) => return Err(err.into()),
    };

    if !is_allowed_host(req.host.as_deref(), bound_addr, allow_remote) {
        return write_json(
            &mut stream,
            403,
            "Forbidden",
            &json!({ "ok": false, "error": "invalid or missing Host header" }),
        );
    }

    if !is_authorized(req.authorization.as_deref(), expected_token) {
        return write_json(
            &mut stream,
            401,
            "Unauthorized",
            &json!({ "ok": false, "error": "missing or invalid bearer token" }),
        );
    }

    let (status, reason, body) = dispatch_request(root, &req.method, &req.path);
    write_json(&mut stream, status, reason, &body)
}

fn dispatch_request(root: &Path, method: &str, path: &str) -> (u16, &'static str, Value) {
    match (method, path) {
        ("GET", "/v1/health") => (
            200,
            "OK",
            json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
            }),
        ),
        ("GET", "/v1/tx/status") => match active_tx(root) {
            Ok(None) => (200, "OK", json!({ "active": false })),
            Ok(Some(meta)) => {
                let stage = stage_dir(root, &meta.tx_id)
                    .ok()
                    .map(|p| std::path::absolute(&p).unwrap_or(p));
                match tx_diff(root, &meta.tx_id) {
                    Ok(diff) => (
                        200,
                        "OK",
                        json!({
                            "active": true,
                            "tx_id": meta.tx_id,
                            "status": meta.status,
                            "pre_tree_hash": meta.pre_tree_hash,
                            "description": meta.description,
                            "stage": stage,
                            "changed_files": diff.changed_file_count(),
                            "added": diff.added,
                            "modified": diff.modified,
                            "deleted": diff.deleted,
                        }),
                    ),
                    Err(err) => (
                        500,
                        "Internal Server Error",
                        json!({ "ok": false, "error": err.to_string() }),
                    ),
                }
            }
            Err(err) => (
                500,
                "Internal Server Error",
                json!({ "ok": false, "error": err.to_string() }),
            ),
        },
        ("GET", "/v1/ledger/verify") => {
            let ledger = Ledger::open(root);
            match ledger.verify() {
                Ok(report) if report.entries_verified > 0 => (
                    200,
                    "OK",
                    json!({
                        "ok": true,
                        "entries_verified": report.entries_verified,
                        "head_seq": report.head_seq,
                        "head_hash": report.head_hash,
                    }),
                ),
                Ok(_) => (
                    409,
                    "Conflict",
                    json!({
                        "ok": false,
                        "error": "ledger is empty (missing genesis entry)",
                    }),
                ),
                Err(err) => (
                    409,
                    "Conflict",
                    json!({
                        "ok": false,
                        "error": err.to_string(),
                    }),
                ),
            }
        }
        ("POST", "/v1/tx/abort") => {
            let _lock = match WorkspaceLock::acquire(root) {
                Ok(lock) => lock,
                Err(CasError::WorkspaceLocked { .. }) => {
                    return (
                        409,
                        "Conflict",
                        json!({ "ok": false, "error": "workspace lock held by another erust process" }),
                    );
                }
                Err(err) => {
                    return (
                        500,
                        "Internal Server Error",
                        json!({ "ok": false, "error": err.to_string() }),
                    );
                }
            };

            match active_tx(root) {
                Ok(None) => (
                    404,
                    "Not Found",
                    json!({ "ok": false, "error": "no active transaction" }),
                ),
                Ok(Some(meta)) => match tx_abort(root, &meta.tx_id) {
                    Ok(aborted) => (
                        200,
                        "OK",
                        json!({
                            "ok": true,
                            "tx_id": aborted.tx_id,
                            "status": aborted.status,
                        }),
                    ),
                    Err(err) => (
                        500,
                        "Internal Server Error",
                        json!({ "ok": false, "error": err.to_string() }),
                    ),
                },
                Err(err) => (
                    500,
                    "Internal Server Error",
                    json!({ "ok": false, "error": err.to_string() }),
                ),
            }
        }
        (_, "/v1/health" | "/v1/tx/status" | "/v1/ledger/verify" | "/v1/tx/abort") => (
            405,
            "Method Not Allowed",
            json!({ "ok": false, "error": "method not allowed" }),
        ),
        _ => (
            404,
            "Not Found",
            json!({ "ok": false, "error": "not found" }),
        ),
    }
}

struct ParsedRequest {
    method: String,
    path: String,
    host: Option<String>,
    authorization: Option<String>,
}

enum HttpReadError {
    BadRequest(&'static str),
    HeadersTooLarge(&'static str),
    BodyTooLarge(&'static str),
    Io(std::io::Error),
}

fn read_request(stream: &mut TcpStream) -> std::result::Result<ParsedRequest, HttpReadError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut chunk).map_err(HttpReadError::Io)?;
        if n == 0 {
            return Err(HttpReadError::BadRequest("empty request"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(HttpReadError::HeadersTooLarge("request headers too large"));
        }
    };

    if header_end > MAX_HEADER_BYTES {
        return Err(HttpReadError::HeadersTooLarge("request headers too large"));
    }

    let header_text = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| HttpReadError::BadRequest("non-UTF-8 request headers"))?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(HttpReadError::BadRequest("missing request line"))?;

    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(HttpReadError::BadRequest("missing HTTP method"))?;
    let target = parts
        .next()
        .ok_or(HttpReadError::BadRequest("missing HTTP target"))?;
    let version = parts
        .next()
        .ok_or(HttpReadError::BadRequest("missing HTTP version"))?;
    if parts.next().is_some() || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(HttpReadError::BadRequest("unsupported HTTP request line"));
    }
    if target.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(HttpReadError::BadRequest("invalid characters in target"));
    }

    let mut host = None;
    let mut authorization = None;
    let mut content_length: Option<usize> = None;

    for line in lines {
        if line.contains('\r') || line.contains('\n') {
            return Err(HttpReadError::BadRequest("malformed header line ending"));
        }
        let Some((key, val)) = line.split_once(':') else {
            return Err(HttpReadError::BadRequest("malformed header line"));
        };
        let key_trim = key.trim();
        let val_trim = val.trim();

        if key_trim.eq_ignore_ascii_case("transfer-encoding") {
            return Err(HttpReadError::BadRequest(
                "transfer-encoding is not supported",
            ));
        } else if key_trim.eq_ignore_ascii_case("host") {
            if host.is_some() {
                return Err(HttpReadError::BadRequest("duplicate Host header"));
            }
            host = Some(val_trim.to_owned());
        } else if key_trim.eq_ignore_ascii_case("authorization") {
            if authorization.is_some() {
                return Err(HttpReadError::BadRequest("duplicate Authorization header"));
            }
            authorization = Some(val_trim.to_owned());
        } else if key_trim.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(HttpReadError::BadRequest("duplicate Content-Length header"));
            }
            let parsed = val_trim
                .parse::<usize>()
                .map_err(|_| HttpReadError::BadRequest("invalid content-length"))?;
            content_length = Some(parsed);
        }
    }

    let content_length = content_length.unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        return Err(HttpReadError::BodyTooLarge("request body too large"));
    }

    let body_already = buf.len().saturating_sub(header_end + 4);
    let mut remaining = content_length.saturating_sub(body_already);
    while remaining > 0 {
        let to_read = remaining.min(chunk.len());
        let n = stream
            .read(&mut chunk[..to_read])
            .map_err(HttpReadError::Io)?;
        if n == 0 {
            break;
        }
        remaining -= n;
    }

    Ok(ParsedRequest {
        method: method.to_owned(),
        path: target.to_owned(),
        host,
        authorization,
    })
}

fn is_allowed_host(header: Option<&str>, bound_addr: SocketAddr, allow_remote: bool) -> bool {
    let Some(raw) = header else {
        return false;
    };
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }

    let port = bound_addr.port();
    let lower = raw.to_ascii_lowercase();

    let (host_part, port_part) = if let Some(rest) = lower.strip_prefix('[') {
        let Some((ipv6, tail)) = rest.split_once(']') else {
            return false;
        };
        if tail.is_empty() {
            (format!("[{ipv6}]"), None)
        } else if let Some(p) = tail.strip_prefix(':') {
            (format!("[{ipv6}]"), Some(p))
        } else {
            return false;
        }
    } else if let Some((h, p)) = lower.rsplit_once(':') {
        (h.to_owned(), Some(p))
    } else {
        (lower.clone(), None)
    };

    let expected_port = port_part.map_or(80, |p| p.parse::<u16>().unwrap_or(0));
    if expected_port != port {
        return false;
    }

    let is_loopback_host = matches!(host_part.as_str(), "127.0.0.1" | "localhost" | "[::1]");
    if is_loopback_host {
        return true;
    }

    if allow_remote {
        let bound_host = match bound_addr.ip() {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        return host_part == bound_host;
    }

    false
}

fn is_authorized(header: Option<&str>, expected_token: &str) -> bool {
    let Some(value) = header else {
        return false;
    };
    let Some((scheme, token)) = value.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        return false;
    }
    constant_time_eq(token.as_bytes(), expected_token.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn write_json(stream: &mut TcpStream, status: u16, reason: &str, value: &Value) -> Result<()> {
    let body = serde_json::to_vec(value)?;
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()?;
    Ok(())
}
