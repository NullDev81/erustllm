use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use erust_router::{ChatMessage, ProfileConfig, Role, RouterClient, RouterError, ToolSpec};
use serde_json::json;

fn spawn_mock_server(
    status_line: &str,
    response_body: &str,
) -> (String, thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let status_owned = status_line.to_owned();
    let body_owned = response_body.to_owned();

    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let raw_req = read_http_request(&mut stream);
        let response = format!(
            "HTTP/1.1 {status_owned}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_owned}",
            body_owned.len()
        );
        stream.write_all(response.as_bytes()).unwrap();
        raw_req
    });

    (format!("http://{addr}/v1"), handle)
}

fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut expected_total: Option<usize> = None;

    loop {
        let n = stream.read(&mut chunk).unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if expected_total.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let headers = String::from_utf8_lossy(&buf[..pos]);
            let content_len = headers
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            expected_total = Some(pos + 4 + content_len);
        }
        if let Some(total) = expected_total
            && buf.len() >= total
        {
            break;
        }
    }

    String::from_utf8_lossy(&buf).into_owned()
}

#[test]
fn sends_chat_completion_with_tools_and_parses_tool_calls() {
    let resp_json = json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {
                        "name": "write_file",
                        "arguments": "{\"path\":\"hello.txt\",\"content\":\"hi\"}"
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    });
    let (base_url, handle) = spawn_mock_server("200 OK", &resp_json.to_string());

    let client = RouterClient::new(ProfileConfig {
        base_url,
        model: "qwen2.5-coder:7b".to_owned(),
        api_key_env: Some("ERUST_TEST_NONEXISTENT_KEY_12345".to_owned()),
        temperature: 0.1,
        max_tokens: 1024,
    })
    .unwrap();

    let messages = vec![
        ChatMessage::system("sys"),
        ChatMessage::user("write hello.txt"),
    ];
    let tools = vec![ToolSpec::function(
        "write_file",
        "write a file",
        json!({"type": "object"}),
    )];

    let response = client.chat(&messages, &tools).unwrap();
    assert_eq!(response.message.role, Role::Assistant);
    assert_eq!(response.finish_reason.as_deref(), Some("tool_calls"));
    let calls = response.message.tool_calls.unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].id, "call_1");
    assert_eq!(calls[0].function.name, "write_file");

    let raw_req = handle.join().unwrap();
    assert!(raw_req.starts_with("POST /v1/chat/completions HTTP/1.1"));
    assert!(
        !raw_req.to_ascii_lowercase().contains("authorization:"),
        "expected no Authorization header when env var is unset: {raw_req}"
    );
    assert!(raw_req.contains("\"model\":\"qwen2.5-coder:7b\""));
    assert!(raw_req.contains("\"tools\""));
}

#[test]
fn reports_http_status_and_empty_choices_errors() {
    let (url_err, h1) = spawn_mock_server("401 Unauthorized", "{\"error\":\"bad key\"}");
    let c1 = RouterClient::new(ProfileConfig {
        base_url: url_err,
        model: "m".to_owned(),
        api_key_env: None,
        temperature: 0.0,
        max_tokens: 64,
    })
    .unwrap();
    let err = c1.chat(&[ChatMessage::user("hi")], &[]).unwrap_err();
    assert!(matches!(err, RouterError::HttpStatus { status: 401, .. }));
    let _ = h1.join().unwrap();

    let (url_empty, h2) = spawn_mock_server("200 OK", "{\"choices\":[]}");
    let c2 = RouterClient::new(ProfileConfig {
        base_url: url_empty,
        model: "m".to_owned(),
        api_key_env: None,
        temperature: 0.0,
        max_tokens: 64,
    })
    .unwrap();
    let err2 = c2.chat(&[ChatMessage::user("hi")], &[]).unwrap_err();
    assert!(matches!(err2, RouterError::EmptyChoices));
    let _ = h2.join().unwrap();
}

#[test]
fn reads_api_key_from_env_without_storing_it() {
    const ENV_KEY: &str = "ERUST_ROUTER_TEST_KEY_9876";
    // SAFETY: unique env var name used only inside this single test.
    unsafe { std::env::set_var(ENV_KEY, "super-secret-token") };

    let (base_url, handle) = spawn_mock_server(
        "200 OK",
        r#"{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}"#,
    );
    let client = RouterClient::new(ProfileConfig {
        base_url,
        model: "m".to_owned(),
        api_key_env: Some(ENV_KEY.to_owned()),
        temperature: 0.0,
        max_tokens: 64,
    })
    .unwrap();

    assert!(!format!("{client:?}").contains("super-secret-token"));
    let res = client.chat(&[ChatMessage::user("hi")], &[]).unwrap();
    assert_eq!(res.message.content.as_deref(), Some("ok"));

    let raw_req = handle.join().unwrap();
    assert!(raw_req.contains("Authorization: Bearer super-secret-token"));

    // SAFETY: cleanup unique test env var.
    unsafe { std::env::remove_var(ENV_KEY) };
}

#[test]
fn retries_429_and_5xx_with_backoff_and_respects_retry_after() {
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let responses = [
            (
                "429 Too Many Requests",
                "Retry-After: 0\r\n",
                r#"{"error":"rate limited"}"#,
            ),
            ("503 Service Unavailable", "", r#"{"error":"overloaded"}"#),
            (
                "200 OK",
                "",
                r#"{"choices":[{"message":{"role":"assistant","content":"recovered"},"finish_reason":"stop"}]}"#,
            ),
        ];

        let mut count = 0usize;
        for (status, extra_headers, body) in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_http_request(&mut stream);
            count += 1;
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
        count
    });

    let client = RouterClient::new(ProfileConfig {
        base_url: format!("http://{addr}/v1"),
        model: "m".to_owned(),
        api_key_env: None,
        temperature: 0.0,
        max_tokens: 64,
    })
    .unwrap()
    .with_retry_policy(3, Duration::from_millis(5));

    let res = client.chat(&[ChatMessage::user("ping")], &[]).unwrap();
    assert_eq!(res.message.content.as_deref(), Some("recovered"));
    assert_eq!(server.join().unwrap(), 3);
}

#[test]
fn does_not_retry_401_unauthorized() {
    use std::time::Duration;

    let (base_url, handle) = spawn_mock_server("401 Unauthorized", r#"{"error":"nope"}"#);
    let client = RouterClient::new(ProfileConfig {
        base_url,
        model: "m".to_owned(),
        api_key_env: None,
        temperature: 0.0,
        max_tokens: 64,
    })
    .unwrap()
    .with_retry_policy(3, Duration::from_millis(5));

    let err = client.chat(&[ChatMessage::user("ping")], &[]).unwrap_err();
    assert!(matches!(err, RouterError::HttpStatus { status: 401, .. }));
    let _ = handle.join().unwrap();
}
