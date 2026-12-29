use std::env;
use std::io::Read;
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

const DEFAULT_TIMEOUT_SECS: u64 = 120;
const DEFAULT_MAX_RETRIES: usize = 3;
const DEFAULT_BASE_BACKOFF_MS: u64 = 200;
const MAX_RETRY_AFTER_SECS: u64 = 30;
const MAX_ERROR_BODY_BYTES: usize = 2048;
/// Hard cap on successful LLM HTTP response bodies (16 MiB).
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

pub type Result<T> = std::result::Result<T, RouterError>;

#[derive(Debug, Error)]
pub enum RouterError {
    #[error("HTTP {status} from LLM endpoint: {body}")]
    HttpStatus { status: u16, body: String },

    #[error("LLM endpoint returned redirect HTTP {status}; redirects are disabled for safety")]
    RedirectBlocked { status: u16 },

    #[error("LLM response exceeded maximum allowed size ({max_bytes} bytes)")]
    ResponseTooLarge { max_bytes: usize },

    #[error("LLM transport error: {0}")]
    Transport(String),

    #[error("failed to read LLM response body: {0}")]
    ReadBody(String),

    #[error("LLM JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("LLM response contained no choices")]
    EmptyChoices,

    #[error("invalid profile base_url '{0}': must start with http:// or https://")]
    InvalidBaseUrl(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileConfig {
    pub base_url: String,
    pub model: String,
    pub api_key_env: Option<String>,
    pub temperature: f64,
    pub max_tokens: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionCall {
    pub name: String,
    pub arguments: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub function: FunctionCall,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: Role,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<ToolCall>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}

impl ChatMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: Role::System,
            content: Some(content.into()),
            tool_calls: None,
            tool_call_id: None,
        }
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: Role::User,
            content: Some(content.into()),
            tool_calls: None,
            tool_call_id: None,
        }
    }

    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: Role::Assistant,
            content: Some(content.into()),
            tool_calls: None,
            tool_call_id: None,
        }
    }

    pub fn tool_result(tool_call_id: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: Role::Tool,
            content: Some(content.into()),
            tool_calls: None,
            tool_call_id: Some(tool_call_id.into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FunctionSpec {
    pub name: String,
    pub description: String,
    pub parameters: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolSpec {
    #[serde(rename = "type")]
    pub kind: String,
    pub function: FunctionSpec,
}

impl ToolSpec {
    pub fn function(
        name: impl Into<String>,
        description: impl Into<String>,
        parameters: serde_json::Value,
    ) -> Self {
        Self {
            kind: "function".to_owned(),
            function: FunctionSpec {
                name: name.into(),
                description: description.into(),
                parameters,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatResponse {
    pub message: ChatMessage,
    pub finish_reason: Option<String>,
}

#[derive(Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    messages: &'a [ChatMessage],
    temperature: f64,
    max_tokens: u32,
    #[serde(skip_serializing_if = "slice_is_empty")]
    tools: &'a [ToolSpec],
}

#[derive(Deserialize)]
struct RawChatResponse {
    choices: Vec<RawChoice>,
}

#[derive(Deserialize)]
struct RawChoice {
    message: ChatMessage,
    #[serde(default)]
    finish_reason: Option<String>,
}

/// Stateless synchronous OpenAI-compatible HTTP client (pure-Rust TLS, no OpenSSL).
/// Redirects are disabled to prevent SSRF and `Authorization` header leakage, and response
/// bodies are hard-capped at `MAX_RESPONSE_BYTES` (16 MiB).
#[derive(Debug, Clone)]
pub struct RouterClient {
    profile: ProfileConfig,
    timeout: Duration,
    max_retries: usize,
    base_backoff: Duration,
}

impl RouterClient {
    pub fn new(profile: ProfileConfig) -> Result<Self> {
        let trimmed = profile.base_url.trim();
        let lower = trimmed.to_ascii_lowercase();
        if trimmed.is_empty() || (!lower.starts_with("http://") && !lower.starts_with("https://")) {
            return Err(RouterError::InvalidBaseUrl(profile.base_url));
        }
        Ok(Self {
            profile,
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            max_retries: DEFAULT_MAX_RETRIES,
            base_backoff: Duration::from_millis(DEFAULT_BASE_BACKOFF_MS),
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_retry_policy(mut self, max_retries: usize, base_backoff: Duration) -> Self {
        self.max_retries = max_retries;
        self.base_backoff = base_backoff;
        self
    }

    pub fn profile(&self) -> &ProfileConfig {
        &self.profile
    }

    /// Sends a stateless `POST /chat/completions` request with bounded exponential backoff
    /// retries on HTTP `429`, `5xx`, and transient transport failures.
    /// Reads the API key from the env var named by `api_key_env` per request and never stores it.
    pub fn chat(&self, messages: &[ChatMessage], tools: &[ToolSpec]) -> Result<ChatResponse> {
        let base = self.profile.base_url.trim().trim_end_matches('/');
        let url = format!("{base}/chat/completions");

        let payload = ChatRequest {
            model: &self.profile.model,
            messages,
            temperature: self.profile.temperature,
            max_tokens: self.profile.max_tokens,
            tools,
        };
        let body = serde_json::to_string(&payload)?;
        let api_key = self.read_api_key();

        // Disable automatic redirects to prevent SSRF and Authorization header leakage.
        let agent = ureq::AgentBuilder::new()
            .timeout(self.timeout)
            .redirects(0)
            .build();

        let mut attempt = 0usize;
        let response_text = loop {
            let mut request = agent.post(&url).set("Content-Type", "application/json");
            if let Some(key) = api_key.as_deref() {
                request = request.set("Authorization", &format!("Bearer {key}"));
            }

            match request.send_string(&body) {
                Ok(resp) => {
                    let status = resp.status();
                    if (300..=399).contains(&status) {
                        return Err(RouterError::RedirectBlocked { status });
                    }
                    break read_bounded_body(resp, MAX_RESPONSE_BYTES, true)?;
                }
                Err(ureq::Error::Status(status, resp)) => {
                    if (300..=399).contains(&status) {
                        return Err(RouterError::RedirectBlocked { status });
                    }
                    let retry_after = parse_retry_after(resp.header("Retry-After"));
                    let err_body =
                        read_bounded_body(resp, MAX_ERROR_BODY_BYTES, false).unwrap_or_default();

                    if is_retryable_status(status) && attempt < self.max_retries {
                        let delay = retry_after
                            .unwrap_or_else(|| backoff_delay(self.base_backoff, attempt));
                        attempt += 1;
                        thread::sleep(delay);
                        continue;
                    }

                    return Err(RouterError::HttpStatus {
                        status,
                        body: truncate_utf8(&err_body, MAX_ERROR_BODY_BYTES),
                    });
                }
                Err(ureq::Error::Transport(err)) => {
                    if is_retryable_transport(&err) && attempt < self.max_retries {
                        let delay = backoff_delay(self.base_backoff, attempt);
                        attempt += 1;
                        thread::sleep(delay);
                        continue;
                    }
                    return Err(RouterError::Transport(err.to_string()));
                }
            }
        };

        let raw: RawChatResponse = serde_json::from_str(&response_text)?;
        let choice = raw
            .choices
            .into_iter()
            .next()
            .ok_or(RouterError::EmptyChoices)?;

        Ok(ChatResponse {
            message: choice.message,
            finish_reason: choice.finish_reason,
        })
    }

    fn read_api_key(&self) -> Option<String> {
        let env_name = self.profile.api_key_env.as_deref()?;
        if env_name.trim().is_empty() {
            return None;
        }
        let key = env::var(env_name).ok()?;
        if key.is_empty() { None } else { Some(key) }
    }
}

fn read_bounded_body(
    resp: ureq::Response,
    max_bytes: usize,
    reject_overflow: bool,
) -> Result<String> {
    let reader = resp.into_reader();
    let mut buf = Vec::new();
    let read_cap = (max_bytes as u64).saturating_add(1);
    reader
        .take(read_cap)
        .read_to_end(&mut buf)
        .map_err(|e| RouterError::ReadBody(e.to_string()))?;

    if buf.len() > max_bytes {
        if reject_overflow {
            return Err(RouterError::ResponseTooLarge { max_bytes });
        }
        buf.truncate(max_bytes);
        return Ok(String::from_utf8_lossy(&buf).into_owned());
    }

    String::from_utf8(buf).map_err(|e| RouterError::ReadBody(e.to_string()))
}

fn is_retryable_status(status: u16) -> bool {
    status == 429 || (500..=599).contains(&status)
}

fn is_retryable_transport(err: &ureq::Transport) -> bool {
    matches!(
        err.kind(),
        ureq::ErrorKind::ConnectionFailed | ureq::ErrorKind::Io | ureq::ErrorKind::ProxyConnect
    )
}

fn parse_retry_after(header: Option<&str>) -> Option<Duration> {
    let raw = header?.trim();
    let secs = raw.parse::<u64>().ok()?;
    Some(Duration::from_secs(secs.min(MAX_RETRY_AFTER_SECS)))
}

fn backoff_delay(base: Duration, attempt: usize) -> Duration {
    let factor = 1u32.checked_shl(attempt.min(10) as u32).unwrap_or(1024);
    let max_delay = Duration::from_secs(MAX_RETRY_AFTER_SECS);
    base.saturating_mul(factor).min(max_delay)
}

fn slice_is_empty(tools: &&[ToolSpec]) -> bool {
    tools.is_empty()
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...(truncated)", &input[..end])
}
