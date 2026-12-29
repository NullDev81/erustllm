use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use erust_cas::{
    atomic_write_replace, hash_bytes, is_excluded_component, read_bounded_and_drain,
    resolve_no_reparse_path, truncate_utf8, truncate_utf8_tracked,
};
use erust_ledger::{Ledger, LedgerError, LedgerEvent, NewLedgerEntry};
use erust_policy::{
    McpServerConfig, PolicyConfig, PolicyError, sanitize_command_env, split_command_args,
};
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

const MAX_CMD_OUTPUT_BYTES: usize = 8 * 1024;
const MAX_MCP_STDERR_BYTES: usize = 4 * 1024;
/// Hard cap on a single newline-delimited JSON-RPC frame from an external MCP server (4 MiB).
pub const MAX_MCP_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_MCP_TOOL_OUTPUT_BYTES: usize = 1024 * 1024;
const DEFAULT_MCP_TIMEOUT_SECS: u64 = 30;
const CMD_POLL_INTERVAL: Duration = Duration::from_millis(20);
const DEFAULT_LIST_LIMIT: usize = 500;
const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

pub type Result<T> = std::result::Result<T, McpError>;

#[derive(Debug, Error)]
pub enum McpError {
    #[error("invalid MCP server name '{name}': use only ASCII alphanumeric, '_' or '-'")]
    InvalidServerName { name: String },

    #[error(
        "invalid MCP tool name '{name}' from server '{server}': use only ASCII alphanumeric, '_' or '-'"
    )]
    InvalidToolName { server: String, name: String },

    #[error("failed to spawn MCP server '{server}' ({command}): {source}")]
    Spawn {
        server: String,
        command: String,
        #[source]
        source: std::io::Error,
    },

    #[error("MCP server '{server}' protocol error: {message}")]
    Protocol { server: String, message: String },

    #[error("MCP server '{server}' exceeded maximum JSON-RPC frame size ({max_bytes} bytes)")]
    FrameTooLarge { server: String, max_bytes: usize },

    #[error("MCP server '{server}' timed out waiting for response to '{method}'")]
    Timeout { server: String, method: String },

    #[error("MCP server '{server}' exited unexpectedly (stderr: {stderr})")]
    Disconnected { server: String, stderr: String },

    #[error("ledger error: {0}")]
    Ledger(#[from] LedgerError),

    #[error("policy error: {0}")]
    Policy(#[from] Box<PolicyError>),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

impl From<PolicyError> for McpError {
    fn from(err: PolicyError) -> Self {
        Self::Policy(Box::new(err))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolOutput {
    pub content: String,
    pub is_error: bool,
    pub truncated: bool,
    pub tool_trace_hash: String,
}

#[derive(Serialize)]
struct ToolTracePayload<'a> {
    tool: &'a str,
    arguments: &'a Value,
    output: &'a str,
    is_error: bool,
    truncated: bool,
}

fn compute_tool_trace_hash(
    tool: &str,
    arguments: &Value,
    output: &str,
    is_error: bool,
    truncated: bool,
) -> Result<String> {
    let payload = ToolTracePayload {
        tool,
        arguments,
        output,
        is_error,
        truncated,
    };
    let canonical = serde_json::to_vec(&payload)?;
    Ok(hash_bytes(&canonical))
}

enum FrameEvent {
    Line(String),
    TooLarge,
    IoError(std::io::Error),
}

/// JSON-RPC 2.0 MCP client speaking newline-delimited messages over stdio.
pub struct McpClient {
    name: String,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout_rx: Receiver<FrameEvent>,
    stderr_handle: Option<thread::JoinHandle<String>>,
    next_id: u64,
    timeout: Duration,
}

impl McpClient {
    /// Spawns an MCP stdio server with a sanitized environment and completes `initialize`.
    pub fn connect(config: &McpServerConfig, timeout: Duration) -> Result<Self> {
        validate_identifier(&config.name).map_err(|_| McpError::InvalidServerName {
            name: config.name.clone(),
        })?;

        let mut cmd = Command::new(&config.command);
        cmd.args(&config.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        sanitize_command_env(&mut cmd, Some(&config.env));

        let mut child = cmd.spawn().map_err(|source| McpError::Spawn {
            server: config.name.clone(),
            command: config.command.clone(),
            source,
        })?;

        let stdin = child.stdin.take().ok_or_else(|| McpError::Protocol {
            server: config.name.clone(),
            message: "failed to capture stdin pipe".to_owned(),
        })?;
        let stdout = child.stdout.take().ok_or_else(|| McpError::Protocol {
            server: config.name.clone(),
            message: "failed to capture stdout pipe".to_owned(),
        })?;
        let stderr_handle = child.stderr.take().map(|r| {
            thread::spawn(move || {
                let (bytes, _) = read_bounded_and_drain(r, MAX_MCP_STDERR_BYTES);
                String::from_utf8_lossy(&bytes).into_owned()
            })
        });

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                match read_bounded_line(&mut reader, MAX_MCP_FRAME_BYTES) {
                    Ok(Some(line)) => {
                        if tx.send(FrameEvent::Line(line)).is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(BoundedLineError::TooLarge) => {
                        let _ = tx.send(FrameEvent::TooLarge);
                        break;
                    }
                    Err(BoundedLineError::InvalidUtf8(msg)) => {
                        let _ = tx.send(FrameEvent::IoError(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            msg,
                        )));
                        break;
                    }
                    Err(BoundedLineError::Io(err)) => {
                        let _ = tx.send(FrameEvent::IoError(err));
                        break;
                    }
                }
            }
        });

        let mut client = Self {
            name: config.name.clone(),
            child,
            stdin: Some(stdin),
            stdout_rx: rx,
            stderr_handle,
            next_id: 1,
            timeout,
        };

        client.initialize()?;
        Ok(client)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    fn initialize(&mut self) -> Result<()> {
        let _ = self.request(
            "initialize",
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {
                    "name": "erust",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }),
        )?;
        self.notify("notifications/initialized", json!({}))?;
        Ok(())
    }

    pub fn list_tools(&mut self) -> Result<Vec<ToolDefinition>> {
        let result = self.request("tools/list", json!({}))?;
        let tools_val = result
            .get("tools")
            .and_then(Value::as_array)
            .ok_or_else(|| McpError::Protocol {
                server: self.name.clone(),
                message: "tools/list response missing 'tools' array".to_owned(),
            })?;

        let mut tools = Vec::with_capacity(tools_val.len());
        for item in tools_val {
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| McpError::Protocol {
                    server: self.name.clone(),
                    message: "tool entry missing string 'name'".to_owned(),
                })?
                .to_owned();
            validate_identifier(&name).map_err(|_| McpError::InvalidToolName {
                server: self.name.clone(),
                name: name.clone(),
            })?;
            let description = item
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let input_schema = item
                .get("inputSchema")
                .cloned()
                .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
            tools.push(ToolDefinition {
                name,
                description,
                input_schema,
            });
        }
        Ok(tools)
    }

    pub fn call_tool(&mut self, name: &str, arguments: Value) -> Result<ToolOutput> {
        let result = self.request(
            "tools/call",
            json!({
                "name": name,
                "arguments": arguments,
            }),
        )?;

        let is_error = result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let raw_content = match result.get("content").and_then(Value::as_array) {
            Some(items) => {
                let mut parts = Vec::with_capacity(items.len());
                for item in items {
                    if let Some(text) = item.get("text").and_then(Value::as_str) {
                        parts.push(text.to_owned());
                    } else {
                        parts.push(serde_json::to_string(item)?);
                    }
                }
                parts.join("\n")
            }
            None => serde_json::to_string(&result)?,
        };

        let (content, truncated) = truncate_utf8_tracked(&raw_content, MAX_MCP_TOOL_OUTPUT_BYTES);
        Ok(ToolOutput {
            content,
            is_error,
            truncated,
            tool_trace_hash: String::new(),
        })
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;

        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        self.send_json(&msg)?;

        let deadline = Instant::now() + self.timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(McpError::Timeout {
                    server: self.name.clone(),
                    method: method.to_owned(),
                });
            }

            let line = match self.stdout_rx.recv_timeout(remaining) {
                Ok(FrameEvent::Line(line)) => line,
                Ok(FrameEvent::TooLarge) => {
                    return Err(McpError::FrameTooLarge {
                        server: self.name.clone(),
                        max_bytes: MAX_MCP_FRAME_BYTES,
                    });
                }
                Ok(FrameEvent::IoError(err)) => {
                    return Err(McpError::Protocol {
                        server: self.name.clone(),
                        message: format!("stdout read error: {err}"),
                    });
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    return Err(McpError::Timeout {
                        server: self.name.clone(),
                        method: method.to_owned(),
                    });
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(McpError::Disconnected {
                        server: self.name.clone(),
                        stderr: self.take_stderr_snippet(),
                    });
                }
            };

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let parsed: Value =
                serde_json::from_str(trimmed).map_err(|err| McpError::Protocol {
                    server: self.name.clone(),
                    message: format!("invalid JSON-RPC frame: {err}"),
                })?;

            let resp_id = parsed.get("id").and_then(Value::as_u64);
            if resp_id != Some(id) {
                continue;
            }

            if let Some(error) = parsed.get("error") {
                return Err(McpError::Protocol {
                    server: self.name.clone(),
                    message: truncate_utf8(&error.to_string(), 1024),
                });
            }

            return Ok(parsed.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    fn notify(&mut self, method: &str, params: Value) -> Result<()> {
        let msg = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        self.send_json(&msg)
    }

    fn send_json(&mut self, msg: &Value) -> Result<()> {
        let stdin = self.stdin.as_mut().ok_or_else(|| McpError::Protocol {
            server: self.name.clone(),
            message: "stdin closed".to_owned(),
        })?;
        let mut line = serde_json::to_string(msg)?;
        line.push('\n');
        stdin
            .write_all(line.as_bytes())
            .map_err(|err| McpError::Protocol {
                server: self.name.clone(),
                message: format!("stdin write error: {err}"),
            })?;
        stdin.flush().map_err(|err| McpError::Protocol {
            server: self.name.clone(),
            message: format!("stdin flush error: {err}"),
        })?;
        Ok(())
    }

    fn take_stderr_snippet(&mut self) -> String {
        let _ = self.child.try_wait();
        self.stderr_handle
            .take()
            .and_then(|h| h.join().ok())
            .unwrap_or_default()
            .trim()
            .to_owned()
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        self.stdin.take();
        let deadline = Instant::now() + Duration::from_millis(250);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    return;
                }
            }
        }
    }
}

enum BoundedLineError {
    TooLarge,
    InvalidUtf8(String),
    Io(std::io::Error),
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> std::result::Result<Option<String>, BoundedLineError> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().map_err(BoundedLineError::Io)?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..=pos];
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(BoundedLineError::TooLarge);
            }
            buf.extend_from_slice(chunk);
            let consume_len = chunk.len();
            reader.consume(consume_len);
            break;
        }
        let len = available.len();
        if buf.len().saturating_add(len) > max_bytes {
            return Err(BoundedLineError::TooLarge);
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }

    String::from_utf8(buf)
        .map(Some)
        .map_err(|err| BoundedLineError::InvalidUtf8(err.to_string()))
}

struct ExternalToolRoute {
    server_name: String,
    remote_name: String,
}

/// Unified registry exposing built-in `stage/`-sandboxed tools plus namespaced MCP stdio tools.
pub struct ToolRegistry {
    workspace_root: PathBuf,
    stage_root: PathBuf,
    policy: PolicyConfig,
    clients: BTreeMap<String, McpClient>,
    external_routes: BTreeMap<String, ExternalToolRoute>,
    definitions: Vec<ToolDefinition>,
}

impl ToolRegistry {
    pub fn new(workspace_root: &Path, stage_root: &Path, policy: PolicyConfig) -> Self {
        Self {
            workspace_root: workspace_root.to_path_buf(),
            stage_root: stage_root.to_path_buf(),
            policy,
            clients: BTreeMap::new(),
            external_routes: BTreeMap::new(),
            definitions: builtin_tool_definitions(),
        }
    }

    /// Connects all external MCP servers declared in `policy.mcp.servers`.
    pub fn connect_configured_servers(&mut self) -> Result<usize> {
        let servers = self.policy.mcp.servers.clone();
        let mut total = 0;
        for server in &servers {
            total += self.connect_mcp_server(server)?;
        }
        Ok(total)
    }

    /// Connects a single MCP stdio server and registers its tools under `mcp__<server>__<tool>`.
    pub fn connect_mcp_server(&mut self, config: &McpServerConfig) -> Result<usize> {
        let timeout = Duration::from_secs(
            self.policy
                .commands
                .timeout_secs
                .clamp(1, DEFAULT_MCP_TIMEOUT_SECS),
        );
        let mut client = McpClient::connect(config, timeout)?;
        let tools = client.list_tools()?;
        let count = tools.len();

        for tool in tools {
            let namespaced = format!("mcp__{}__{}", config.name, tool.name);
            self.external_routes.insert(
                namespaced.clone(),
                ExternalToolRoute {
                    server_name: config.name.clone(),
                    remote_name: tool.name,
                },
            );
            self.definitions.push(ToolDefinition {
                name: namespaced,
                description: tool.description,
                input_schema: tool.input_schema,
            });
        }

        self.clients.insert(config.name.clone(), client);
        Ok(count)
    }

    pub fn definitions(&self) -> &[ToolDefinition] {
        &self.definitions
    }

    /// Executes a built-in or MCP tool, computes `tool_trace_hash` over canonical JSON of
    /// `{ tool, arguments, output, is_error, truncated }`, and records a concise
    /// `LedgerEvent::ToolCall` entry binding that hash into the audit chain.
    /// Recoverable tool failures are returned as `ToolOutput { is_error: true, .. }` so the
    /// agent can self-correct; ledger I/O failures propagate as `Err`.
    pub fn execute(&mut self, tx_id: &str, name: &str, arguments: Value) -> Result<ToolOutput> {
        let (mut output, audit_detail) = match name {
            "list_files" => {
                let out = self.tool_list_files(&arguments);
                (out, "list_files".to_owned())
            }
            "read_file" => {
                let path_hint = sanitize_hint(
                    arguments
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap_or("<missing>"),
                );
                let out = self.tool_read_file(&arguments);
                (out, format!("read_file path={path_hint}"))
            }
            "write_file" => {
                let path_hint = sanitize_hint(
                    arguments
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap_or("<missing>"),
                );
                let out = self.tool_write_file(&arguments);
                (out, format!("write_file path={path_hint}"))
            }
            "replace_in_file" => {
                let path_hint = sanitize_hint(
                    arguments
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap_or("<missing>"),
                );
                let out = self.tool_replace_in_file(&arguments);
                (out, format!("replace_in_file path={path_hint}"))
            }
            "delete_file" => {
                let path_hint = sanitize_hint(
                    arguments
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap_or("<missing>"),
                );
                let out = self.tool_delete_file(&arguments);
                (out, format!("delete_file path={path_hint}"))
            }
            "run_command" => {
                let cmd_hint = sanitize_hint(
                    arguments
                        .get("command")
                        .and_then(Value::as_str)
                        .unwrap_or("<missing>"),
                );
                let out = self.tool_run_command(&arguments);
                (out, format!("run_command cmd={cmd_hint}"))
            }
            other => {
                if let Some(route) = self.external_routes.get(other) {
                    let server_name = route.server_name.clone();
                    let remote_name = route.remote_name.clone();
                    let out = match self.clients.get_mut(&server_name) {
                        Some(client) => match client.call_tool(&remote_name, arguments.clone()) {
                            Ok(out) => out,
                            Err(err) => err_output(format!("MCP tool error: {err}")),
                        },
                        None => err_output(format!("MCP server '{server_name}' not connected")),
                    };
                    (out, format!("mcp {server_name}::{remote_name}"))
                } else {
                    (
                        err_output(format!("unknown tool '{}'", sanitize_hint(other))),
                        format!("unknown tool={}", sanitize_hint(other)),
                    )
                }
            }
        };

        let trace_hash = compute_tool_trace_hash(
            name,
            &arguments,
            &output.content,
            output.is_error,
            output.truncated,
        )?;
        output.tool_trace_hash = trace_hash.clone();

        let status = if output.is_error { "error" } else { "ok" };
        let trunc_tag = if output.truncated { " truncated" } else { "" };
        let ledger = Ledger::open(&self.workspace_root);
        ledger.append(NewLedgerEntry {
            tx_id: Some(tx_id.to_owned()),
            event: LedgerEvent::ToolCall,
            pre_tree_hash: None,
            post_tree_hash: None,
            summary: format!("{audit_detail} [{status}{trunc_tag}] trace={trace_hash}"),
        })?;

        Ok(output)
    }

    fn tool_list_files(&self, args: &Value) -> ToolOutput {
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(DEFAULT_LIST_LIMIT)
            .min(2000);

        let walk_root = match args.get("subdir").and_then(Value::as_str) {
            Some(subdir) if !subdir.is_empty() => match self.resolve_checked_path(subdir) {
                Ok((path, _)) => path,
                Err(msg) => return err_output(msg),
            },
            _ => self.stage_root.clone(),
        };

        let canonical_stage = match fs::canonicalize(&self.stage_root) {
            Ok(p) => p,
            Err(err) => return err_output(format!("failed to access stage directory: {err}")),
        };

        let mut walker = WalkBuilder::new(&walk_root);
        walker
            .hidden(false)
            .git_ignore(true)
            .git_exclude(true)
            .ignore(true)
            .git_global(false)
            .parents(false)
            .require_git(false)
            .follow_links(false)
            .filter_entry(|entry| {
                if entry.depth() == 0 {
                    return true;
                }
                !entry
                    .file_name()
                    .to_str()
                    .is_some_and(is_excluded_component)
            });

        let mut files = Vec::new();
        for item in walker.build() {
            let entry = match item {
                Ok(e) => e,
                Err(err) => return err_output(format!("directory walk error: {err}")),
            };
            if entry.depth() == 0 || !entry.file_type().is_some_and(|ft| ft.is_file()) {
                continue;
            }
            let entry_path = entry.path();
            let rel = entry_path
                .strip_prefix(&canonical_stage)
                .or_else(|_| entry_path.strip_prefix(&self.stage_root));
            if let Ok(rel) = rel {
                let Some(parts) = rel
                    .components()
                    .map(|c| c.as_os_str().to_str())
                    .collect::<Option<Vec<_>>>()
                else {
                    continue;
                };
                let normalized = parts.join("/");
                if self.policy.check_path(&normalized).ok().flatten().is_none() {
                    files.push(normalized);
                }
            }
        }

        files.sort();
        let total = files.len();
        let truncated = total > limit;
        files.truncate(limit);
        let mut body = files.join("\n");
        if truncated {
            body.push_str(&format!("\n...({} more files truncated)", total - limit));
        }
        ok_output(body, truncated)
    }

    fn tool_read_file(&self, args: &Value) -> ToolOutput {
        let Some(raw_path) = args.get("path").and_then(Value::as_str) else {
            return err_output("missing required string argument 'path'");
        };
        let (path, norm_rel) = match self.resolve_checked_path(raw_path) {
            Ok(v) => v,
            Err(msg) => return err_output(msg),
        };

        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(err) => return err_output(format!("failed to read '{norm_rel}': {err}")),
        };
        if !meta.is_file() {
            return err_output(format!("'{norm_rel}' is not a regular file"));
        }
        if meta.len() > self.policy.limits.max_file_bytes {
            return err_output(format!(
                "file '{norm_rel}' exceeds max_file_bytes ({})",
                self.policy.limits.max_file_bytes
            ));
        }

        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(err) => return err_output(format!("failed to read '{norm_rel}': {err}")),
        };
        let text = match std::str::from_utf8(&bytes) {
            Ok(t) => t,
            Err(_) => return err_output(format!("file '{norm_rel}' is not valid UTF-8")),
        };

        let start_line = args
            .get("start_line")
            .and_then(Value::as_u64)
            .map(|n| n.max(1) as usize)
            .unwrap_or(1);
        let end_line = args
            .get("end_line")
            .and_then(Value::as_u64)
            .map(|n| n as usize);

        let selected: Vec<&str> = text
            .lines()
            .enumerate()
            .filter_map(|(idx, line)| {
                let line_no = idx + 1;
                if line_no < start_line {
                    return None;
                }
                if let Some(end) = end_line
                    && line_no > end
                {
                    return None;
                }
                Some(line)
            })
            .collect();

        let output_cap = self.policy.agent.max_context_bytes.max(1024);
        let joined = selected.join("\n");
        let (content, truncated) = truncate_utf8_tracked(&joined, output_cap);
        ok_output(content, truncated)
    }

    fn tool_write_file(&self, args: &Value) -> ToolOutput {
        let Some(raw_path) = args.get("path").and_then(Value::as_str) else {
            return err_output("missing required string argument 'path'");
        };
        let Some(content) = args.get("content").and_then(Value::as_str) else {
            return err_output("missing required string argument 'content'");
        };

        if let Err(msg) = self.validate_write_content(raw_path, content.as_bytes()) {
            return err_output(msg);
        }

        let (path, norm_rel) = match self.resolve_checked_path(raw_path) {
            Ok(v) => v,
            Err(msg) => return err_output(msg),
        };

        if let Err(err) = atomic_write_replace(&path, content.as_bytes(), false) {
            return err_output(format!("failed to write '{norm_rel}': {err}"));
        }

        ok_output(
            format!("wrote {} bytes to {norm_rel}", content.len()),
            false,
        )
    }

    fn tool_replace_in_file(&self, args: &Value) -> ToolOutput {
        let Some(raw_path) = args.get("path").and_then(Value::as_str) else {
            return err_output("missing required string argument 'path'");
        };
        let Some(old_text) = args.get("old_text").and_then(Value::as_str) else {
            return err_output("missing required string argument 'old_text'");
        };
        let Some(new_text) = args.get("new_text").and_then(Value::as_str) else {
            return err_output("missing required string argument 'new_text'");
        };
        if old_text.is_empty() {
            return err_output("'old_text' must not be empty");
        }

        let (path, norm_rel) = match self.resolve_checked_path(raw_path) {
            Ok(v) => v,
            Err(msg) => return err_output(msg),
        };

        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(err) => return err_output(format!("failed to inspect '{norm_rel}': {err}")),
        };
        if meta.len() > self.policy.limits.max_file_bytes {
            return err_output(format!(
                "file '{norm_rel}' exceeds max_file_bytes ({})",
                self.policy.limits.max_file_bytes
            ));
        }

        let existing = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) => return err_output(format!("failed to read '{norm_rel}': {err}")),
        };

        let matches = existing.matches(old_text).count();
        if matches == 0 {
            return err_output(format!("'old_text' not found in '{norm_rel}'"));
        }
        if matches > 1 {
            return err_output(format!(
                "'old_text' matched {matches} locations in '{norm_rel}'; provide more context"
            ));
        }

        let updated = existing.replacen(old_text, new_text, 1);
        if let Err(msg) = self.validate_write_content(&norm_rel, updated.as_bytes()) {
            return err_output(msg);
        }

        if let Err(err) = atomic_write_replace(&path, updated.as_bytes(), false) {
            return err_output(format!("failed to update '{norm_rel}': {err}"));
        }

        ok_output(
            format!("updated {norm_rel} ({} bytes)", updated.len()),
            false,
        )
    }

    fn tool_delete_file(&self, args: &Value) -> ToolOutput {
        let Some(raw_path) = args.get("path").and_then(Value::as_str) else {
            return err_output("missing required string argument 'path'");
        };

        let (path, norm_rel) = match self.resolve_checked_path(raw_path) {
            Ok(v) => v,
            Err(msg) => return err_output(msg),
        };

        if let Err(err) = fs::remove_file(&path) {
            return err_output(format!("failed to delete '{norm_rel}': {err}"));
        }

        ok_output(format!("deleted {norm_rel}"), false)
    }

    fn tool_run_command(&self, args: &Value) -> ToolOutput {
        let Some(command) = args.get("command").and_then(Value::as_str) else {
            return err_output("missing required string argument 'command'");
        };

        if let Err(err) = self.policy.validate_command(command) {
            return err_output(err.to_string());
        }

        let argv = match split_command_args(command) {
            Ok(a) if !a.is_empty() => a,
            Ok(_) => return err_output("command is empty"),
            Err(msg) => return err_output(msg),
        };

        let timeout = Duration::from_secs(self.policy.commands.timeout_secs);
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .current_dir(&self.stage_root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        sanitize_command_env(&mut cmd, None);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => return err_output(format!("failed to execute '{}': {err}", argv[0])),
        };

        let stdout_handle = child.stdout.take().map(|r| {
            thread::spawn(move || {
                let (bytes, trunc) = read_bounded_and_drain(r, MAX_CMD_OUTPUT_BYTES);
                (String::from_utf8_lossy(&bytes).into_owned(), trunc)
            })
        });
        let stderr_handle = child.stderr.take().map(|r| {
            thread::spawn(move || {
                let (bytes, trunc) = read_bounded_and_drain(r, MAX_CMD_OUTPUT_BYTES);
                (String::from_utf8_lossy(&bytes).into_owned(), trunc)
            })
        });

        let start = Instant::now();
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if start.elapsed() >= timeout => {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                Ok(None) => thread::sleep(CMD_POLL_INTERVAL),
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };

        if timed_out {
            return ToolOutput {
                content: format!(
                    "command timed out after {}s",
                    self.policy.commands.timeout_secs
                ),
                is_error: true,
                truncated: false,
                tool_trace_hash: String::new(),
            };
        }

        let (stdout, stdout_trunc) = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let (stderr, stderr_trunc) = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let truncated = stdout_trunc || stderr_trunc;

        let code = status.and_then(|s| s.code()).unwrap_or(-1);
        let is_error = !status.is_some_and(|s| s.success());
        ToolOutput {
            content: format!("exit_code: {code}\nstdout:\n{stdout}\nstderr:\n{stderr}"),
            is_error,
            truncated,
            tool_trace_hash: String::new(),
        }
    }

    fn resolve_checked_path(
        &self,
        raw_path: &str,
    ) -> std::result::Result<(PathBuf, String), String> {
        let (path, normalized) =
            resolve_no_reparse_path(&self.stage_root, raw_path).map_err(|e| e.to_string())?;
        if let Some(violation) = self
            .policy
            .check_path(&normalized)
            .map_err(|e| e.to_string())?
        {
            return Err(violation.message);
        }
        Ok((path, normalized))
    }

    fn validate_write_content(
        &self,
        rel_path: &str,
        bytes: &[u8],
    ) -> std::result::Result<(), String> {
        if bytes.len() as u64 > self.policy.limits.max_file_bytes {
            return Err(format!(
                "content for '{rel_path}' ({} bytes) exceeds max_file_bytes ({})",
                bytes.len(),
                self.policy.limits.max_file_bytes
            ));
        }
        if !self.policy.limits.allow_binary_writes && bytes.contains(&0) {
            return Err(format!("binary write denied for '{rel_path}'"));
        }
        Ok(())
    }
}

fn builtin_tool_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "list_files".to_owned(),
            description: "List tracked/non-ignored files inside the staging workspace.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "subdir": { "type": "string", "description": "Optional relative subdirectory" },
                    "limit": { "type": "integer", "description": "Optional max entries" }
                }
            }),
        },
        ToolDefinition {
            name: "read_file".to_owned(),
            description: "Read a UTF-8 file inside the staging workspace.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "start_line": { "type": "integer" },
                    "end_line": { "type": "integer" }
                },
                "required": ["path"]
            }),
        },
        ToolDefinition {
            name: "write_file".to_owned(),
            description: "Create or overwrite a UTF-8 file inside the staging workspace."
                .to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "content": { "type": "string" }
                },
                "required": ["path", "content"]
            }),
        },
        ToolDefinition {
            name: "replace_in_file".to_owned(),
            description:
                "Replace an exact unique substring inside a file in the staging workspace."
                    .to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "old_text": { "type": "string" },
                    "new_text": { "type": "string" }
                },
                "required": ["path", "old_text", "new_text"]
            }),
        },
        ToolDefinition {
            name: "delete_file".to_owned(),
            description: "Delete a file inside the staging workspace.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" }
                },
                "required": ["path"]
            }),
        },
        ToolDefinition {
            name: "run_command".to_owned(),
            description: "Run an allow-listed shell-free command inside the staging workspace."
                .to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "command": { "type": "string" }
                },
                "required": ["command"]
            }),
        },
    ]
}

fn validate_identifier(name: &str) -> std::result::Result<(), ()> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(());
    }
    Ok(())
}

fn sanitize_hint(input: &str) -> String {
    let cleaned: String = input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    truncate_utf8(&cleaned, 80)
}

fn ok_output(content: impl Into<String>, truncated: bool) -> ToolOutput {
    ToolOutput {
        content: content.into(),
        is_error: false,
        truncated,
        tool_trace_hash: String::new(),
    }
}

fn err_output(message: impl Into<String>) -> ToolOutput {
    ToolOutput {
        content: message.into(),
        is_error: true,
        truncated: false,
        tool_trace_hash: String::new(),
    }
}
