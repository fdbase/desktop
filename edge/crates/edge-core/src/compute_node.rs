//! Compute Node HTTP Heartbeat lease daemon + JSON-RPC 2.0 Reverse WebSocket client,
//! 100% aligned with `server/internal/ext/bridge/compute_node_hub.go` and
//! `desktop/src/compute-node.ts`.
//!
//! Includes:
//! - HTTP Heartbeat lease renewal (`POST /api/v1/compute-nodes/heartbeat`)
//! - Reverse WS (`/api/v1/compute-nodes/{slug}/ws`) with Scoped Desktop Bearer Token & SPKI pinning
//! - Bidirectional JSON-RPC 2.0 (`node.register_capabilities`, `run.dispatch`, `run.cancel`,
//!   `local_llm.proxy`, `run.event`, `run.permission_request`)
//! - Exponential backoff reconnect with jitter
//! - **3-second Offboarding Kill Switch** on terminal close codes `4401` / `4403` / `4495`

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock, Semaphore, mpsc, oneshot};
use tokio_tungstenite::connect_async_tls_with_config;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use url::Url;
use zeroize::Zeroizing;

use crate::discovery::{
    DiscoveredCliAgent, DiscoveredLocalModelServer, LOCAL_ASR_ENGINE_ID,
    LocalIntelligenceDiscoveryResult, get_cli_agent_spec, get_local_model_server_spec,
    is_forbidden_env_key, resolve_local_model_base_url,
};
use crate::error::{EdgeError, EdgeResult};
use crate::harness::start_harness_session;
use crate::harness::types::{
    LocalHarnessEventPayload, LocalHarnessRunRequest, PermissionDecision, sanitize_extra_args,
};
use crate::task_executor::{
    HostHardwareInfo, assert_loopback_url, collect_host_hardware_info,
    validate_path_in_allowed_roots,
};
use crate::tls::{build_http_client, build_ws_connector};

pub const COMPUTE_HEARTBEAT_PATH: &str = "/api/v1/compute-nodes/heartbeat";
pub const COMPUTE_NODE_WS_PATH_PREFIX: &str = "/api/v1/compute-nodes";
pub const MAX_WS_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_LOCAL_LLM_PROXY_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONCURRENT_INBOUND_WS_REQUESTS: usize = 32;

/// Char-boundary-safe UTF-8 byte truncation (never panics when a multi-byte character straddles `max_bytes`).
pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Streams a `reqwest::Response` body up to `max_bytes` without ever allocating an unbounded buffer.
pub(crate) async fn read_reqwest_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(format!("response exceeded {max_bytes} byte ceiling"));
    }
    let initial_cap = resp
        .content_length()
        .map(|n| (n as usize).min(max_bytes).min(64 * 1024))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("response exceeded {max_bytes} byte ceiling"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Terminal WS close codes matching `compute_node_hub.go` & `compute-node.ts`.
pub const WS_CLOSE_CODE_AUTH_REVOKED: u16 = 4401;
pub const WS_CLOSE_CODE_USER_DISABLED: u16 = 4403;
pub const WS_CLOSE_CODE_TLS_PIN_MISMATCH: u16 = 4495;

/// Hard upper bound for Offboarding Kill Switch teardown (3 seconds).
pub const OFFBOARDING_KILL_SWITCH_TIMEOUT: Duration = Duration::from_secs(3);

pub const METHOD_NODE_REGISTER_CAPABILITIES: &str = "node.register_capabilities";
pub const METHOD_RUN_DISPATCH: &str = "run.dispatch";
pub const METHOD_RUN_EVENT: &str = "run.event";
pub const METHOD_RUN_CANCEL: &str = "run.cancel";
pub const METHOD_RUN_PERMISSION_REQUEST: &str = "run.permission_request";
pub const METHOD_LOCAL_LLM_PROXY: &str = "local_llm.proxy";
pub const METHOD_LOCAL_ASR_TRANSCRIBE: &str = "local_asr.transcribe";

const ALLOWED_LOCAL_LLM_PROXY_PATHS: &[&str] = &[
    "/api/tags",
    "/api/chat",
    "/api/generate",
    "/api/embeddings",
    "/api/embed",
    "/v1/models",
    "/v1/chat/completions",
    "/v1/completions",
    "/v1/responses",
    "/v1/embeddings",
];

/// Allowlisted loopback HTTP paths for `ext-local-asr` (zero-copy scoped-ticket / attachment ref).
pub const ALLOWED_LOCAL_ASR_PROXY_PATHS: &[&str] = &[
    "/health",
    "/healthz",
    "/v1/models",
    "/v1/asr/transcribe",
    "/v1/asr/reprocess",
    "/v1/asr/extract_voiceprint",
    "/v1/asr/evolve_diff",
    "/v1/audio/transcriptions",
];

const ALLOWED_LOCAL_ASR_ACTIONS: &[(&str, &str)] = &[
    ("transcribe", "/v1/asr/transcribe"),
    ("reprocess", "/v1/asr/reprocess"),
    ("extract_voiceprint", "/v1/asr/extract_voiceprint"),
    ("evolve_diff", "/v1/asr/evolve_diff"),
];

const FORBIDDEN_DISPATCH_ENV_KEYS: &[&str] = &[
    "PATH",
    "PATHEXT",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "NODE_OPTIONS",
    "ELECTRON_RUN_AS_NODE",
    "BASH_ENV",
    "ENV",
    "IFS",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "ANTHROPIC_OAUTH_TOKEN",
    "DATABASE_URL",
    "FDBASE_DATABASE_URL",
    "FDBASE_DATABASE_DIRECT_URL",
    "FDBASE_MASTER_KEY",
    "FDBASE_IPC_TOKEN",
    "FDBASE_NODE_TOKEN",
    "FDBASE_API_TOKEN",
    "FDBASE_PAT",
    "FDBASE_SERVER_TOKEN",
    "FDBASE_SECRET_KEY",
    "FDBASE_ENCRYPTION_KEY",
];

/// Fine-grained local capability switches (all default to `false`, fail-closed).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LocalCapabilities {
    #[serde(default)]
    pub local_files: bool,
    #[serde(default)]
    pub browser_automation: bool,
    #[serde(default)]
    pub local_cli_agents: bool,
    #[serde(default)]
    pub local_model_bridge: bool,
}

/// JSON-RPC 2.0 error object matching `bridge.NodeRPCError`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NodeRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

/// JSON-RPC 2.0 wire envelope matching `bridge.NodeRPCFrame`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NodeRpcFrame {
    pub jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<NodeRpcError>,
}

impl NodeRpcFrame {
    pub fn request(
        id: impl Into<serde_json::Value>,
        method: &str,
        params: serde_json::Value,
    ) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id: Some(id.into()),
            method: Some(method.to_string()),
            params: Some(params),
            result: None,
            error: None,
        }
    }

    pub fn notification(method: &str, params: serde_json::Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id: None,
            method: Some(method.to_string()),
            params: Some(params),
            result: None,
            error: None,
        }
    }

    pub fn ok_response(id: serde_json::Value, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id: Some(id),
            method: None,
            params: None,
            result: Some(result),
            error: None,
        }
    }

    pub fn error_response(
        id: Option<serde_json::Value>,
        code: i32,
        error_code: &str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            method: None,
            params: None,
            result: None,
            error: Some(NodeRpcError {
                code,
                message: message.into(),
                data: Some(serde_json::json!({ "error_code": error_code })),
            }),
        }
    }

    pub fn parse_bounded(raw: &str) -> EdgeResult<Self> {
        if raw.len() > MAX_WS_FRAME_BYTES {
            return Err(EdgeError::ComputeNodeRpc {
                rpc_code: -32600,
                error_code: "FRAME_TOO_LARGE",
                message: format!("WS frame exceeds {MAX_WS_FRAME_BYTES} byte limit"),
            });
        }
        let frame: Self = serde_json::from_str(raw).map_err(|e| EdgeError::ComputeNodeRpc {
            rpc_code: -32700,
            error_code: "PARSE_ERROR",
            message: format!("malformed JSON in WS frame: {e}"),
        })?;
        if frame.jsonrpc != "2.0" {
            return Err(EdgeError::ComputeNodeRpc {
                rpc_code: -32600,
                error_code: "INVALID_REQUEST",
                message: "WS frame must declare jsonrpc: \"2.0\"".to_string(),
            });
        }
        Ok(frame)
    }
}

/// Huma-strict wire DTO for `installed_agents` in `POST /api/v1/compute-nodes/heartbeat`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatInstalledAgent {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary: Option<String>,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    pub auth_ready: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

impl From<&DiscoveredCliAgent> for HeartbeatInstalledAgent {
    fn from(a: &DiscoveredCliAgent) -> Self {
        Self {
            id: a.id.clone(),
            display_name: Some(a.display_name.clone()),
            binary: Some(a.binary.clone()),
            available: a.available,
            version: a.version.clone(),
            protocol: Some(a.protocol.clone()),
            auth_ready: a.auth_ready,
            capabilities: a.capabilities.clone(),
        }
    }
}

/// Huma-strict wire DTO for `local_models` in `POST /api/v1/compute-nodes/heartbeat`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatLocalModel {
    pub engine: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    pub models: Vec<String>,
}

impl From<&DiscoveredLocalModelServer> for HeartbeatLocalModel {
    fn from(m: &DiscoveredLocalModelServer) -> Self {
        Self {
            engine: m.engine.clone(),
            base_url: Some(m.base_url.clone()),
            probe_url: Some(m.probe_url.clone()),
            protocol: Some(m.protocol.clone()),
            status: m.status.clone(),
            latency_ms: m.latency_ms,
            models: m.models.clone(),
        }
    }
}

/// Exact JSON payload for `POST /api/v1/compute-nodes/heartbeat`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComputeNodeHeartbeatPayload {
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub runtime_driver: String,
    pub labels: serde_json::Map<String, serde_json::Value>,
    pub capabilities: serde_json::Map<String, serde_json::Value>,
    pub max_slots: usize,
    pub active_slots: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
    pub status: String,
    pub lease_ttl_sec: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_agents: Option<Vec<HeartbeatInstalledAgent>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_models: Option<Vec<HeartbeatLocalModel>>,
}

/// Exact JSON payload for `node.register_capabilities` matching `bridge.NodeCapabilitiesPayload`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeCapabilitiesPayload {
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub protocol_version: String,
    pub max_slots: usize,
    pub active_slots: usize,
    pub local_capabilities: LocalCapabilities,
    pub capabilities: serde_json::Map<String, serde_json::Value>,
    pub installed_agents: Vec<DiscoveredCliAgent>,
    pub local_models: Vec<DiscoveredLocalModelServer>,
    pub allowed_roots_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsRunDispatchParams {
    pub run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_id: Option<String>,
    pub engine: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env: Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsRunCancelParams {
    pub run_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalLlmProxyRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub engine: String,
    #[serde(default = "default_post")]
    pub method: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

fn default_post() -> String {
    "POST".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalLlmProxyResponse {
    pub status: u16,
    pub content_type: String,
    pub body: serde_json::Value,
}

/// Out-of-band attachment reference passed over Reverse WS to avoid stuffing raw audio bytes
/// into `MAX_WS_FRAME_BYTES` (4 MiB) JSON-RPC frames.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAsrAttachmentRef {
    pub uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// Inbound JSON-RPC request payload for `local_asr.transcribe` compute offload.
/// Strictly requires either a short-lived `audio_ticket_url` (`/api/v1/ext/vfs-stream/<ticket>`)
/// or an `attachment_ref` (`fdb://` / `ticket://`) instead of inline base64 audio.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAsrTranscribeRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default = "default_local_asr_engine")]
    pub engine: String,
    #[serde(default = "default_asr_action")]
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audio_ticket_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachment_ref: Option<LocalAsrAttachmentRef>,
    #[serde(default = "default_channel_layout")]
    pub channel_layout: String,
    #[serde(default)]
    pub hotwords: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speakers_hint: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

fn default_local_asr_engine() -> String {
    LOCAL_ASR_ENGINE_ID.to_string()
}

fn default_asr_action() -> String {
    "transcribe".to_string()
}

fn default_channel_layout() -> String {
    "mono".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsRunEventParams {
    pub run_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    pub seq: i64,
    pub kind: String,
    pub payload: serde_json::Value,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsPermissionRequestParams {
    pub run_id: String,
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsPermissionResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    pub approved: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Normalizes a raw hostname/string into a Go `devstudio.validateResourceSlug`-compatible slug.
pub fn normalize_node_slug(raw: &str, fallback_prefix: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = false;
    for ch in raw.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() {
            out.push(lower);
            prev_sep = false;
        } else if lower == '-' || lower == '_' {
            if !out.is_empty() && !prev_sep {
                out.push(lower);
                prev_sep = true;
            }
        } else if !out.is_empty() && !prev_sep {
            out.push('-');
            prev_sep = true;
        }
    }
    while out.starts_with(|c: char| !c.is_ascii_lowercase()) {
        out.remove(0);
    }
    while out.ends_with(['-', '_']) {
        out.pop();
    }
    if out.len() > 64 {
        out.truncate(64);
        while out.ends_with(['-', '_']) {
            out.pop();
        }
    }
    if out.is_empty() || out.contains("--") || out.contains("__") {
        format!("{fallback_prefix}-local")
    } else {
        out
    }
}

/// Builds the canonical Reverse WS URL `/api/v1/compute-nodes/{slug}/ws`, enforcing `wss://`
/// for non-loopback servers unless `allow_insecure_remote_ws` is explicitly true.
pub fn build_compute_node_ws_url(
    server_url: &str,
    slug: &str,
    allow_insecure_remote_ws: bool,
) -> EdgeResult<String> {
    let parsed = Url::parse(server_url.trim())
        .map_err(|e| EdgeError::InvalidConfig(format!("invalid server URL '{server_url}': {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| EdgeError::InvalidConfig("server URL missing host".into()))?;
    let is_loopback = matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "[::1]" | "::1"
    );
    if matches!(parsed.scheme(), "http" | "ws") && !is_loopback && !allow_insecure_remote_ws {
        return Err(EdgeError::ComputeNodeRpc {
            rpc_code: -32001,
            error_code: "INSECURE_TRANSPORT",
            message: "refusing plaintext ws:// to non-loopback server; HTTPS/WSS is required"
                .to_string(),
        });
    }
    let ws_scheme = match parsed.scheme() {
        "https" | "wss" => "wss",
        "http" | "ws" => "ws",
        other => {
            return Err(EdgeError::InvalidConfig(format!(
                "unsupported scheme '{other}'"
            )));
        }
    };
    let port_suffix = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
    Ok(format!(
        "{ws_scheme}://{host}{port_suffix}{COMPUTE_NODE_WS_PATH_PREFIX}/{slug}/ws"
    ))
}

/// Strictly validates `run.dispatch` params with `local_cli_agents` gating, allowlisted engine,
/// env injection defense, and `allowed_roots` `canonicalize` jail.
pub fn validate_run_dispatch_params(
    raw: &serde_json::Value,
    caps: LocalCapabilities,
    allowed_roots: &[PathBuf],
) -> EdgeResult<WsRunDispatchParams> {
    if !caps.local_cli_agents {
        return Err(EdgeError::ComputeNodeRpc {
            rpc_code: -32010,
            error_code: "TOOL_GROUP_DISABLED",
            message: "run.dispatch rejected: localCapabilities.localCliAgents is disabled"
                .to_string(),
        });
    }
    let obj = raw.as_object().ok_or_else(|| EdgeError::ComputeNodeRpc {
        rpc_code: -32602,
        error_code: "INVALID_PARAMS",
        message: "run.dispatch params must be a JSON object".to_string(),
    })?;
    for forbidden in [
        "shell",
        "command",
        "cmd",
        "binary",
        "executable",
        "bin",
        "execPath",
    ] {
        if obj.get(forbidden).is_some_and(|v| !v.is_null()) {
            return Err(EdgeError::ComputeNodeRpc {
                rpc_code: -32012,
                error_code: "INJECTION_BLOCKED",
                message: format!("run.dispatch parameter '{forbidden}' is forbidden"),
            });
        }
    }

    let mut params =
        WsRunDispatchParams::deserialize(raw).map_err(|e| EdgeError::ComputeNodeRpc {
            rpc_code: -32602,
            error_code: "INVALID_PARAMS",
            message: format!("invalid run.dispatch params: {e}"),
        })?;
    params.run_id = params.run_id.trim().to_string();
    if params.run_id.is_empty()
        || params.run_id.len() > 128
        || !params
            .run_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(EdgeError::ComputeNodeRpc {
            rpc_code: -32602,
            error_code: "INVALID_PARAMS",
            message: "run.dispatch requires a valid run_id".to_string(),
        });
    }
    if get_cli_agent_spec(&params.engine).is_none() {
        return Err(EdgeError::ComputeNodeRpc {
            rpc_code: -32011,
            error_code: "INVALID_ENGINE",
            message: format!("engine '{}' is not allowlisted", params.engine),
        });
    }
    if params.args.len() > 64 {
        return Err(EdgeError::ComputeNodeRpc {
            rpc_code: -32012,
            error_code: "INJECTION_BLOCKED",
            message: "run.dispatch args exceed maximum argument count".to_string(),
        });
    }
    sanitize_extra_args(&params.args).map_err(|e| EdgeError::ComputeNodeRpc {
        rpc_code: -32012,
        error_code: "INJECTION_BLOCKED",
        message: e.to_string(),
    })?;
    if let Some(ref env_map) = params.env {
        for (k, v) in env_map {
            let up = k.to_ascii_uppercase();
            if is_forbidden_env_key(k)
                || FORBIDDEN_DISPATCH_ENV_KEYS.contains(&up.as_str())
                || v.len() > 4096
                || v.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(EdgeError::ComputeNodeRpc {
                    rpc_code: -32012,
                    error_code: "INJECTION_BLOCKED",
                    message: format!("run.dispatch env key '{k}' is strictly forbidden"),
                });
            }
        }
    }

    let raw_cwd = if params.cwd.trim().is_empty() {
        allowed_roots
            .first()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default()
    } else {
        params.cwd.trim().to_string()
    };
    let canonical_cwd =
        validate_path_in_allowed_roots(&raw_cwd, allowed_roots, true).map_err(|e| {
            EdgeError::ComputeNodeRpc {
                rpc_code: -32014,
                error_code: "INVALID_CWD",
                message: e.to_string(),
            }
        })?;
    params.cwd = canonical_cwd.to_string_lossy().to_string();
    Ok(params)
}

/// Validates `local_llm.proxy` params against allowlisted loopback engines and inference paths.
pub fn validate_local_llm_proxy_params(
    raw: &serde_json::Value,
    caps: LocalCapabilities,
) -> EdgeResult<(LocalLlmProxyRequest, String)> {
    if !caps.local_model_bridge {
        return Err(EdgeError::ComputeNodeRpc {
            rpc_code: -32010,
            error_code: "TOOL_GROUP_DISABLED",
            message: "local_llm.proxy rejected: localCapabilities.localModelBridge is disabled"
                .to_string(),
        });
    }
    let obj = raw.as_object().ok_or_else(|| EdgeError::ComputeNodeRpc {
        rpc_code: -32602,
        error_code: "INVALID_PARAMS",
        message: "local_llm.proxy params must be an object".to_string(),
    })?;
    if obj.contains_key("url") || obj.contains_key("base_url") || obj.contains_key("endpoint_url") {
        return Err(EdgeError::ComputeNodeRpc {
            rpc_code: -32012,
            error_code: "SSRF_BLOCKED",
            message: "arbitrary URLs are forbidden on local_llm.proxy".to_string(),
        });
    }

    let mut req =
        LocalLlmProxyRequest::deserialize(raw).map_err(|e| EdgeError::ComputeNodeRpc {
            rpc_code: -32602,
            error_code: "INVALID_PARAMS",
            message: format!("invalid local_llm.proxy params: {e}"),
        })?;
    req.method = req.method.to_ascii_uppercase();
    if req.method != "GET" && req.method != "POST" {
        return Err(EdgeError::ComputeNodeRpc {
            rpc_code: -32602,
            error_code: "INVALID_PARAMS",
            message: "local_llm.proxy method must be GET or POST".to_string(),
        });
    }
    let spec = get_local_model_server_spec(req.engine.trim()).ok_or_else(|| {
        EdgeError::ComputeNodeRpc {
            rpc_code: -32011,
            error_code: "INVALID_ENGINE",
            message: format!("unknown local model engine '{}'", req.engine),
        }
    })?;
    let path_allowed = if spec.engine == LOCAL_ASR_ENGINE_ID {
        ALLOWED_LOCAL_ASR_PROXY_PATHS.contains(&req.path.trim())
    } else {
        ALLOWED_LOCAL_LLM_PROXY_PATHS.contains(&req.path.trim())
    };
    if !path_allowed {
        return Err(EdgeError::ComputeNodeRpc {
            rpc_code: -32012,
            error_code: "SSRF_BLOCKED",
            message: format!("path '{}' is not in allowlisted inference paths", req.path),
        });
    }
    let base_url = resolve_local_model_base_url(spec);
    let target = format!("{base_url}{}", req.path.trim());
    let validated = assert_loopback_url(&target).map_err(|e| EdgeError::ComputeNodeRpc {
        rpc_code: -32012,
        error_code: "SSRF_BLOCKED",
        message: e.to_string(),
    })?;
    Ok((req, validated.to_string()))
}

/// Validates `local_asr.transcribe` params: enforces `local_model_bridge` gating, allowlisted
/// loopback `ext-local-asr` engine, rejects inline raw/base64 audio payloads (enforcing
/// `audio_ticket_url` or `attachment_ref` so audio never hits `MAX_WS_FRAME_BYTES = 4 MiB`),
/// and validates same-origin `/api/v1/ext/vfs-stream/` scoped-ticket URLs against SSRF.
pub fn validate_local_asr_transcribe_params(
    raw: &serde_json::Value,
    caps: LocalCapabilities,
    expected_server_origin: Option<&str>,
) -> EdgeResult<(LocalAsrTranscribeRequest, String)> {
    if !caps.local_model_bridge {
        return Err(EdgeError::ComputeNodeRpc {
            rpc_code: -32010,
            error_code: "TOOL_GROUP_DISABLED",
            message:
                "local_asr.transcribe rejected: localCapabilities.localModelBridge is disabled"
                    .to_string(),
        });
    }
    let obj = raw.as_object().ok_or_else(|| EdgeError::ComputeNodeRpc {
        rpc_code: -32602,
        error_code: "INVALID_PARAMS",
        message: "local_asr.transcribe params must be an object".to_string(),
    })?;
    for forbidden_url_key in ["url", "base_url", "endpoint_url"] {
        if obj.contains_key(forbidden_url_key) {
            return Err(EdgeError::ComputeNodeRpc {
                rpc_code: -32012,
                error_code: "SSRF_BLOCKED",
                message: "arbitrary URLs are forbidden on local_asr.transcribe".to_string(),
            });
        }
    }
    for forbidden_inline in ["audio_base64", "audio_bytes", "pcm_base64", "audio_data"] {
        if obj.get(forbidden_inline).is_some_and(|v| !v.is_null()) {
            return Err(EdgeError::ComputeNodeRpc {
                rpc_code: -32012,
                error_code: "INLINE_AUDIO_FORBIDDEN",
                message: format!(
                    "inline audio field '{forbidden_inline}' is forbidden over Reverse WS; pass audio_ticket_url or attachment_ref"
                ),
            });
        }
    }

    let req =
        LocalAsrTranscribeRequest::deserialize(raw).map_err(|e| EdgeError::ComputeNodeRpc {
            rpc_code: -32602,
            error_code: "INVALID_PARAMS",
            message: format!("invalid local_asr.transcribe params: {e}"),
        })?;

    if req.engine.trim() != LOCAL_ASR_ENGINE_ID {
        return Err(EdgeError::ComputeNodeRpc {
            rpc_code: -32011,
            error_code: "INVALID_ENGINE",
            message: format!("ASR engine '{}' is not allowlisted", req.engine),
        });
    }
    let action_path = ALLOWED_LOCAL_ASR_ACTIONS
        .iter()
        .find(|(name, _)| *name == req.action.trim())
        .map(|(_, path)| *path)
        .ok_or_else(|| EdgeError::ComputeNodeRpc {
            rpc_code: -32602,
            error_code: "INVALID_PARAMS",
            message: format!("unsupported local_asr action '{}'", req.action),
        })?;
    if !matches!(req.channel_layout.trim(), "mono" | "dual_track_lr") {
        return Err(EdgeError::ComputeNodeRpc {
            rpc_code: -32602,
            error_code: "INVALID_PARAMS",
            message: format!(
                "invalid channel_layout '{}' (expected 'mono' or 'dual_track_lr')",
                req.channel_layout
            ),
        });
    }
    if req.hotwords.len() > 64 {
        return Err(EdgeError::ComputeNodeRpc {
            rpc_code: -32602,
            error_code: "INVALID_PARAMS",
            message: "hotwords list exceeds maximum of 64 entries".to_string(),
        });
    }

    if let Some(ref ticket_url) = req.audio_ticket_url {
        let parsed = Url::parse(ticket_url.trim()).map_err(|e| EdgeError::ComputeNodeRpc {
            rpc_code: -32602,
            error_code: "INVALID_PARAMS",
            message: format!("invalid audio_ticket_url: {e}"),
        })?;
        if !matches!(parsed.scheme(), "http" | "https")
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(EdgeError::ComputeNodeRpc {
                rpc_code: -32012,
                error_code: "SSRF_BLOCKED",
                message:
                    "audio_ticket_url must be a clean http(s) URL without embedded credentials"
                        .to_string(),
            });
        }
        if !parsed.path().starts_with("/api/v1/ext/vfs-stream/") {
            return Err(EdgeError::ComputeNodeRpc {
                rpc_code: -32012,
                error_code: "SSRF_BLOCKED",
                message: "audio_ticket_url path must start with /api/v1/ext/vfs-stream/"
                    .to_string(),
            });
        }
        if let Some(server_origin) = expected_server_origin
            && let Ok(expected_parsed) = Url::parse(server_origin.trim())
            && parsed.origin() != expected_parsed.origin()
        {
            return Err(EdgeError::ComputeNodeRpc {
                rpc_code: -32012,
                error_code: "SSRF_BLOCKED",
                message: "audio_ticket_url origin must match the bound FDBase control plane"
                    .to_string(),
            });
        }
    }

    if let Some(ref att) = req.attachment_ref {
        let uri = att.uri.trim();
        if uri.is_empty()
            || uri.len() > 512
            || uri.contains("..")
            || uri.bytes().any(|b| b < 0x20 || b == 0x7f)
            || !(uri.starts_with("fdb://") || uri.starts_with("ticket://"))
        {
            return Err(EdgeError::ComputeNodeRpc {
                rpc_code: -32602,
                error_code: "INVALID_PARAMS",
                message: "attachment_ref.uri must be a valid fdb:// or ticket:// reference"
                    .to_string(),
            });
        }
    }

    let requires_audio_ref = matches!(req.action.trim(), "transcribe" | "extract_voiceprint");
    if requires_audio_ref && req.audio_ticket_url.is_none() && req.attachment_ref.is_none() {
        return Err(EdgeError::ComputeNodeRpc {
            rpc_code: -32602,
            error_code: "INVALID_PARAMS",
            message: "local_asr.transcribe requires audio_ticket_url or attachment_ref".to_string(),
        });
    }

    let spec = get_local_model_server_spec(LOCAL_ASR_ENGINE_ID).ok_or_else(|| {
        EdgeError::ComputeNodeRpc {
            rpc_code: -32011,
            error_code: "INVALID_ENGINE",
            message: "ext-local-asr server spec not registered".to_string(),
        }
    })?;
    let base_url = resolve_local_model_base_url(spec);
    let target = format!("{base_url}{action_path}");
    let validated = assert_loopback_url(&target).map_err(|e| EdgeError::ComputeNodeRpc {
        rpc_code: -32012,
        error_code: "SSRF_BLOCKED",
        message: e.to_string(),
    })?;
    Ok((req, validated.to_string()))
}

pub fn is_terminal_offboard_close_code(code: u16) -> bool {
    matches!(
        code,
        WS_CLOSE_CODE_AUTH_REVOKED | WS_CLOSE_CODE_USER_DISABLED | WS_CLOSE_CODE_TLS_PIN_MISMATCH
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComputeNodeConfig {
    pub server_url: String,
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub runtime_driver: String,
    pub max_slots: usize,
    pub lease_ttl_sec: u64,
    pub heartbeat_interval_ms: u64,
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub allow_insecure_remote_ws: bool,
    pub pinned_cert_spki_sha256: Option<String>,
}

impl ComputeNodeConfig {
    pub fn default_for_server(server_url: impl Into<String>, kind: &str) -> Self {
        let hw = collect_host_hardware_info();
        let prefix = if kind == "desktop_local" || kind == "electron_local" {
            "desktop"
        } else {
            "node"
        };
        let slug = normalize_node_slug(&format!("{prefix}-{}", hw.hostname), prefix);
        Self {
            server_url: server_url.into(),
            slug,
            name: format!("FDBase Edge ({})", hw.hostname),
            kind: kind.to_string(),
            runtime_driver: "process".to_string(),
            max_slots: hw.cpu_count.clamp(2, 8),
            lease_ttl_sec: 30,
            heartbeat_interval_ms: 10_000,
            initial_backoff_ms: 1_000,
            max_backoff_ms: 30_000,
            allow_insecure_remote_ws: false,
            pinned_cert_spki_sha256: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComputeNodeStatusSnapshot {
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub server_url: String,
    pub ws_state: String,
    pub heartbeat_count: u64,
    pub consecutive_failures: u64,
    pub max_slots: usize,
    pub active_slots: usize,
    pub local_capabilities: LocalCapabilities,
    pub allowed_roots_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_heartbeat_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub hardware: HostHardwareInfo,
}

/// Callback invoked when the Reverse WS client receives a `run.dispatch` frame.
pub type RunDispatchHandler = Arc<
    dyn Fn(
            WsRunDispatchParams,
            mpsc::Sender<WsRunEventParams>,
            CancellationToken,
        ) -> tokio::task::JoinHandle<()>
        + Send
        + Sync,
>;

/// Callback invoked on terminal offboarding (4401/4403/4495) to wipe local credentials & kill runs.
pub type OffboardHandler = Arc<dyn Fn(u16, String) + Send + Sync>;

/// Unified Compute Node client managing both HTTP Heartbeat lease renewals and the
/// Reverse WebSocket JSON-RPC 2.0 tunnel with a 3-second Offboarding Kill Switch.
pub struct ComputeNodeClient {
    config: ComputeNodeConfig,
    node_token: RwLock<Zeroizing<String>>,
    http_client: reqwest::Client,
    loopback_client: reqwest::Client,
    local_capabilities: RwLock<LocalCapabilities>,
    allowed_roots: RwLock<Vec<PathBuf>>,
    last_discovery: RwLock<Option<LocalIntelligenceDiscoveryResult>>,
    active_runs: Mutex<HashMap<String, CancellationToken>>,
    pending_outbound: Mutex<HashMap<String, oneshot::Sender<NodeRpcFrame>>>,
    ws_outbound_tx: RwLock<Option<mpsc::Sender<NodeRpcFrame>>>,
    ws_state: RwLock<String>,
    last_heartbeat_at: RwLock<Option<String>>,
    last_error: RwLock<Option<String>>,
    heartbeat_count: AtomicU64,
    consecutive_failures: AtomicU64,
    req_seq: AtomicU64,
    dispatch_handler: RwLock<Option<RunDispatchHandler>>,
    offboard_handler: RwLock<Option<OffboardHandler>>,
}

impl ComputeNodeClient {
    pub fn new(config: ComputeNodeConfig, node_token: String) -> EdgeResult<Arc<Self>> {
        let http_client = build_http_client(
            config.pinned_cert_spki_sha256.as_deref(),
            Duration::from_secs(10),
            false,
        )?;
        let loopback_client = build_http_client(None, Duration::from_secs(30), true)?;
        Ok(Arc::new(Self {
            config,
            node_token: RwLock::new(Zeroizing::new(node_token)),
            http_client,
            loopback_client,
            local_capabilities: RwLock::new(LocalCapabilities::default()),
            allowed_roots: RwLock::new(Vec::new()),
            last_discovery: RwLock::new(None),
            active_runs: Mutex::new(HashMap::new()),
            pending_outbound: Mutex::new(HashMap::new()),
            ws_outbound_tx: RwLock::new(None),
            ws_state: RwLock::new("disconnected".to_string()),
            last_heartbeat_at: RwLock::new(None),
            last_error: RwLock::new(None),
            heartbeat_count: AtomicU64::new(0),
            consecutive_failures: AtomicU64::new(0),
            req_seq: AtomicU64::new(0),
            dispatch_handler: RwLock::new(None),
            offboard_handler: RwLock::new(None),
        }))
    }

    pub async fn set_local_capabilities(&self, caps: LocalCapabilities) {
        *self.local_capabilities.write().await = caps;
        let _ = self.send_register_capabilities().await;
    }

    pub async fn set_allowed_roots(&self, roots: Vec<PathBuf>) {
        *self.allowed_roots.write().await = roots;
        let _ = self.send_register_capabilities().await;
    }

    pub async fn set_discovery_snapshot(&self, discovery: LocalIntelligenceDiscoveryResult) {
        *self.last_discovery.write().await = Some(discovery);
        let _ = self.send_register_capabilities().await;
    }

    /// Re-sends `node.register_capabilities` over the active Reverse WS tunnel if connected.
    pub async fn send_register_capabilities(&self) -> EdgeResult<()> {
        let tx = self.ws_outbound_tx.read().await.clone();
        let Some(tx) = tx else {
            return Ok(());
        };
        let cap_payload = self.build_register_capabilities_payload().await;
        let cap_val = serde_json::to_value(cap_payload)?;
        let cap_id = format!("cap-{}", self.req_seq.fetch_add(1, Ordering::Relaxed) + 1);
        tx.send(NodeRpcFrame::request(
            serde_json::Value::String(cap_id),
            METHOD_NODE_REGISTER_CAPABILITIES,
            cap_val,
        ))
        .await
        .map_err(|_| EdgeError::Ipc("Reverse WS outbound channel closed".into()))
    }

    pub async fn set_dispatch_handler(&self, handler: RunDispatchHandler) {
        *self.dispatch_handler.write().await = Some(handler);
    }

    pub async fn set_offboard_handler(&self, handler: OffboardHandler) {
        *self.offboard_handler.write().await = Some(handler);
    }

    /// Attaches the default local CLI harness dispatcher so inbound `run.dispatch` frames execute
    /// via `crate::harness::start_harness_session`, stream `run.event` frames, and honor `run.cancel`.
    pub async fn attach_default_harness_dispatcher(self: &Arc<Self>) {
        let client_ref = Arc::clone(self);
        self.set_dispatch_handler(Arc::new(move |params, ev_tx, cancel_token| {
            let client = Arc::clone(&client_ref);
            tokio::spawn(async move {
                let run_id = params.run_id;
                let dispatch_conv_id = params.conversation_id;
                let dispatch_space_id = params.space_id;
                let roots = client.allowed_roots.read().await.clone();
                let req = LocalHarnessRunRequest {
                    run_id: run_id.clone(),
                    server_id: None,
                    conversation_id: dispatch_conv_id.clone(),
                    lease_epoch: None,
                    external_message_id: None,
                    engine: params.engine,
                    prompt: params.prompt.unwrap_or_default(),
                    cwd: params.cwd,
                    model: None,
                    external_session_id: None,
                    args: params.args,
                    env: params.env.unwrap_or_default(),
                    mcp_servers: Vec::new(),
                    billing_mode: None,
                    allow_personal_cli_opt_in: false,
                    timeout_ms: params.timeout_ms,
                };
                let (h_tx, mut h_rx) = mpsc::channel(128);
                let session = match start_harness_session(req, &roots, h_tx).await {
                    Ok(s) => Arc::new(s),
                    Err(err) => {
                        let _ = ev_tx
                            .send(WsRunEventParams {
                                run_id: run_id.clone(),
                                conversation_id: dispatch_conv_id.clone(),
                                seq: 1,
                                kind: "error".to_string(),
                                payload: serde_json::json!({ "error": err.to_string() }),
                                timestamp: Utc::now().to_rfc3339(),
                            })
                            .await;
                        client.active_runs.lock().await.remove(&run_id);
                        return;
                    }
                };

                let mut seq: i64 = 0;
                let mut terminal_sent = false;
                let run_timeout = params
                    .timeout_ms
                    .map(|ms| Duration::from_millis(ms.max(50).saturating_add(500)));
                let timeout_sleep = tokio::time::sleep(
                    run_timeout.unwrap_or_else(|| Duration::from_secs(86_400 * 365)),
                );
                tokio::pin!(timeout_sleep);
                let has_timeout = run_timeout.is_some();

                loop {
                    tokio::select! {
                        _ = cancel_token.cancelled() => {
                            session.cancel("cancelled").await;
                            if !terminal_sent {
                                seq += 1;
                                let _ = ev_tx.send(WsRunEventParams {
                                    run_id: run_id.clone(),
                                    conversation_id: dispatch_conv_id.clone(),
                                    seq,
                                    kind: "error".to_string(),
                                    payload: serde_json::json!({ "error": "run cancelled", "cancelled": true }),
                                    timestamp: Utc::now().to_rfc3339(),
                                }).await;
                                terminal_sent = true;
                            }
                            break;
                        }
                        _ = &mut timeout_sleep, if has_timeout => {
                            session.cancel("timeout").await;
                            if !terminal_sent {
                                seq += 1;
                                let _ = ev_tx.send(WsRunEventParams {
                                    run_id: run_id.clone(),
                                    conversation_id: dispatch_conv_id.clone(),
                                    seq,
                                    kind: "error".to_string(),
                                    payload: serde_json::json!({ "code": "TIMEOUT", "error": "run timed out" }),
                                    timestamp: Utc::now().to_rfc3339(),
                                }).await;
                                terminal_sent = true;
                            }
                            break;
                        }
                        maybe_ev = h_rx.recv() => {
                            let Some(ev) = maybe_ev else { break };
                            seq += 1;
                            let (kind, payload, is_term) = match ev.payload {
                                LocalHarnessEventPayload::TextDelta { text, .. } => (
                                    "text_delta",
                                    serde_json::json!({ "delta": text, "text": text }),
                                    false,
                                ),
                                LocalHarnessEventPayload::ThinkingDelta { text, .. } => (
                                    "thinking_delta",
                                    serde_json::json!({ "delta": text, "text": text }),
                                    false,
                                ),
                                LocalHarnessEventPayload::ToolCall { tool_call_id, tool_name, input, .. } => (
                                    "tool_start",
                                    serde_json::json!({ "tool_call_id": tool_call_id, "tool_name": tool_name, "input": input }),
                                    false,
                                ),
                                LocalHarnessEventPayload::ToolResult { tool_call_id, tool_name, output, is_error } => (
                                    "tool_end",
                                    serde_json::json!({ "tool_call_id": tool_call_id, "tool_name": tool_name, "output": output, "is_error": is_error }),
                                    false,
                                ),
                                LocalHarnessEventPayload::Done { content, external_session_id, stop_reason, .. } => (
                                    "done",
                                    serde_json::json!({
                                        "content_md": content.unwrap_or_default(),
                                        "external_session_id": external_session_id,
                                        "stop_reason": stop_reason,
                                    }),
                                    true,
                                ),
                                LocalHarnessEventPayload::Error { code, message, .. } => (
                                    "error",
                                    serde_json::json!({ "code": code, "error": message }),
                                    true,
                                ),
                                LocalHarnessEventPayload::Artifact { name, mime_type, path, content } => (
                                    "artifact",
                                    serde_json::json!({ "name": name, "mime_type": mime_type, "path": path, "content": content }),
                                    false,
                                ),
                                LocalHarnessEventPayload::PermissionRequest {
                                    request_id,
                                    tool_name,
                                    title,
                                    description,
                                    input,
                                    ..
                                } => {
                                    // Bridge HITL permission request back to control plane over Reverse WS
                                    // so the suspended local harness receives allow/deny without deadlocking.
                                    let perm_client = Arc::clone(&client);
                                    let perm_session = Arc::clone(&session);
                                    let perm_cancel = cancel_token.clone();
                                    let perm_run_id = run_id.clone();
                                    let perm_conv_id = ev
                                        .conversation_id
                                        .clone()
                                        .or_else(|| dispatch_conv_id.clone());
                                    let perm_space_id = dispatch_space_id.clone();
                                    let perm_req_id = request_id.clone();
                                    let perm_tool = tool_name.clone();
                                    let perm_summary = description
                                        .clone()
                                        .or_else(|| title.clone())
                                        .unwrap_or_else(|| format!("Approve tool '{tool_name}'"));
                                    let perm_payload = input.clone();
                                    tokio::spawn(async move {
                                        let decision = tokio::select! {
                                            _ = perm_cancel.cancelled() => PermissionDecision {
                                                request_id: perm_req_id,
                                                behavior: "deny".to_string(),
                                                option_id: None,
                                                scope: None,
                                                reason: Some("run cancelled".to_string()),
                                                updated_input: None,
                                            },
                                            res = perm_client.send_permission_request(
                                                WsPermissionRequestParams {
                                                    run_id: perm_run_id,
                                                    request_id: perm_req_id.clone(),
                                                    conversation_id: perm_conv_id,
                                                    space_id: perm_space_id,
                                                    tool_name: Some(perm_tool),
                                                    summary: perm_summary,
                                                    payload: perm_payload,
                                                },
                                                Duration::from_secs(300),
                                            ) => match res {
                                                Ok(resp) if resp.approved => PermissionDecision {
                                                    request_id: perm_req_id,
                                                    behavior: "allow".to_string(),
                                                    option_id: None,
                                                    scope: Some("once".to_string()),
                                                    reason: resp.note,
                                                    updated_input: None,
                                                },
                                                Ok(resp) => PermissionDecision {
                                                    request_id: perm_req_id,
                                                    behavior: "deny".to_string(),
                                                    option_id: None,
                                                    scope: None,
                                                    reason: resp.note.or_else(|| Some("denied by control plane".to_string())),
                                                    updated_input: None,
                                                },
                                                Err(err) => PermissionDecision {
                                                    request_id: perm_req_id,
                                                    behavior: "deny".to_string(),
                                                    option_id: None,
                                                    scope: None,
                                                    reason: Some(err.to_string()),
                                                    updated_input: None,
                                                },
                                            }
                                        };
                                        perm_session.respond_permission(decision).await;
                                    });
                                    (
                                        "permission_request",
                                        serde_json::json!({
                                            "request_id": request_id,
                                            "tool_name": tool_name,
                                            "title": title,
                                            "description": description,
                                        }),
                                        false,
                                    )
                                }
                            };
                            let _ = ev_tx
                                .send(WsRunEventParams {
                                    run_id: run_id.clone(),
                                    conversation_id: ev
                                        .conversation_id
                                        .or_else(|| dispatch_conv_id.clone()),
                                    seq,
                                    kind: kind.to_string(),
                                    payload,
                                    timestamp: ev.timestamp,
                                })
                                .await;
                            if is_term {
                                terminal_sent = true;
                                break;
                            }
                        }
                    }
                }
                session.wait_for_exit().await;
                if !terminal_sent {
                    seq += 1;
                    let _ = ev_tx
                        .send(WsRunEventParams {
                            run_id: run_id.clone(),
                            conversation_id: dispatch_conv_id,
                            seq,
                            kind: "done".to_string(),
                            payload: serde_json::json!({}),
                            timestamp: Utc::now().to_rfc3339(),
                        })
                        .await;
                }
                client.active_runs.lock().await.remove(&run_id);
            })
        }))
        .await;
    }

    pub async fn status_snapshot(&self) -> ComputeNodeStatusSnapshot {
        let active_slots = self.active_runs.lock().await.len();
        ComputeNodeStatusSnapshot {
            slug: self.config.slug.clone(),
            name: self.config.name.clone(),
            kind: self.config.kind.clone(),
            server_url: self.config.server_url.clone(),
            ws_state: self.ws_state.read().await.clone(),
            heartbeat_count: self.heartbeat_count.load(Ordering::Relaxed),
            consecutive_failures: self.consecutive_failures.load(Ordering::Relaxed),
            max_slots: self.config.max_slots,
            active_slots,
            local_capabilities: *self.local_capabilities.read().await,
            allowed_roots_count: self.allowed_roots.read().await.len(),
            last_heartbeat_at: self.last_heartbeat_at.read().await.clone(),
            last_error: self.last_error.read().await.clone(),
            hardware: collect_host_hardware_info(),
        }
    }

    pub async fn build_heartbeat_payload(&self, status: &str) -> ComputeNodeHeartbeatPayload {
        let hw = collect_host_hardware_info();
        let caps = *self.local_capabilities.read().await;
        let active_slots = if status == "offline" {
            0
        } else {
            self.active_runs
                .lock()
                .await
                .len()
                .min(self.config.max_slots)
        };
        let allowed_roots_count = self.allowed_roots.read().await.len();

        let mut labels = serde_json::Map::new();
        labels.insert("hostname".into(), hw.hostname.into());
        labels.insert("platform".into(), hw.platform.into());
        labels.insert("arch".into(), hw.arch.into());
        labels.insert("cpus".into(), (hw.cpu_count as u64).into());
        labels.insert("total_mem_bytes".into(), hw.total_mem_bytes.into());
        labels.insert("total_mem_mb".into(), hw.total_mem_mb.into());
        labels.insert("runtime_version".into(), hw.runtime_version.into());
        labels.insert("client".into(), "fdbase-edge-rust".into());
        labels.insert(
            "allowed_roots_count".into(),
            (allowed_roots_count as u64).into(),
        );

        let mut cap_map = build_capabilities_map(caps);

        let (installed_agents, local_models, local_asr_ready) =
            if caps.local_cli_agents || caps.local_model_bridge {
                let discovery = self.last_discovery.read().await;
                let agents = if caps.local_cli_agents {
                    discovery.as_ref().map(|d| {
                        d.installed_agents
                            .iter()
                            .map(HeartbeatInstalledAgent::from)
                            .collect()
                    })
                } else {
                    None
                };
                let models = if caps.local_model_bridge {
                    discovery.as_ref().map(|d| {
                        d.local_models
                            .iter()
                            .filter(|m| m.status == "online")
                            .map(HeartbeatLocalModel::from)
                            .collect()
                    })
                } else {
                    None
                };
                let asr_ready = caps.local_model_bridge
                    && discovery.as_ref().is_some_and(discovery_has_local_asr);
                (agents, models, asr_ready)
            } else {
                (None, None, false)
            };
        if local_asr_ready {
            append_local_asr_capabilities(&mut cap_map);
        }

        ComputeNodeHeartbeatPayload {
            slug: self.config.slug.clone(),
            name: self.config.name.clone(),
            kind: self.config.kind.clone(),
            runtime_driver: self.config.runtime_driver.clone(),
            labels,
            capabilities: cap_map,
            max_slots: self.config.max_slots,
            active_slots,
            endpoint_url: None,
            status: status.to_string(),
            lease_ttl_sec: self.config.lease_ttl_sec,
            installed_agents,
            local_models,
        }
    }

    pub async fn build_register_capabilities_payload(&self) -> NodeCapabilitiesPayload {
        let caps = *self.local_capabilities.read().await;
        let active_slots = self.active_runs.lock().await.len();
        let allowed_roots_count = self.allowed_roots.read().await.len();

        let (installed_agents, local_models, local_asr_ready) =
            if caps.local_cli_agents || caps.local_model_bridge {
                let discovery = self.last_discovery.read().await;
                let agents = if caps.local_cli_agents {
                    discovery
                        .as_ref()
                        .map(|d| d.installed_agents.clone())
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                let models = if caps.local_model_bridge {
                    discovery
                        .as_ref()
                        .map(|d| {
                            d.local_models
                                .iter()
                                .filter(|m| m.status == "online")
                                .cloned()
                                .collect()
                        })
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                let asr_ready = caps.local_model_bridge
                    && discovery.as_ref().is_some_and(discovery_has_local_asr);
                (agents, models, asr_ready)
            } else {
                (Vec::new(), Vec::new(), false)
            };

        let mut capabilities = build_capabilities_map(caps);
        if local_asr_ready {
            append_local_asr_capabilities(&mut capabilities);
        }

        NodeCapabilitiesPayload {
            slug: self.config.slug.clone(),
            name: self.config.name.clone(),
            kind: self.config.kind.clone(),
            protocol_version: "1.0".to_string(),
            max_slots: self.config.max_slots,
            active_slots,
            local_capabilities: caps,
            capabilities,
            installed_agents,
            local_models,
            allowed_roots_count,
        }
    }

    /// Sends a single HTTP heartbeat (`online` or `offline`) with Scoped Bearer Token.
    pub async fn send_heartbeat(&self, status: &str) -> EdgeResult<serde_json::Value> {
        let payload = self.build_heartbeat_payload(status).await;
        let url = format!(
            "{}{COMPUTE_HEARTBEAT_PATH}",
            self.config.server_url.trim_end_matches('/')
        );
        let token = self.node_token.read().await.clone();
        let mut req = self.http_client.post(&url).json(&payload);
        if !token.is_empty() {
            req = req.bearer_auth(token.as_str());
        }
        let resp = req
            .send()
            .await
            .map_err(|e| EdgeError::Io(std::io::Error::other(e.to_string())))?;
        if !resp.status().is_success() {
            let st = resp.status();
            let raw = read_reqwest_body_bounded(resp, 4096)
                .await
                .unwrap_or_default();
            let text = String::from_utf8_lossy(&raw);
            return Err(EdgeError::Auth(format!(
                "heartbeat HTTP {st}: {}",
                truncate_utf8_bytes(&text, 200)
            )));
        }
        let raw_ok = read_reqwest_body_bounded(resp, 1024 * 1024)
            .await
            .unwrap_or_default();
        let body: serde_json::Value =
            serde_json::from_slice(&raw_ok).unwrap_or_else(|_| serde_json::json!({}));
        self.heartbeat_count.fetch_add(1, Ordering::Relaxed);
        *self.last_heartbeat_at.write().await = Some(Utc::now().to_rfc3339());
        *self.last_error.write().await = None;
        Ok(body)
    }

    /// Runs the periodic HTTP heartbeat lease loop until `shutdown` is cancelled, then sends
    /// a graceful `status: "offline"` lease release.
    pub async fn run_heartbeat_loop(self: Arc<Self>, shutdown: CancellationToken) {
        let mut backoff_ms = self.config.initial_backoff_ms.max(100);
        loop {
            if shutdown.is_cancelled() {
                break;
            }
            if self.node_token.read().await.is_empty() {
                break;
            }
            match self.send_heartbeat("online").await {
                Ok(_) => {
                    self.consecutive_failures.store(0, Ordering::Relaxed);
                    backoff_ms = self.config.initial_backoff_ms.max(100);
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(self.config.heartbeat_interval_ms)) => {}
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    self.consecutive_failures.fetch_add(1, Ordering::Relaxed);
                    *self.last_error.write().await = Some(msg.clone());
                    if matches!(err, EdgeError::Auth(_))
                        && (msg.contains("HTTP 401") || msg.contains("HTTP 403"))
                    {
                        let code = if msg.contains("HTTP 403") {
                            WS_CLOSE_CODE_USER_DISABLED
                        } else {
                            WS_CLOSE_CODE_AUTH_REVOKED
                        };
                        self.trigger_offboarding_kill_switch(code, &msg).await;
                        break;
                    }
                    warn!(%err, backoff_ms, "compute node heartbeat failed; backing off");
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                    }
                    backoff_ms = (backoff_ms * 2).min(self.config.max_backoff_ms);
                }
            }
        }
        // Best-effort offline release within 2s (skip if token was wiped by offboarding)
        if !self.node_token.read().await.is_empty() {
            let _ =
                tokio::time::timeout(Duration::from_secs(2), self.send_heartbeat("offline")).await;
        }
    }

    /// Sends a `run.event` notification over the active Reverse WS tunnel.
    pub async fn send_run_event(&self, event: WsRunEventParams) -> EdgeResult<()> {
        let frame = NodeRpcFrame::notification(METHOD_RUN_EVENT, serde_json::to_value(event)?);
        self.enqueue_outbound(frame).await
    }

    /// Sends a `run.permission_request` over the Reverse WS tunnel and awaits the control plane's
    /// correlated approval/denial response.
    pub async fn send_permission_request(
        &self,
        params: WsPermissionRequestParams,
        timeout: Duration,
    ) -> EdgeResult<WsPermissionResponse> {
        let id_str = format!("req-{}", self.req_seq.fetch_add(1, Ordering::Relaxed) + 1);
        let (tx, rx) = oneshot::channel();
        self.pending_outbound
            .lock()
            .await
            .insert(id_str.clone(), tx);

        let frame = NodeRpcFrame::request(
            serde_json::Value::String(id_str.clone()),
            METHOD_RUN_PERMISSION_REQUEST,
            serde_json::to_value(params)?,
        );
        if let Err(err) = self.enqueue_outbound(frame).await {
            self.pending_outbound.lock().await.remove(&id_str);
            return Err(err);
        }

        let resp = match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(frame)) => frame,
            Ok(Err(_)) => {
                self.pending_outbound.lock().await.remove(&id_str);
                return Err(EdgeError::Ipc(
                    "Reverse WS closed before permission response".into(),
                ));
            }
            Err(_) => {
                self.pending_outbound.lock().await.remove(&id_str);
                return Err(EdgeError::Timeout(
                    "run.permission_request timed out waiting for control plane".into(),
                ));
            }
        };

        if let Some(err) = resp.error {
            return Err(EdgeError::ComputeNodeRpc {
                rpc_code: err.code,
                error_code: "REMOTE_ERROR",
                message: err.message,
            });
        }
        let val = resp
            .result
            .unwrap_or_else(|| serde_json::json!({ "approved": false }));
        Ok(serde_json::from_value(val)?)
    }

    /// 3-second Offboarding Kill Switch: cancels all active dispatched runs, wipes in-memory
    /// token, invokes registered offboard handler, and tears down WS cleanly within 3s.
    pub async fn trigger_offboarding_kill_switch(&self, code: u16, reason: &str) -> usize {
        warn!(code, reason, "executing 3s Offboarding Kill Switch");
        tokio::time::timeout(OFFBOARDING_KILL_SWITCH_TIMEOUT, async {
            let mut runs = self.active_runs.lock().await;
            let count = runs.len();
            for (_, tok) in runs.drain() {
                tok.cancel();
            }
            drop(runs);

            // Wipe in-memory bearer token (dropping old Zeroizing<String> overwrites memory)
            *self.node_token.write().await = Zeroizing::new(String::new());
            // Drop active outbound channel
            *self.ws_outbound_tx.write().await = None;
            *self.ws_state.write().await = "disconnected".to_string();
            *self.last_error.write().await = Some(format!("offboarded ({code}): {reason}"));

            if let Some(handler) = self.offboard_handler.read().await.clone() {
                handler(code, reason.to_string());
            }
            count
        })
        .await
        .unwrap_or(0)
    }

    /// Handles a single raw JSON-RPC 2.0 frame and returns an optional response frame.
    pub async fn handle_raw_frame(&self, raw: &str) -> Option<NodeRpcFrame> {
        let frame = match NodeRpcFrame::parse_bounded(raw) {
            Ok(f) => f,
            Err(EdgeError::ComputeNodeRpc {
                rpc_code,
                error_code,
                message,
            }) => {
                return Some(NodeRpcFrame::error_response(
                    None, rpc_code, error_code, message,
                ));
            }
            Err(e) => {
                return Some(NodeRpcFrame::error_response(
                    None,
                    -32700,
                    "PARSE_ERROR",
                    e.to_string(),
                ));
            }
        };

        // Response to one of our outbound requests
        if frame.method.is_none() {
            self.resolve_outbound_response(frame).await;
            return None;
        }

        self.handle_inbound_request(frame).await
    }

    async fn resolve_outbound_response(&self, frame: NodeRpcFrame) {
        if let Some(ref id_val) = frame.id {
            let key = id_val
                .as_str()
                .map(ToString::to_string)
                .unwrap_or_else(|| id_val.to_string());
            if let Some(tx) = self.pending_outbound.lock().await.remove(&key) {
                let _ = tx.send(frame);
            }
        }
    }

    async fn handle_inbound_request(&self, frame: NodeRpcFrame) -> Option<NodeRpcFrame> {
        let req_id = frame.id;
        let params = frame.params.unwrap_or(serde_json::Value::Null);
        let method = frame.method.as_deref().unwrap_or_default();

        let result: EdgeResult<serde_json::Value> = match method {
            METHOD_RUN_DISPATCH => self.handle_run_dispatch(&params).await,
            METHOD_RUN_CANCEL => self.handle_run_cancel(&params).await,
            METHOD_LOCAL_LLM_PROXY => self.handle_local_llm_proxy(&params).await,
            METHOD_LOCAL_ASR_TRANSCRIBE => self.handle_local_asr_transcribe(&params).await,
            other => Err(EdgeError::ComputeNodeRpc {
                rpc_code: -32601,
                error_code: "METHOD_NOT_FOUND",
                message: format!("inbound WS method '{other}' is not allowlisted"),
            }),
        };

        let id = req_id?;
        match result {
            Ok(val) => Some(NodeRpcFrame::ok_response(id, val)),
            Err(EdgeError::ComputeNodeRpc {
                rpc_code,
                error_code,
                message,
            }) => Some(NodeRpcFrame::error_response(
                Some(id),
                rpc_code,
                error_code,
                message,
            )),
            Err(err) => Some(NodeRpcFrame::error_response(
                Some(id),
                -32000,
                "INTERNAL_ERROR",
                err.to_string(),
            )),
        }
    }

    async fn handle_run_dispatch(
        &self,
        params: &serde_json::Value,
    ) -> EdgeResult<serde_json::Value> {
        let caps = *self.local_capabilities.read().await;
        let roots = self.allowed_roots.read().await.clone();
        let params_owned = params.clone();
        let validated = tokio::task::spawn_blocking(move || {
            validate_run_dispatch_params(&params_owned, caps, &roots)
        })
        .await
        .map_err(|e| EdgeError::ComputeNodeRpc {
            rpc_code: -32000,
            error_code: "INTERNAL_ERROR",
            message: format!("run.dispatch validation task failed: {e}"),
        })??;

        let Some(handler) = self.dispatch_handler.read().await.clone() else {
            return Err(EdgeError::ComputeNodeRpc {
                rpc_code: -32003,
                error_code: "DISPATCHER_UNAVAILABLE",
                message: "run.dispatch rejected: no run dispatch handler registered".to_string(),
            });
        };

        let mut runs = self.active_runs.lock().await;
        if runs.contains_key(&validated.run_id) {
            return Err(EdgeError::ComputeNodeRpc {
                rpc_code: -32016,
                error_code: "DUPLICATE_RUN_ID",
                message: format!("run '{}' is already active", validated.run_id),
            });
        }
        if runs.len() >= self.config.max_slots {
            return Err(EdgeError::ComputeNodeRpc {
                rpc_code: -32017,
                error_code: "SLOTS_EXHAUSTED",
                message: format!("max_slots ({}) exhausted", self.config.max_slots),
            });
        }

        let cancel_token = CancellationToken::new();
        runs.insert(validated.run_id.clone(), cancel_token.clone());
        drop(runs);

        let (ev_tx, mut ev_rx) = mpsc::channel::<WsRunEventParams>(64);
        let outbound_clone = self.ws_outbound_tx.read().await.clone();
        tokio::spawn(async move {
            while let Some(ev) = ev_rx.recv().await {
                if let Some(ref tx) = outbound_clone
                    && let Ok(val) = serde_json::to_value(ev)
                {
                    let _ = tx
                        .send(NodeRpcFrame::notification(METHOD_RUN_EVENT, val))
                        .await;
                }
            }
        });
        let ack_run_id = validated.run_id.clone();
        let ack_engine = validated.engine.clone();
        let _handle = handler(validated, ev_tx, cancel_token);

        Ok(serde_json::json!({
            "run_id": ack_run_id,
            "engine": ack_engine,
            "status": "dispatched",
        }))
    }

    async fn handle_run_cancel(&self, params: &serde_json::Value) -> EdgeResult<serde_json::Value> {
        let parsed =
            WsRunCancelParams::deserialize(params).map_err(|e| EdgeError::ComputeNodeRpc {
                rpc_code: -32602,
                error_code: "INVALID_PARAMS",
                message: format!("invalid run.cancel params: {e}"),
            })?;
        let cancelled = if let Some(tok) = self.active_runs.lock().await.remove(&parsed.run_id) {
            tok.cancel();
            true
        } else {
            false
        };
        Ok(serde_json::json!({
            "run_id": parsed.run_id,
            "cancelled": cancelled,
        }))
    }

    async fn handle_local_llm_proxy(
        &self,
        params: &serde_json::Value,
    ) -> EdgeResult<serde_json::Value> {
        let caps = *self.local_capabilities.read().await;
        let (req, target_url) = validate_local_llm_proxy_params(params, caps)?;
        let timeout = Duration::from_millis(req.timeout_ms.unwrap_or(30_000).clamp(200, 120_000));

        let mut builder = if req.method == "GET" {
            self.loopback_client.get(&target_url)
        } else {
            self.loopback_client.post(&target_url)
        };
        builder = builder
            .timeout(timeout)
            .header("Accept", "application/json");
        if req.method == "POST"
            && let Some(body) = req.body
        {
            builder = builder.json(&body);
        }
        let resp = builder
            .send()
            .await
            .map_err(|e| EdgeError::ComputeNodeRpc {
                rpc_code: -32000,
                error_code: "LOCAL_LLM_ERROR",
                message: format!("local_llm.proxy request failed: {e}"),
            })?;
        if resp.status().is_redirection() {
            return Err(EdgeError::ComputeNodeRpc {
                rpc_code: -32012,
                error_code: "SSRF_BLOCKED",
                message: "HTTP redirect blocked on local_llm.proxy".to_string(),
            });
        }
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .to_string();
        let bytes = read_reqwest_body_bounded(resp, MAX_LOCAL_LLM_PROXY_RESPONSE_BYTES)
            .await
            .map_err(|msg| {
                if msg.contains("ceiling") {
                    EdgeError::ComputeNodeRpc {
                        rpc_code: -32018,
                        error_code: "RESPONSE_TOO_LARGE",
                        message: "local LLM response exceeded 4 MiB ceiling".to_string(),
                    }
                } else {
                    EdgeError::ComputeNodeRpc {
                        rpc_code: -32000,
                        error_code: "LOCAL_LLM_ERROR",
                        message: format!("failed reading local LLM body: {msg}"),
                    }
                }
            })?;
        let body = serde_json::from_slice::<serde_json::Value>(&bytes)
            .unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&bytes).into()));
        Ok(serde_json::to_value(LocalLlmProxyResponse {
            status,
            content_type,
            body,
        })?)
    }

    async fn handle_local_asr_transcribe(
        &self,
        params: &serde_json::Value,
    ) -> EdgeResult<serde_json::Value> {
        let caps = *self.local_capabilities.read().await;
        let (req, target_url) =
            validate_local_asr_transcribe_params(params, caps, Some(&self.config.server_url))?;
        let timeout = Duration::from_millis(req.timeout_ms.unwrap_or(120_000).clamp(500, 600_000));

        let resp = self
            .loopback_client
            .post(&target_url)
            .timeout(timeout)
            .header("Accept", "application/json")
            .json(&req)
            .send()
            .await
            .map_err(|e| EdgeError::ComputeNodeRpc {
                rpc_code: -32000,
                error_code: "LOCAL_ASR_ERROR",
                message: format!("local_asr.transcribe request failed: {e}"),
            })?;
        if resp.status().is_redirection() {
            return Err(EdgeError::ComputeNodeRpc {
                rpc_code: -32012,
                error_code: "SSRF_BLOCKED",
                message: "HTTP redirect blocked on local_asr.transcribe".to_string(),
            });
        }
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .to_string();
        let bytes = read_reqwest_body_bounded(resp, MAX_LOCAL_LLM_PROXY_RESPONSE_BYTES)
            .await
            .map_err(|msg| {
                if msg.contains("ceiling") {
                    EdgeError::ComputeNodeRpc {
                        rpc_code: -32018,
                        error_code: "RESPONSE_TOO_LARGE",
                        message: "local ASR response exceeded 4 MiB ceiling".to_string(),
                    }
                } else {
                    EdgeError::ComputeNodeRpc {
                        rpc_code: -32000,
                        error_code: "LOCAL_ASR_ERROR",
                        message: format!("failed reading local ASR body: {msg}"),
                    }
                }
            })?;
        let body = serde_json::from_slice::<serde_json::Value>(&bytes)
            .unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&bytes).into()));
        Ok(serde_json::to_value(LocalLlmProxyResponse {
            status,
            content_type,
            body,
        })?)
    }

    async fn enqueue_outbound(&self, frame: NodeRpcFrame) -> EdgeResult<()> {
        let tx =
            self.ws_outbound_tx
                .read()
                .await
                .clone()
                .ok_or_else(|| EdgeError::ComputeNodeRpc {
                    rpc_code: -32002,
                    error_code: "WS_NOT_CONNECTED",
                    message: "Reverse WebSocket is not connected".to_string(),
                })?;
        tx.send(frame)
            .await
            .map_err(|_| EdgeError::Ipc("Reverse WS outbound channel closed".into()))
    }

    /// Runs the Reverse WebSocket tunnel loop with exponential backoff + jitter and automatic
    /// 3-second Offboarding Kill Switch on terminal auth/pin revocation.
    pub async fn run_ws_loop(self: Arc<Self>, shutdown: CancellationToken) -> EdgeResult<()> {
        let ws_url = build_compute_node_ws_url(
            &self.config.server_url,
            &self.config.slug,
            self.config.allow_insecure_remote_ws,
        )?;
        let connector = build_ws_connector(self.config.pinned_cert_spki_sha256.as_deref())?;
        let mut attempt: u32 = 0;

        loop {
            if shutdown.is_cancelled() {
                break;
            }
            let token = self.node_token.read().await.clone();
            if token.is_empty() {
                break;
            }

            *self.ws_state.write().await = "connecting".to_string();
            let mut req = ws_url
                .clone()
                .into_client_request()
                .map_err(|e| EdgeError::InvalidConfig(format!("invalid WS request: {e}")))?;
            let auth_header = Zeroizing::new(format!("Bearer {}", token.as_str()));
            req.headers_mut().insert(
                "Authorization",
                auth_header
                    .parse()
                    .map_err(|_| EdgeError::Auth("invalid node token header value".into()))?,
            );
            req.headers_mut().insert(
                "User-Agent",
                axum::http::HeaderValue::from_static(concat!(
                    "FDBase-Edge-ComputeNode/",
                    env!("CARGO_PKG_VERSION")
                )),
            );

            let mut ws_config = WebSocketConfig::default();
            ws_config.max_message_size = Some(MAX_WS_FRAME_BYTES);
            ws_config.max_frame_size = Some(MAX_WS_FRAME_BYTES);

            match connect_async_tls_with_config(
                req,
                Some(ws_config),
                false,
                Some(connector.clone()),
            )
            .await
            {
                Ok((ws_stream, _)) => {
                    attempt = 0;
                    *self.ws_state.write().await = "connected".to_string();
                    *self.last_error.write().await = None;
                    info!(%ws_url, slug = %self.config.slug, "Reverse WS connected");

                    let (mut ws_sink, mut ws_read) = ws_stream.split();
                    let (out_tx, mut out_rx) = mpsc::channel::<NodeRpcFrame>(128);
                    let (flush_tx, mut flush_rx) = mpsc::channel::<()>(16);
                    *self.ws_outbound_tx.write().await = Some(out_tx.clone());

                    // Immediately register capabilities on connect
                    let cap_payload = self.build_register_capabilities_payload().await;
                    if let Ok(cap_val) = serde_json::to_value(cap_payload) {
                        let cap_id =
                            format!("cap-{}", self.req_seq.fetch_add(1, Ordering::Relaxed) + 1);
                        let _ = out_tx
                            .send(NodeRpcFrame::request(
                                serde_json::Value::String(cap_id),
                                METHOD_NODE_REGISTER_CAPABILITIES,
                                cap_val,
                            ))
                            .await;
                    }

                    let conn_cancel = shutdown.child_token();
                    let writer_cancel = conn_cancel.clone();
                    let writer = tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = writer_cancel.cancelled() => break,
                                maybe_flush = flush_rx.recv() => {
                                    if maybe_flush.is_none() {
                                        break;
                                    }
                                    // Flush tungstenite's auto-queued Pong response immediately so
                                    // idle server Ping/Pong liveness succeeds without waiting for app frames.
                                    if ws_sink.flush().await.is_err() {
                                        break;
                                    }
                                }
                                maybe_frame = out_rx.recv() => {
                                    let Some(frame) = maybe_frame else { break };
                                    if let Ok(text) = serde_json::to_string(&frame)
                                        && ws_sink.send(Message::Text(text.into())).await.is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                    });

                    // Bounded concurrent inbound request dispatcher prevents slow RPCs (e.g.
                    // local_llm.proxy up to 120s) from head-of-line blocking Close(4401),
                    // run.cancel, HITL permission responses, or Ping/Pong frames.
                    let inbound_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_INBOUND_WS_REQUESTS));
                    let mut terminal_offboard: Option<(u16, String)> = None;
                    loop {
                        tokio::select! {
                            _ = shutdown.cancelled() => break,
                            msg = ws_read.next() => {
                                match msg {
                                    Some(Ok(Message::Text(txt))) => {
                                        self.dispatch_ws_raw_text(
                                            txt.as_str(),
                                            &out_tx,
                                            &inbound_sem,
                                            &conn_cancel,
                                        )
                                        .await;
                                    }
                                    Some(Ok(Message::Binary(bin))) => {
                                        let txt = String::from_utf8_lossy(&bin);
                                        self.dispatch_ws_raw_text(
                                            &txt,
                                            &out_tx,
                                            &inbound_sem,
                                            &conn_cancel,
                                        )
                                        .await;
                                    }
                                    Some(Ok(Message::Close(frame))) => {
                                        if let Some(cf) = frame {
                                            let code: u16 = cf.code.into();
                                            let reason = cf.reason.to_string();
                                            if is_terminal_offboard_close_code(code) {
                                                terminal_offboard = Some((code, reason));
                                            }
                                        }
                                        break;
                                    }
                                    Some(Ok(Message::Ping(_))) => {
                                        let _ = flush_tx.try_send(());
                                    }
                                    Some(Ok(Message::Pong(_) | Message::Frame(_))) => {}
                                    Some(Err(err)) => {
                                        *self.last_error.write().await = Some(err.to_string());
                                        break;
                                    }
                                    None => break,
                                }
                            }
                        }
                    }

                    conn_cancel.cancel();
                    *self.ws_outbound_tx.write().await = None;
                    self.pending_outbound.lock().await.clear();
                    // Cancel all active runs orphaned by the WS disconnect unless terminal offboard handles it.
                    if terminal_offboard.is_none() {
                        let mut runs = self.active_runs.lock().await;
                        for (_, tok) in runs.drain() {
                            tok.cancel();
                        }
                    }
                    writer.abort();
                    let _ = writer.await;

                    if let Some((code, reason)) = terminal_offboard {
                        self.trigger_offboarding_kill_switch(code, &reason).await;
                        break;
                    }
                }
                Err(err) => {
                    let http_status = match &err {
                        tokio_tungstenite::tungstenite::Error::Http(resp) => {
                            Some(resp.status().as_u16())
                        }
                        _ => None,
                    };
                    let msg = err.to_string();
                    let dbg = format!("{err:?}");
                    *self.last_error.write().await = Some(msg.clone());
                    if msg.contains("TLS SPKI fingerprint mismatch")
                        || dbg.contains("SpkiPinMismatchMarker")
                        || dbg.contains("TLS SPKI fingerprint mismatch")
                    {
                        self.trigger_offboarding_kill_switch(
                            WS_CLOSE_CODE_TLS_PIN_MISMATCH,
                            "tls_pin_mismatch",
                        )
                        .await;
                        break;
                    }
                    if matches!(http_status, Some(401 | 403)) {
                        let code = if http_status == Some(403) {
                            WS_CLOSE_CODE_USER_DISABLED
                        } else {
                            WS_CLOSE_CODE_AUTH_REVOKED
                        };
                        self.trigger_offboarding_kill_switch(code, &msg).await;
                        break;
                    }
                    warn!(%err, %ws_url, "Reverse WS connect failed; scheduling backoff");
                }
            }

            if shutdown.is_cancelled() {
                break;
            }
            attempt = attempt.saturating_add(1);
            *self.ws_state.write().await = "backoff".to_string();
            let delay = compute_backoff_with_jitter(
                self.config.initial_backoff_ms,
                self.config.max_backoff_ms,
                attempt,
            );
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = tokio::time::sleep(delay) => {}
            }
        }

        *self.ws_state.write().await = "disconnected".to_string();
        Ok(())
    }

    async fn dispatch_ws_raw_text(
        self: &Arc<Self>,
        raw: &str,
        out_tx: &mpsc::Sender<NodeRpcFrame>,
        inbound_sem: &Arc<Semaphore>,
        conn_cancel: &CancellationToken,
    ) {
        let frame = match NodeRpcFrame::parse_bounded(raw) {
            Ok(f) => f,
            Err(EdgeError::ComputeNodeRpc {
                rpc_code,
                error_code,
                message,
            }) => {
                let _ = out_tx
                    .send(NodeRpcFrame::error_response(
                        None, rpc_code, error_code, message,
                    ))
                    .await;
                return;
            }
            Err(e) => {
                let _ = out_tx
                    .send(NodeRpcFrame::error_response(
                        None,
                        -32700,
                        "PARSE_ERROR",
                        e.to_string(),
                    ))
                    .await;
                return;
            }
        };

        // Resolve responses to our outbound RPCs inline immediately (never queued behind slow requests).
        if frame.method.is_none() {
            self.resolve_outbound_response(frame).await;
            return;
        }

        // Dispatch inbound requests onto bounded concurrent tasks to avoid head-of-line blocking.
        let Ok(permit) = Arc::clone(inbound_sem).try_acquire_owned() else {
            if let Some(id) = frame.id {
                let _ = out_tx
                    .send(NodeRpcFrame::error_response(
                        Some(id),
                        -32017,
                        "TOO_MANY_REQUESTS",
                        "too many concurrent inbound WS requests",
                    ))
                    .await;
            }
            return;
        };

        let client = Arc::clone(self);
        let reply_tx = out_tx.clone();
        let cancel = conn_cancel.clone();
        tokio::spawn(async move {
            let _permit = permit;
            tokio::select! {
                _ = cancel.cancelled() => {}
                maybe_resp = client.handle_inbound_request(frame) => {
                    if let Some(resp) = maybe_resp {
                        let _ = reply_tx.send(resp).await;
                    }
                }
            }
        });
    }
}

pub fn build_capabilities_map(
    caps: LocalCapabilities,
) -> serde_json::Map<String, serde_json::Value> {
    let mut cap_map = serde_json::Map::with_capacity(4);
    let mut tags = Vec::with_capacity(3);
    if caps.local_files {
        cap_map.insert("local_files".into(), true.into());
        tags.push(serde_json::Value::String("local_files".into()));
    }
    if caps.local_model_bridge {
        cap_map.insert("local_llm".into(), true.into());
        tags.push(serde_json::Value::String("local_llm".into()));
    }
    if caps.local_cli_agents {
        cap_map.insert("local_cli_agents".into(), true.into());
        tags.push(serde_json::Value::String("local_cli_agents".into()));
    }
    cap_map.insert("tags".into(), serde_json::Value::Array(tags));
    cap_map
}

fn discovery_has_local_asr(discovery: &LocalIntelligenceDiscoveryResult) -> bool {
    if discovery.local_asr.as_ref().is_some_and(|a| a.available) {
        return true;
    }
    discovery
        .local_models
        .iter()
        .any(|m| m.engine == LOCAL_ASR_ENGINE_ID && m.status == "online")
}

fn append_local_asr_capabilities(cap_map: &mut serde_json::Map<String, serde_json::Value>) {
    cap_map.insert("local_asr".into(), true.into());
    cap_map.insert(
        "local_asr_methods".into(),
        serde_json::json!([METHOD_LOCAL_ASR_TRANSCRIBE]),
    );
    if let Some(serde_json::Value::Array(tags)) = cap_map.get_mut("tags") {
        for tag in ["local_asr", METHOD_LOCAL_ASR_TRANSCRIBE] {
            let val = serde_json::Value::String(tag.to_string());
            if !tags.contains(&val) {
                tags.push(val);
            }
        }
    }
}

pub fn compute_backoff_with_jitter(initial_ms: u64, max_ms: u64, attempt: u32) -> Duration {
    let exp = attempt.saturating_sub(1).min(10);
    let base = initial_ms
        .saturating_mul(1u64 << exp)
        .min(max_ms.max(initial_ms));
    let jitter_span = (base / 5).max(1);
    let offset = rand::thread_rng().gen_range(0..=jitter_span * 2);
    let adjusted = base.saturating_add(offset).saturating_sub(jitter_span);
    Duration::from_millis(adjusted.max(20))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use tempfile::tempdir;

    #[test]
    fn json_rpc_frame_roundtrip_and_slug_normalization() {
        assert_eq!(
            normalize_node_slug("My MacBook Pro!!", "desktop"),
            "my-macbook-pro"
        );
        assert_eq!(normalize_node_slug("123__bad", "node"), "bad");

        let frame = NodeRpcFrame::request(
            serde_json::json!("srv-1"),
            METHOD_RUN_DISPATCH,
            serde_json::json!({"run_id": "r1", "engine": "pi", "args": [], "cwd": "/tmp"}),
        );
        let wire = serde_json::to_string(&frame).unwrap();
        let parsed = NodeRpcFrame::parse_bounded(&wire).unwrap();
        assert_eq!(parsed, frame);

        // Non-loopback plaintext ws:// is blocked
        assert!(build_compute_node_ws_url("http://example.com", "my-node", false).is_err());
        assert_eq!(
            build_compute_node_ws_url("https://fdbase.example.com", "my-node", false).unwrap(),
            "wss://fdbase.example.com/api/v1/compute-nodes/my-node/ws"
        );
        assert_eq!(
            build_compute_node_ws_url("http://127.0.0.1:8080", "my-node", false).unwrap(),
            "ws://127.0.0.1:8080/api/v1/compute-nodes/my-node/ws"
        );
    }

    #[tokio::test]
    async fn dispatch_validation_and_offboarding_kill_switch() {
        let dir = tempdir().unwrap();
        let cfg = ComputeNodeConfig::default_for_server("http://127.0.0.1:8080", "desktop_local");
        let client = ComputeNodeClient::new(cfg, "fdbnode_test_token".to_string()).unwrap();

        // Fail-closed when localCliAgents is false
        let dispatch_frame = serde_json::to_string(&NodeRpcFrame::request(
            serde_json::json!("req-1"),
            METHOD_RUN_DISPATCH,
            serde_json::json!({
                "run_id": "run-1",
                "engine": "pi",
                "args": [],
                "cwd": dir.path().to_string_lossy()
            }),
        ))
        .unwrap();
        let resp = client.handle_raw_frame(&dispatch_frame).await.unwrap();
        assert_eq!(resp.error.as_ref().unwrap().code, -32010);

        // Enable capability + allowed root -> dispatches cleanly
        client
            .set_local_capabilities(LocalCapabilities {
                local_cli_agents: true,
                local_model_bridge: true,
                local_files: true,
                browser_automation: false,
            })
            .await;
        client
            .set_allowed_roots(vec![dir.path().to_path_buf()])
            .await;

        // Rejects dispatch cleanly when no dispatch handler is registered
        let no_handler_resp = client.handle_raw_frame(&dispatch_frame).await.unwrap();
        assert_eq!(no_handler_resp.error.as_ref().unwrap().code, -32003);

        // Register a mock dispatch handler -> dispatches cleanly
        client
            .set_dispatch_handler(Arc::new(|_params, _ev_tx, cancel_token| {
                tokio::spawn(async move {
                    cancel_token.cancelled().await;
                })
            }))
            .await;

        let ok_resp = client.handle_raw_frame(&dispatch_frame).await.unwrap();
        assert!(ok_resp.error.is_none());
        assert_eq!(ok_resp.result.unwrap()["status"], "dispatched");

        // Trigger 3s Offboarding Kill Switch -> cancels active runs & wipes token & calls hook
        let wiped = Arc::new(AtomicBool::new(false));
        let wiped_clone = wiped.clone();
        client
            .set_offboard_handler(Arc::new(move |code, _| {
                if code == WS_CLOSE_CODE_AUTH_REVOKED {
                    wiped_clone.store(true, Ordering::SeqCst);
                }
            }))
            .await;

        let cancelled = client
            .trigger_offboarding_kill_switch(WS_CLOSE_CODE_AUTH_REVOKED, "token_revoked")
            .await;
        assert_eq!(cancelled, 1);
        assert!(wiped.load(Ordering::SeqCst));
        assert!(client.node_token.read().await.is_empty());
    }

    #[tokio::test]
    async fn heartbeat_payload_is_huma_strict_without_unexpected_fields() {
        let cfg = ComputeNodeConfig::default_for_server("http://127.0.0.1:8080", "desktop_local");
        let client = ComputeNodeClient::new(cfg, "fdbnode_test_token".to_string()).unwrap();
        client
            .set_local_capabilities(LocalCapabilities {
                local_cli_agents: true,
                local_model_bridge: true,
                local_files: false,
                browser_automation: false,
            })
            .await;
        client
            .set_discovery_snapshot(LocalIntelligenceDiscoveryResult {
                discovered_at: "2026-12-23T00:00:00Z".into(),
                installed_agents: vec![DiscoveredCliAgent {
                    id: "pi".into(),
                    display_name: "Pi".into(),
                    binary: "pi".into(),
                    resolved_path: Some("/usr/local/bin/pi".into()),
                    available: true,
                    version: Some("1.0.0".into()),
                    protocol: "pi-rpc".into(),
                    auth_ready: true,
                    capabilities: vec!["streaming".into()],
                }],
                cli_agents: vec![],
                local_models: vec![DiscoveredLocalModelServer {
                    engine: "ollama".into(),
                    base_url: "http://127.0.0.1:11434".into(),
                    probe_url: "http://127.0.0.1:11434/api/tags".into(),
                    protocol: "ollama".into(),
                    status: "online".into(),
                    latency_ms: Some(4),
                    models: vec!["qwen2.5-coder:7b".into()],
                    model_details: Some(vec![]),
                }],
                local_asr: None,
            })
            .await;

        let payload = client.build_heartbeat_payload("online").await;
        let val = serde_json::to_value(&payload).unwrap();
        let ag = &val["installed_agents"][0];
        assert!(
            ag.get("resolved_path").is_none(),
            "Huma rejects resolved_path"
        );
        let lm = &val["local_models"][0];
        assert!(
            lm.get("model_details").is_none(),
            "Huma rejects model_details"
        );
    }

    #[test]
    fn truncate_utf8_bytes_respects_multibyte_char_boundaries() {
        let s = "hello世界!";
        assert_eq!(truncate_utf8_bytes(s, 100), s);
        assert_eq!(truncate_utf8_bytes(s, 5), "hello");
        // '世' occupies bytes 5..8 -> slicing at 6 or 7 must step back to 5 without panicking.
        assert_eq!(truncate_utf8_bytes(s, 6), "hello");
        assert_eq!(truncate_utf8_bytes(s, 7), "hello");
        assert_eq!(truncate_utf8_bytes(s, 8), "hello世");
        assert_eq!(truncate_utf8_bytes(s, 0), "");
    }

    #[test]
    fn validate_run_dispatch_and_proxy_reject_injection_and_ssrf() {
        let dir = tempdir().unwrap();
        let caps = LocalCapabilities {
            local_cli_agents: true,
            local_model_bridge: true,
            local_files: true,
            browser_automation: false,
        };
        // Forbidden shell parameter blocked without cloning params.
        let bad_shell = serde_json::json!({
            "run_id": "r1",
            "engine": "pi",
            "shell": "/bin/sh",
            "cwd": dir.path().to_string_lossy()
        });
        assert!(
            validate_run_dispatch_params(&bad_shell, caps, &[dir.path().to_path_buf()]).is_err()
        );

        // Forbidden env key blocked.
        let bad_env = serde_json::json!({
            "run_id": "r2",
            "engine": "pi",
            "cwd": dir.path().to_string_lossy(),
            "env": { "LD_PRELOAD": "/tmp/evil.so" }
        });
        assert!(validate_run_dispatch_params(&bad_env, caps, &[dir.path().to_path_buf()]).is_err());

        // SSRF URL override & non-allowlisted inference path blocked.
        let bad_url = serde_json::json!({
            "engine": "ollama",
            "method": "POST",
            "path": "/api/tags",
            "url": "http://169.254.169.254/latest/meta-data"
        });
        assert!(validate_local_llm_proxy_params(&bad_url, caps).is_err());

        let bad_path = serde_json::json!({
            "engine": "ollama",
            "method": "GET",
            "path": "/etc/passwd"
        });
        assert!(validate_local_llm_proxy_params(&bad_path, caps).is_err());
    }

    #[tokio::test]
    async fn local_asr_capabilities_declaration_and_scoped_ticket_validation() {
        let caps = LocalCapabilities {
            local_cli_agents: false,
            local_model_bridge: true,
            local_files: false,
            browser_automation: false,
        };

        // 1. Capabilities declare `local_asr` + `local_asr.transcribe` when ext-local-asr is online
        let cfg =
            ComputeNodeConfig::default_for_server("https://fdbase.example.com", "desktop_local");
        let client = ComputeNodeClient::new(cfg, "fdbnode_asr_tok".to_string()).unwrap();
        client.set_local_capabilities(caps).await;
        client
            .set_discovery_snapshot(LocalIntelligenceDiscoveryResult {
                discovered_at: "2026-12-25T00:00:00Z".into(),
                installed_agents: vec![],
                cli_agents: vec![],
                local_models: vec![DiscoveredLocalModelServer {
                    engine: LOCAL_ASR_ENGINE_ID.into(),
                    base_url: "http://127.0.0.1:18095".into(),
                    probe_url: "http://127.0.0.1:18095/healthz".into(),
                    protocol: "local_asr".into(),
                    status: "online".into(),
                    latency_ms: Some(2),
                    models: vec!["qwen3-asr-1.7b-8bit".into()],
                    model_details: None,
                }],
                local_asr: None,
            })
            .await;

        let cap_payload = client.build_register_capabilities_payload().await;
        assert_eq!(
            cap_payload.capabilities.get("local_asr"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(
            cap_payload.capabilities.get("local_asr_methods"),
            Some(&serde_json::json!(["local_asr.transcribe"]))
        );
        let tags = cap_payload.capabilities["tags"].as_array().unwrap();
        assert!(tags.contains(&serde_json::json!("local_asr.transcribe")));

        let hb = client.build_heartbeat_payload("online").await;
        assert_eq!(
            hb.capabilities.get("local_asr"),
            Some(&serde_json::json!(true))
        );

        // 2. Reject inline base64 audio (must use scoped-ticket or attachment_ref to stay under 4 MiB WS cap)
        let inline_audio = serde_json::json!({
            "engine": "ext-local-asr",
            "audio_base64": "UklGRg==",
            "channel_layout": "dual_track_lr"
        });
        assert!(
            validate_local_asr_transcribe_params(
                &inline_audio,
                caps,
                Some("https://fdbase.example.com")
            )
            .is_err()
        );

        // 3. Reject cross-origin ticket URL (SSRF defense)
        let cross_origin = serde_json::json!({
            "engine": "ext-local-asr",
            "audio_ticket_url": "https://evil.example.net/api/v1/ext/vfs-stream/tkt-1",
            "channel_layout": "dual_track_lr"
        });
        assert!(
            validate_local_asr_transcribe_params(
                &cross_origin,
                caps,
                Some("https://fdbase.example.com")
            )
            .is_err()
        );

        // 4. Reject arbitrary URL override
        let url_override = serde_json::json!({
            "engine": "ext-local-asr",
            "url": "http://169.254.169.254/latest",
            "audio_ticket_url": "https://fdbase.example.com/api/v1/ext/vfs-stream/tkt-1"
        });
        assert!(
            validate_local_asr_transcribe_params(
                &url_override,
                caps,
                Some("https://fdbase.example.com")
            )
            .is_err()
        );

        // 5. Accept valid same-origin scoped-ticket URL & dual_track_lr
        let valid_ticket = serde_json::json!({
            "engine": "ext-local-asr",
            "action": "transcribe",
            "audio_ticket_url": "https://fdbase.example.com/api/v1/ext/vfs-stream/tkt-abc",
            "channel_layout": "dual_track_lr",
            "hotwords": ["FDBase", "Ontology"]
        });
        let (parsed, target) = validate_local_asr_transcribe_params(
            &valid_ticket,
            caps,
            Some("https://fdbase.example.com"),
        )
        .unwrap();
        assert_eq!(parsed.channel_layout, "dual_track_lr");
        assert!(target.ends_with("/v1/asr/transcribe"));

        // 6. Accept attachment_ref (fdb://files/...) without inline audio
        let valid_att = serde_json::json!({
            "engine": "ext-local-asr",
            "action": "transcribe",
            "attachment_ref": {
                "uri": "fdb://files/11111111-2222-3333-4444-555555555555",
                "mime_type": "audio/flac",
                "size_bytes": 18_500_000
            },
            "channel_layout": "dual_track_lr"
        });
        assert!(
            validate_local_asr_transcribe_params(
                &valid_att,
                caps,
                Some("https://fdbase.example.com")
            )
            .is_ok()
        );

        // 7. Allowlisted local_llm.proxy path for ext-local-asr & fail-closed when localModelBridge is disabled
        let asr_proxy_ok = serde_json::json!({
            "engine": "ext-local-asr",
            "method": "GET",
            "path": "/healthz"
        });
        assert!(validate_local_llm_proxy_params(&asr_proxy_ok, caps).is_ok());

        let asr_proxy_health = serde_json::json!({
            "engine": "ext-local-asr",
            "method": "GET",
            "path": "/health"
        });
        assert!(validate_local_llm_proxy_params(&asr_proxy_health, caps).is_ok());

        let asr_proxy_bad = serde_json::json!({
            "engine": "ext-local-asr",
            "method": "GET",
            "path": "/etc/passwd"
        });
        assert!(validate_local_llm_proxy_params(&asr_proxy_bad, caps).is_err());

        client
            .set_local_capabilities(LocalCapabilities::default())
            .await;
        let denied = client
            .handle_raw_frame(
                &serde_json::to_string(&NodeRpcFrame::request(
                    serde_json::json!("asr-2"),
                    METHOD_LOCAL_ASR_TRANSCRIBE,
                    valid_ticket,
                ))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(denied.error.unwrap().code, -32010);
    }
}
