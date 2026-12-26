//! Native local IPC control plane over Tokio Unix Domain Sockets (`0700` dir, `0600` socket,
//! `SO_PEERCRED`/`getpeereid` peer UID check) and Windows Named Pipes (`first_pipe_instance(true)`,
//! `pipe_mode(Byte)` BEFORE `reject_remote_clients(true)` avoiding `RUSTSEC-2023-0001`,
//! and custom current-user SID DACL).
//!
//! Zero `interprocess` crate dependency! Serves `axum` HTTP/1.1 + SSE directly over the OS IPC stream,
//! authenticated by a 256-bit random IPC token read from the first JSON line of `stdin` with
//! constant-time comparison and `app_version` handshake verification.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::io::BufRead;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::Utc;
use futures_util::StreamExt;
use http_body_util::Limited;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, RwLock, Semaphore, broadcast, mpsc};
use tokio_stream::wrappers::BroadcastStream;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::compute_node::{
    ComputeNodeClient, ComputeNodeConfig, LocalCapabilities, normalize_node_slug,
};
use crate::credentials::{CredentialStore, atomic_write_private_file, ensure_private_dir};
use crate::desktop_ops::{
    FileCacheDownloadRequest, FileCacheStatsQuery, QuickCaptureSubmitRequest,
    ResolveUiRouteRequest, clear_file_cache, download_and_cache_file, get_file_cache_stats,
    lookup_server_bearer, resolve_server_ui_route, submit_quick_capture,
};
use crate::diagnostics::{
    DiagnosticsManager, DiagnosticsPreferencesPatch, FeedbackRequest, RecordCrashInput,
    SubmitCrashInput, TelemetryFlushRequest,
};
use crate::discovery::{
    discover_local_intelligence_with_options, home_dir_fallback, resolve_binary_in_path,
};
use crate::error::{EdgeError, EdgeResult};
use crate::harness::start_harness_session;
use crate::harness::types::{
    LocalHarnessBillingMode, LocalHarnessRunRequest, LocalHarnessSession, PermissionDecision,
    sanitize_extra_args,
};
use crate::lifecycle::{ShutdownController, ShutdownReason};
use crate::task_executor::{LocalTaskExecutor, LocalTaskRequest};
use crate::tls::{build_http_client, inspect_server_tls_certificate};
use crate::watch_folder::{
    AddWatchFolderInput, BoxFuture, SpaceVfsUploader, StreamingUploadMeta, UploadPayload,
    WatchFolderManager, WatchUploader, tencent_meeting_watch_preset,
};

pub const IPC_PROTOCOL_VERSION: u32 = 1;
pub const MIN_IPC_TOKEN_LEN: usize = 32; // >= 256-bit (32 raw bytes / 64 hex chars / 43 b64url)
/// Maximum length of the initial stdin JSON handshake line (prevents unbounded heap growth).
pub const MAX_IPC_HANDSHAKE_BYTES: u64 = 16 * 1024;
/// Hard ceiling on every standard local IPC HTTP request body (2 MiB).
pub const MAX_IPC_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Extended body ceiling exclusively for `/v1/diagnostics/feedback` (up to 3 screenshots <= 8 MiB decoded).
pub const MAX_IPC_FEEDBACK_BODY_BYTES: usize = 12 * 1024 * 1024;
/// Maximum time allowed for a local IPC client to transmit HTTP/1.1 request headers.
pub const IPC_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum concurrent local IPC connections accepted simultaneously.
pub const MAX_CONCURRENT_IPC_CONNS: usize = 64;
/// Maximum HTTP/1.1 read buffer per IPC connection (256 KiB).
const IPC_HTTP1_MAX_BUF_BYTES: usize = 256 * 1024;
/// Bounded replay ring capacity for `/v1/events` SSE `Last-Event-ID` / `?after_seq=` recovery.
pub const SSE_REPLAY_RING_CAPACITY: usize = 512;

/// First-line JSON handshake read from `stdin` when launched as a desktop sidecar.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct IpcHandshake {
    pub token: String,
    pub app_version: String,
    #[serde(default = "default_proto")]
    pub protocol_version: u32,
}

fn default_proto() -> u32 {
    IPC_PROTOCOL_VERSION
}

impl IpcHandshake {
    /// Reads and validates the first JSON line from `reader` (typically locked `stdin`),
    /// enforcing a strict `MAX_IPC_HANDSHAKE_BYTES` ceiling and zeroizing the raw line buffer.
    pub fn read_from_reader<R: BufRead>(reader: &mut R) -> EdgeResult<Self> {
        use std::io::Read;
        let mut line = Zeroizing::new(String::new());
        let mut limited = reader.take(MAX_IPC_HANDSHAKE_BYTES + 1);
        let n = limited.read_line(&mut line)?;
        if n == 0 {
            return Err(EdgeError::Ipc(
                "stdin closed before IPC handshake line was received".to_string(),
            ));
        }
        if (n as u64) > MAX_IPC_HANDSHAKE_BYTES {
            return Err(EdgeError::Ipc(format!(
                "IPC handshake line exceeded {MAX_IPC_HANDSHAKE_BYTES} byte ceiling"
            )));
        }
        let hs: Self = serde_json::from_str(line.trim())
            .map_err(|e| EdgeError::Ipc(format!("invalid IPC handshake JSON: {e}")))?;
        hs.validate()?;
        Ok(hs)
    }

    pub fn validate(&self) -> EdgeResult<()> {
        let tok = self.token.trim();
        if tok.len() < MIN_IPC_TOKEN_LEN || tok.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(EdgeError::Auth(
                "IPC handshake token must be a 256-bit secret (>= 32 printable chars)".to_string(),
            ));
        }
        let ver = self.app_version.trim();
        if ver.is_empty() || ver.len() > 64 || ver.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(EdgeError::Ipc(
                "IPC handshake missing valid app_version".to_string(),
            ));
        }
        if self.protocol_version != IPC_PROTOCOL_VERSION {
            return Err(EdgeError::Ipc(format!(
                "unsupported IPC protocol_version {} (expected {IPC_PROTOCOL_VERSION})",
                self.protocol_version
            )));
        }
        Ok(())
    }
}

/// Constant-time token verification (`SHA-256` digest + `subtle::ConstantTimeEq`)
/// eliminating both byte-comparison and token-length timing oracles.
pub fn verify_ipc_token_ct(expected: &str, provided: &str) -> bool {
    if expected.is_empty() || provided.is_empty() {
        return false;
    }
    let expected_hash = Sha256::digest(expected.as_bytes());
    let provided_hash = Sha256::digest(provided.as_bytes());
    bool::from(expected_hash.as_slice().ct_eq(provided_hash.as_slice()))
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Event pushed over `/v1/events` SSE stream to desktop clients.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgeEvent {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub event_seq: u64,
    pub kind: String,
    pub timestamp: String,
    pub payload: serde_json::Value,
}

impl EdgeEvent {
    pub fn new(kind: impl Into<String>, payload: serde_json::Value) -> Self {
        Self {
            event_seq: 0,
            kind: kind.into(),
            timestamp: Utc::now().to_rfc3339(),
            payload,
        }
    }
}

/// Monotonic sequence generator and bounded replay ring for `/v1/events` SSE reconnects.
pub struct EdgeEventReplayRing {
    next_seq: AtomicU64,
    ring: std::sync::Mutex<VecDeque<EdgeEvent>>,
    capacity: usize,
}

impl Default for EdgeEventReplayRing {
    fn default() -> Self {
        Self::new(SSE_REPLAY_RING_CAPACITY)
    }
}

impl EdgeEventReplayRing {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(8);
        Self {
            next_seq: AtomicU64::new(1),
            ring: std::sync::Mutex::new(VecDeque::with_capacity(cap)),
            capacity: cap,
        }
    }

    pub fn allocate_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Assigns the next monotonic `event_seq`, records the event in the bounded replay ring
    /// (coalescing ephemeral `audio_level` meter frames so they never evict control events),
    /// and broadcasts it to active subscribers.
    pub fn emit(
        &self,
        tx: &broadcast::Sender<EdgeEvent>,
        kind: impl Into<String>,
        payload: serde_json::Value,
    ) -> EdgeEvent {
        let kind_str = kind.into();
        let timestamp = Utc::now().to_rfc3339();
        let ev = if let Ok(mut guard) = self.ring.lock() {
            let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
            let ev = EdgeEvent {
                event_seq: seq,
                kind: kind_str,
                timestamp,
                payload,
            };
            if ev.kind == "audio_level" {
                guard.retain(|existing| existing.kind != "audio_level");
            }
            while guard.len() >= self.capacity {
                guard.pop_front();
            }
            guard.push_back(ev.clone());
            ev
        } else {
            let seq = self.allocate_seq();
            EdgeEvent {
                event_seq: seq,
                kind: kind_str,
                timestamp,
                payload,
            }
        };
        let _ = tx.send(ev.clone());
        ev
    }

    pub fn events_after(&self, after_seq: u64) -> Vec<EdgeEvent> {
        let Ok(guard) = self.ring.lock() else {
            return Vec::new();
        };
        guard
            .iter()
            .filter(|ev| ev.event_seq > after_seq)
            .cloned()
            .collect()
    }
}

/// Stored multi-server profile managed via `/v1/servers/*`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerProfile {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_cert_spki_sha256: Option<String>,
    pub has_token: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddServerRequest {
    pub id: Option<String>,
    pub name: String,
    pub url: String,
    pub api_token: Option<String>,
    pub pinned_cert_spki_sha256: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectCertRequest {
    pub url: String,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetAllowedRootsRequest {
    pub allowed_roots: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToggleWatchFolderRequest {
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredNodeBinding {
    pub server_id: String,
    pub server_url: String,
    pub node_slug: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_cert_spki_sha256: Option<String>,
    pub bound_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BindNodeRequest {
    pub server_id: String,
    pub server_url: Option<String>,
    pub slug: String,
    pub node_token: String,
    pub pinned_cert_spki_sha256: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerIdQuery {
    pub server_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetNodeEnabledRequest {
    pub server_id: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionTargetStatus {
    pub id: String,
    pub display_name: String,
    pub name: String,
    pub detected: bool,
    pub synced: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    pub has_backup: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionStatusResponse {
    pub active_server_url: Option<String>,
    pub active_server_name: Option<String>,
    pub fdbase_binary_found: bool,
    pub targets: Vec<CompanionTargetStatus>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionSyncRequest {
    pub server_id: Option<String>,
    pub targets: Option<Vec<String>>,
    pub pat_token: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartLocalRunRequest {
    pub run_id: String,
    pub conversation_id: Option<String>,
    pub engine: String,
    pub prompt: String,
    pub cwd: Option<String>,
    pub billing_mode: Option<String>,
    #[serde(default)]
    pub allow_personal_cli_opt_in: bool,
    pub lease_epoch: Option<u64>,
    pub external_message_id: Option<String>,
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SteerLocalRunRequest {
    pub prompt: String,
    pub mode: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelLocalRunRequest {
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RespondLocalPermissionRequest {
    pub request_id: String,
    pub decision: String,
    pub reason: Option<String>,
}

struct PooledServerClient {
    pinned_spki: Option<String>,
    client: reqwest::Client,
}

/// Real Space VFS uploader backed by the sidecar's configured servers and credential store.
/// Pools `reqwest::Client` (TCP keep-alive + TLS session cache) per `server_id` to avoid
/// reloading the OS TLS trust store on every file upload.
pub struct ServerBackedWatchUploader {
    servers: Arc<RwLock<Vec<ServerProfile>>>,
    credentials: Arc<dyn CredentialStore>,
    clients: RwLock<HashMap<String, PooledServerClient>>,
}

impl ServerBackedWatchUploader {
    pub fn new(
        servers: Arc<RwLock<Vec<ServerProfile>>>,
        credentials: Arc<dyn CredentialStore>,
    ) -> Self {
        Self {
            servers,
            credentials,
            clients: RwLock::new(HashMap::new()),
        }
    }

    /// Returns a pooled `reqwest::Client` for `server_id`, rebuilding only if missing
    /// or if the server's pinned SPKI fingerprint changed.
    pub async fn get_or_build_client(
        &self,
        server_id: &str,
        pinned_spki: Option<&str>,
    ) -> EdgeResult<reqwest::Client> {
        {
            let guard = self.clients.read().await;
            if let Some(entry) = guard.get(server_id)
                && entry.pinned_spki.as_deref() == pinned_spki
            {
                return Ok(entry.client.clone());
            }
        }
        let client = build_http_client(pinned_spki, Duration::from_secs(30), false)?;
        let mut guard = self.clients.write().await;
        guard.insert(
            server_id.to_string(),
            PooledServerClient {
                pinned_spki: pinned_spki.map(ToString::to_string),
                client: client.clone(),
            },
        );
        Ok(client)
    }

    pub async fn cached_client_count(&self) -> usize {
        self.clients.read().await.len()
    }

    async fn resolve_server_uploader(&self, server_id: &str) -> EdgeResult<SpaceVfsUploader> {
        let profile = {
            let guard = self.servers.read().await;
            guard
                .iter()
                .find(|s| s.id == server_id)
                .cloned()
                .ok_or_else(|| {
                    EdgeError::WatchFolder(format!(
                        "target server '{server_id}' is not registered in fdbase-edge"
                    ))
                })?
        };
        let bearer = self
            .credentials
            .get_secret(&format!("server:{}:token", profile.id))?
            .map(|z| z.as_str().to_string());
        let client = self
            .get_or_build_client(&profile.id, profile.pinned_cert_spki_sha256.as_deref())
            .await?;
        Ok(SpaceVfsUploader::new(client, profile.url, bearer))
    }
}

impl WatchUploader for ServerBackedWatchUploader {
    fn upload<'a>(&'a self, payload: UploadPayload) -> BoxFuture<'a, EdgeResult<()>> {
        Box::pin(async move {
            let uploader = self.resolve_server_uploader(&payload.server_id).await?;
            uploader.upload(payload).await
        })
    }

    fn upload_file<'a>(&'a self, meta: StreamingUploadMeta) -> BoxFuture<'a, EdgeResult<()>> {
        Box::pin(async move {
            let uploader = self.resolve_server_uploader(&meta.server_id).await?;
            uploader.upload_file(meta).await
        })
    }
}

/// Shared state mounted inside the local IPC `axum::Router`.
pub struct IpcAppState {
    pub data_dir: Option<PathBuf>,
    pub file_cache_dir: Option<PathBuf>,
    pub ipc_token: Zeroizing<String>,
    pub app_version: String,
    pub shutdown: ShutdownController,
    pub credentials: Arc<dyn CredentialStore>,
    pub task_executor: Arc<LocalTaskExecutor>,
    pub watch_manager: Arc<WatchFolderManager>,
    pub diagnostics: Option<Arc<DiagnosticsManager>>,
    pub compute_node: RwLock<Option<Arc<ComputeNodeClient>>>,
    pub compute_node_cancel: Mutex<Option<CancellationToken>>,
    pub local_capabilities: RwLock<LocalCapabilities>,
    pub node_bindings: RwLock<HashMap<String, StoredNodeBinding>>,
    pub servers: Arc<RwLock<Vec<ServerProfile>>>,
    pub active_runs: Mutex<HashMap<String, Arc<LocalHarnessSession>>>,
    pub events_tx: broadcast::Sender<EdgeEvent>,
    pub event_replay: Arc<EdgeEventReplayRing>,
}

impl IpcAppState {
    pub fn emit_event(&self, kind: impl Into<String>, payload: serde_json::Value) {
        self.event_replay.emit(&self.events_tx, kind, payload);
    }

    pub fn resolve_file_cache_dir(&self) -> Option<PathBuf> {
        self.file_cache_dir
            .clone()
            .or_else(|| self.data_dir.as_ref().map(|d| d.join("file-cache")))
    }

    pub fn resolve_diagnostics(&self) -> EdgeResult<Arc<DiagnosticsManager>> {
        if let Some(ref mgr) = self.diagnostics {
            return Ok(mgr.clone());
        }
        let dir = self
            .data_dir
            .clone()
            .ok_or_else(|| EdgeError::Diagnostics {
                code: "DIAGNOSTICS_UNAVAILABLE",
                message: "diagnostics manager is not initialized".to_string(),
            })?;
        DiagnosticsManager::open(dir, &self.app_version)
    }

    pub fn persist_servers_sync(&self, servers: &[ServerProfile]) {
        let Some(ref dir) = self.data_dir else { return };
        if let Ok(mut text) = serde_json::to_string_pretty(servers) {
            text.push('\n');
            let _ = atomic_write_private_file(&dir.join("servers.json"), text.as_bytes());
        }
    }

    pub async fn persist_servers_async(&self, servers: Vec<ServerProfile>) {
        let Some(dir) = self.data_dir.clone() else {
            return;
        };
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(mut text) = serde_json::to_string_pretty(&servers) {
                text.push('\n');
                let _ = atomic_write_private_file(&dir.join("servers.json"), text.as_bytes());
            }
        })
        .await;
    }

    pub fn persist_bindings_sync(&self, bindings: &HashMap<String, StoredNodeBinding>) {
        let Some(ref dir) = self.data_dir else { return };
        if let Ok(mut text) = serde_json::to_string_pretty(bindings) {
            text.push('\n');
            let _ = atomic_write_private_file(&dir.join("node-bindings.json"), text.as_bytes());
        }
    }

    pub async fn persist_bindings_async(&self, bindings: HashMap<String, StoredNodeBinding>) {
        let Some(dir) = self.data_dir.clone() else {
            return;
        };
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(mut text) = serde_json::to_string_pretty(&bindings) {
                text.push('\n');
                let _ = atomic_write_private_file(&dir.join("node-bindings.json"), text.as_bytes());
            }
        })
        .await;
    }
}

pub fn load_persisted_servers(data_dir: &std::path::Path) -> Vec<ServerProfile> {
    let p = data_dir.join("servers.json");
    std::fs::read_to_string(p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn load_persisted_bindings(data_dir: &std::path::Path) -> HashMap<String, StoredNodeBinding> {
    let p = data_dir.join("node-bindings.json");
    std::fs::read_to_string(p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Builds the authenticated `axum::Router` for local IPC, optionally nesting an external
/// `/v1/audio/*` router (supplied exclusively by `fdbase-edge` so `edge-core` stays audio-free).
pub fn build_ipc_router(state: Arc<IpcAppState>, audio_router: Option<Router>) -> Router {
    let mut v1 = Router::new()
        .route("/shutdown", post(handle_shutdown))
        .route("/servers", get(handle_list_servers).post(handle_add_server))
        .route("/servers/{id}", delete(handle_delete_server))
        .route(
            "/servers/{id}/ui-route",
            post(handle_resolve_server_ui_route),
        )
        .route("/servers/inspect-cert", post(handle_inspect_cert))
        .route("/quick-capture/submit", post(handle_quick_capture_submit))
        .route("/file-cache/stats", get(handle_file_cache_stats))
        .route("/file-cache/clear", post(handle_file_cache_clear))
        .route("/file-cache/download", post(handle_file_cache_download))
        .route("/node/status", get(handle_node_status))
        .route("/node/bind", post(handle_node_bind))
        .route("/node/binding", get(handle_node_binding))
        .route("/node/enabled", post(handle_node_enabled))
        .route("/node/capabilities", post(handle_set_capabilities))
        .route("/node/allowed-roots", post(handle_set_allowed_roots))
        .route("/node/task", post(handle_execute_task))
        .route("/node/discover", post(handle_discover))
        .route(
            "/watch/folders",
            get(handle_list_watch_folders).post(handle_add_watch_folder),
        )
        .route("/watch/folders/{id}", delete(handle_delete_watch_folder))
        .route("/watch/folders/{id}/sync", post(handle_sync_watch_folder))
        .route(
            "/watch/folders/{id}/toggle",
            post(handle_toggle_watch_folder),
        )
        .route(
            "/watch/presets/tencent-meeting",
            get(handle_tencent_meeting_watch_preset),
        )
        .route("/companion/status", get(handle_companion_status))
        .route("/companion/sync", post(handle_companion_sync))
        .route("/companion/unsync", post(handle_companion_unsync))
        .route("/runs/start", post(handle_start_local_run))
        .route("/runs/{run_id}/steer", post(handle_steer_local_run))
        .route("/runs/{run_id}/cancel", post(handle_cancel_local_run))
        .route(
            "/runs/{run_id}/permission",
            post(handle_respond_local_permission),
        )
        .route(
            "/diagnostics/preferences",
            get(handle_get_diagnostics_preferences).patch(handle_patch_diagnostics_preferences),
        )
        .route(
            "/diagnostics/reset-id",
            post(handle_reset_diagnostics_install_id),
        )
        .route(
            "/diagnostics/crashes/pending",
            get(handle_list_pending_crashes),
        )
        .route("/diagnostics/crashes/record", post(handle_record_crash))
        .route(
            "/diagnostics/crashes/{id}/submit",
            post(handle_submit_pending_crash),
        )
        .route(
            "/diagnostics/crashes/{id}",
            delete(handle_dismiss_pending_crash),
        )
        .route(
            "/diagnostics/feedback",
            post(handle_submit_feedback).layer(DefaultBodyLimit::max(MAX_IPC_FEEDBACK_BODY_BYTES)),
        )
        .route("/diagnostics/telemetry/flush", post(handle_flush_telemetry))
        .route("/events", get(handle_events_sse))
        .with_state(state.clone());

    if let Some(audio) = audio_router {
        v1 = v1.nest("/audio", audio);
    }

    let protected_v1 = v1.layer(middleware::from_fn_with_state(
        state.clone(),
        ipc_auth_middleware,
    ));

    Router::new()
        .route("/health", get(handle_health))
        .with_state(state)
        .nest("/v1", protected_v1)
        .layer(DefaultBodyLimit::max(MAX_IPC_BODY_BYTES))
        .layer(middleware::from_fn(ipc_body_limit_middleware))
}

async fn ipc_body_limit_middleware(req: Request, next: Next) -> Response {
    let max_bytes = if req.uri().path() == "/v1/diagnostics/feedback" {
        MAX_IPC_FEEDBACK_BODY_BYTES
    } else {
        MAX_IPC_BODY_BYTES
    };
    if let Some(len) = req
        .headers()
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        && len > max_bytes
    {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({
                "error": "payload_too_large",
                "message": format!("IPC request body exceeds {max_bytes} byte limit")
            })),
        )
            .into_response();
    }
    let req = req.map(|body| axum::body::Body::new(Limited::new(body, max_bytes)));
    next.run(req).await
}

async fn ipc_auth_middleware(
    State(state): State<Arc<IpcAppState>>,
    req: Request,
    next: Next,
) -> Response {
    let provided = extract_ipc_token(req.headers());
    match provided {
        Some(tok) if verify_ipc_token_ct(&state.ipc_token, tok) => next.run(req).await,
        _ => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "unauthorized",
                "message": "missing or invalid IPC bearer token"
            })),
        )
            .into_response(),
    }
}

fn extract_ipc_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(val) = headers.get("authorization").and_then(|v| v.to_str().ok())
        && let Some(token) = val
            .strip_prefix("Bearer ")
            .or_else(|| val.strip_prefix("bearer "))
    {
        return Some(token.trim());
    }
    headers
        .get("x-fdbase-ipc-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
}

async fn handle_health(State(state): State<Arc<IpcAppState>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "protocol_version": IPC_PROTOCOL_VERSION,
        "app_version": state.app_version,
        "sidecar_version": env!("CARGO_PKG_VERSION"),
        "tls_provider": "ring",
        "credential_backend": state.credentials.backend_name(),
    }))
}

async fn handle_shutdown(State(state): State<Arc<IpcAppState>>) -> impl IntoResponse {
    state.emit_event("shutdown", serde_json::json!({ "reason": "ipc_request" }));
    // Give active /v1/events SSE subscribers a brief window to flush the shutdown frame
    // over UDS before the accept loop and Tokio runtime tear down.
    tokio::time::sleep(Duration::from_millis(30)).await;
    state.shutdown.trigger(ShutdownReason::IpcRequest);
    Json(serde_json::json!({ "ok": true, "shutting_down": true }))
}

async fn handle_list_servers(State(state): State<Arc<IpcAppState>>) -> impl IntoResponse {
    let list = state.servers.read().await.clone();
    Json(serde_json::json!({ "servers": list }))
}

async fn handle_add_server(
    State(state): State<Arc<IpcAppState>>,
    Json(req): Json<AddServerRequest>,
) -> Response {
    let id = req
        .id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let mut has_token = false;
    if let Some(tok) = req
        .api_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Err(err) = state
            .credentials
            .set_secret(&format!("server:{id}:token"), tok)
        {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": err.to_string() })),
            )
                .into_response();
        }
        has_token = true;
    } else if state
        .credentials
        .get_secret(&format!("server:{id}:token"))
        .ok()
        .flatten()
        .is_some()
    {
        has_token = true;
    }
    let profile = ServerProfile {
        id: id.clone(),
        name: req.name.trim().to_string(),
        url: req.url.trim().trim_end_matches('/').to_string(),
        pinned_cert_spki_sha256: req.pinned_cert_spki_sha256,
        has_token,
        created_at: Utc::now().to_rfc3339(),
    };
    let snapshot = {
        let mut servers = state.servers.write().await;
        if let Some(existing) = servers.iter_mut().find(|s| s.id == id) {
            let created = existing.created_at.clone();
            *existing = ServerProfile {
                created_at: created,
                ..profile.clone()
            };
        } else {
            servers.push(profile.clone());
        }
        servers.clone()
    };
    state.persist_servers_async(snapshot).await;
    (StatusCode::CREATED, Json(profile)).into_response()
}

async fn handle_delete_server(
    State(state): State<Arc<IpcAppState>>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    let (deleted, servers_snap) = {
        let mut servers = state.servers.write().await;
        let before = servers.len();
        servers.retain(|s| s.id != id);
        let deleted = servers.len() != before;
        (deleted, deleted.then(|| servers.clone()))
    };
    if let Some(snap) = servers_snap {
        state.persist_servers_async(snap).await;
    }
    let _ = state
        .credentials
        .delete_secret(&format!("server:{id}:token"));
    let _ = state.credentials.delete_secret(&format!("node:{id}:token"));
    let bindings_snap = {
        let mut bindings = state.node_bindings.write().await;
        bindings.remove(&id).map(|_| bindings.clone())
    };
    if let Some(snap) = bindings_snap {
        state.persist_bindings_async(snap).await;
    }
    Json(serde_json::json!({ "deleted": deleted }))
}

async fn handle_inspect_cert(Json(req): Json<InspectCertRequest>) -> Response {
    let timeout = Duration::from_millis(req.timeout_ms.unwrap_or(5_000).clamp(500, 15_000));
    match inspect_server_tls_certificate(&req.url, timeout).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_node_status(State(state): State<Arc<IpcAppState>>) -> impl IntoResponse {
    let exec_snap = state.task_executor.snapshot().await;
    let node_snap = match state.compute_node.read().await.as_ref() {
        Some(node) => Some(node.status_snapshot().await),
        None => None,
    };
    Json(serde_json::json!({
        "taskExecutor": exec_snap,
        "computeNode": node_snap,
    }))
}

async fn handle_set_capabilities(
    State(state): State<Arc<IpcAppState>>,
    Json(caps): Json<LocalCapabilities>,
) -> impl IntoResponse {
    *state.local_capabilities.write().await = caps;
    if let Some(node) = state.compute_node.read().await.as_ref() {
        node.set_local_capabilities(caps).await;
    }
    Json(serde_json::json!({ "ok": true, "localCapabilities": caps }))
}

async fn handle_node_bind(
    State(state): State<Arc<IpcAppState>>,
    Json(req): Json<BindNodeRequest>,
) -> Response {
    let server_id = req.server_id.trim().to_string();
    let slug = normalize_node_slug(&req.slug, "desktop");
    let token = req.node_token.trim().to_string();
    if server_id.is_empty() || token.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "serverId and nodeToken are required" })),
        )
            .into_response();
    }
    let (resolved_url, resolved_pin) = {
        let servers = state.servers.read().await;
        let found = servers.iter().find(|s| s.id == server_id);
        let url = req
            .server_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_end_matches('/').to_string())
            .or_else(|| found.map(|s| s.url.clone()))
            .unwrap_or_default();
        let pin = req
            .pinned_cert_spki_sha256
            .or_else(|| found.and_then(|s| s.pinned_cert_spki_sha256.clone()));
        (url, pin)
    };
    if let Err(err) = state
        .credentials
        .set_secret(&format!("node:{server_id}:token"), &token)
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response();
    }
    let binding = StoredNodeBinding {
        server_id: server_id.clone(),
        server_url: resolved_url,
        node_slug: slug.clone(),
        pinned_cert_spki_sha256: resolved_pin,
        bound_at: Utc::now().to_rfc3339(),
    };
    let bindings_snap = {
        let mut bindings = state.node_bindings.write().await;
        bindings.insert(server_id.clone(), binding);
        bindings.clone()
    };
    state.persist_bindings_async(bindings_snap).await;
    let ws_state = match state.compute_node.read().await.as_ref() {
        Some(n) => n.status_snapshot().await.ws_state,
        None => "disconnected".to_string(),
    };
    Json(serde_json::json!({
        "bound": true,
        "serverId": server_id,
        "nodeSlug": slug,
        "slug": slug,
        "wsState": ws_state,
    }))
    .into_response()
}

async fn handle_node_binding(
    State(state): State<Arc<IpcAppState>>,
    Query(query): Query<ServerIdQuery>,
) -> impl IntoResponse {
    let bindings = state.node_bindings.read().await;
    let found = if let Some(ref sid) = query.server_id {
        bindings.get(sid).cloned()
    } else {
        bindings.values().next().cloned()
    };
    let ws_state = match state.compute_node.read().await.as_ref() {
        Some(n) => n.status_snapshot().await.ws_state,
        None => "disconnected".to_string(),
    };
    match found {
        Some(b) => {
            let has_tok = state
                .credentials
                .get_secret(&format!("node:{}:token", b.server_id))
                .ok()
                .flatten()
                .is_some();
            Json(serde_json::json!({
                "bound": has_tok,
                "serverId": b.server_id,
                "nodeSlug": b.node_slug,
                "slug": b.node_slug,
                "wsState": ws_state,
            }))
        }
        None => Json(serde_json::json!({
            "bound": false,
            "serverId": query.server_id,
            "wsState": ws_state,
        })),
    }
}

async fn handle_node_enabled(
    State(state): State<Arc<IpcAppState>>,
    Json(req): Json<SetNodeEnabledRequest>,
) -> Response {
    if !req.enabled {
        if let Some(cancel) = state.compute_node_cancel.lock().await.take() {
            cancel.cancel();
        }
        *state.compute_node.write().await = None;
        let payload = serde_json::json!({
            "state": "stopped",
            "enabled": false,
            "status": "offline",
            "wsState": "disconnected",
            "maxSlots": 4,
            "activeSlots": 0,
        });
        state.emit_event("compute_node_state", payload.clone());
        return Json(payload).into_response();
    }

    let binding = {
        let bindings = state.node_bindings.read().await;
        if let Some(ref sid) = req.server_id {
            bindings.get(sid).cloned()
        } else {
            bindings.values().next().cloned()
        }
    };
    let Some(binding) = binding else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "NODE_UNBOUND",
                "message": "No compute node credentials bound for this server"
            })),
        )
            .into_response();
    };
    let token = match state
        .credentials
        .get_secret(&format!("node:{}:token", binding.server_id))
    {
        Ok(Some(z)) => z.as_str().to_string(),
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "NODE_UNBOUND", "message": "Missing stored node token" })),
            )
                .into_response();
        }
    };

    if let Some(prev) = state.compute_node_cancel.lock().await.take() {
        prev.cancel();
    }

    let mut cfg = ComputeNodeConfig::default_for_server(&binding.server_url, "desktop_local");
    cfg.slug = binding.node_slug.clone();
    cfg.pinned_cert_spki_sha256 = binding.pinned_cert_spki_sha256.clone();

    let client = match ComputeNodeClient::new(cfg.clone(), token) {
        Ok(c) => c,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };
    let caps = *state.local_capabilities.read().await;
    let roots = state.task_executor.get_allowed_roots().await;
    client.set_local_capabilities(caps).await;
    client.set_allowed_roots(roots).await;
    let discovery = discover_local_intelligence_with_options(false).await;
    client.set_discovery_snapshot(discovery).await;
    client.attach_default_harness_dispatcher().await;

    let run_cancel = state.shutdown.token().child_token();
    let creds_wipe = state.credentials.clone();
    let sid_wipe = binding.server_id.clone();
    let cancel_offboard = run_cancel.clone();
    let state_offboard = state.clone();
    client
        .set_offboard_handler(Arc::new(move |code, reason| {
            let _ = creds_wipe.delete_secret(&format!("node:{sid_wipe}:token"));
            cancel_offboard.cancel();
            state_offboard.emit_event(
                "compute_node_state",
                serde_json::json!({
                    "state": "stopped",
                    "enabled": false,
                    "wsState": "disconnected",
                    "lastError": format!("offboarded ({code}): {reason}"),
                }),
            );
        }))
        .await;

    *state.compute_node.write().await = Some(client.clone());
    *state.compute_node_cancel.lock().await = Some(run_cancel.clone());

    let hb_client = client.clone();
    let hb_tok = run_cancel.clone();
    tokio::spawn(async move {
        hb_client.run_heartbeat_loop(hb_tok).await;
    });
    let ws_client = client.clone();
    let ws_tok = run_cancel.clone();
    tokio::spawn(async move {
        let _ = ws_client.run_ws_loop(ws_tok).await;
    });

    let snap = client.status_snapshot().await;
    let payload = serde_json::json!({
        "state": "running",
        "enabled": true,
        "slug": snap.slug,
        "status": "online",
        "wsState": snap.ws_state,
        "maxSlots": snap.max_slots,
        "activeSlots": snap.active_slots,
    });
    state.emit_event("compute_node_state", payload.clone());
    Json(payload).into_response()
}

async fn handle_set_allowed_roots(
    State(state): State<Arc<IpcAppState>>,
    Json(req): Json<SetAllowedRootsRequest>,
) -> Response {
    match state
        .task_executor
        .set_allowed_roots(&req.allowed_roots)
        .await
    {
        Ok(roots) => {
            if let Some(node) = state.compute_node.read().await.as_ref() {
                let paths = state.task_executor.get_allowed_roots().await;
                node.set_allowed_roots(paths).await;
            }
            Json(serde_json::json!({
                "ok": true,
                "allowedRoots": roots,
            }))
            .into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_execute_task(
    State(state): State<Arc<IpcAppState>>,
    Json(req): Json<LocalTaskRequest>,
) -> Response {
    match state.task_executor.execute(req).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DiscoverRequest {
    #[serde(default, alias = "force_refresh")]
    force_refresh: bool,
}

async fn handle_discover(
    State(state): State<Arc<IpcAppState>>,
    Query(query): Query<DiscoverRequest>,
    body: bytes::Bytes,
) -> impl IntoResponse {
    let body_force = if body.is_empty() {
        false
    } else {
        serde_json::from_slice::<DiscoverRequest>(&body)
            .map(|r| r.force_refresh)
            .unwrap_or(false)
    };
    let result = discover_local_intelligence_with_options(query.force_refresh || body_force).await;
    if let Some(node) = state.compute_node.read().await.as_ref() {
        node.set_discovery_snapshot(result.clone()).await;
    }
    Json(result)
}

async fn handle_list_watch_folders(State(state): State<Arc<IpcAppState>>) -> impl IntoResponse {
    let folders = state.watch_manager.list().await;
    Json(serde_json::json!({ "folders": folders }))
}

async fn handle_add_watch_folder(
    State(state): State<Arc<IpcAppState>>,
    Json(input): Json<AddWatchFolderInput>,
) -> Response {
    match state.watch_manager.add(input).await {
        Ok(cfg) => (StatusCode::CREATED, Json(cfg)).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_delete_watch_folder(
    State(state): State<Arc<IpcAppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    match state.watch_manager.remove(&id).await {
        Ok(deleted) => Json(serde_json::json!({ "deleted": deleted })).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_sync_watch_folder(
    State(state): State<Arc<IpcAppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    match state.watch_manager.sync_folder(&id).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_toggle_watch_folder(
    State(state): State<Arc<IpcAppState>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<ToggleWatchFolderRequest>,
) -> Response {
    match state.watch_manager.toggle(&id, req.enabled).await {
        Ok(Some(cfg)) => Json(cfg).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("watch folder '{id}' not found") })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_tencent_meeting_watch_preset() -> Response {
    match tokio::task::spawn_blocking(tencent_meeting_watch_preset).await {
        Ok(Some(preset)) => Json(preset).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "user home directory unavailable for Tencent Meeting preset" })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("preset lookup failed: {err}") })),
        )
            .into_response(),
    }
}

fn companion_target_paths_for_home(
    home: Option<PathBuf>,
) -> Vec<(&'static str, &'static str, Option<PathBuf>)> {
    vec![
        (
            "claude-desktop",
            "Claude Desktop",
            home.as_ref().map(|h| {
                #[cfg(target_os = "macos")]
                {
                    h.join("Library/Application Support/Claude/claude_desktop_config.json")
                }
                #[cfg(target_os = "windows")]
                {
                    std::env::var_os("APPDATA")
                        .map(PathBuf::from)
                        .unwrap_or_else(|| h.join("AppData/Roaming"))
                        .join("Claude/claude_desktop_config.json")
                }
                #[cfg(all(unix, not(target_os = "macos")))]
                {
                    h.join(".config/Claude/claude_desktop_config.json")
                }
            }),
        ),
        (
            "cursor",
            "Cursor",
            home.as_ref().map(|h| h.join(".cursor/mcp.json")),
        ),
        (
            "windsurf",
            "Windsurf",
            home.as_ref()
                .map(|h| h.join(".codeium/windsurf/mcp_config.json")),
        ),
    ]
}

pub fn inspect_companion_targets_in_home(home: Option<PathBuf>) -> Vec<CompanionTargetStatus> {
    companion_target_paths_for_home(home)
        .into_iter()
        .map(|(id, name, path_opt)| {
            let detected = path_opt
                .as_ref()
                .is_some_and(|p| p.exists() || p.parent().is_some_and(|d| d.exists()));
            let mut synced = false;
            let mut server_url = None;
            if let Some(ref p) = path_opt
                && let Ok(meta) = std::fs::symlink_metadata(p)
                && !meta.file_type().is_symlink()
                && meta.is_file()
                && let Ok(raw) = std::fs::read_to_string(p)
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                && let Some(entry) = val.get("mcpServers").and_then(|m| m.get("fdbase"))
            {
                synced = true;
                server_url = entry
                    .get("env")
                    .and_then(|e| e.get("FDBASE_SERVER_URL"))
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string);
            }
            let has_backup = path_opt.as_ref().is_some_and(|p| {
                std::fs::symlink_metadata(p.with_extension("json.fdbase.bak"))
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
            });
            CompanionTargetStatus {
                id: id.to_string(),
                display_name: name.to_string(),
                name: name.to_string(),
                detected,
                synced,
                config_path: path_opt.map(|p| p.to_string_lossy().to_string()),
                server_url,
                has_backup,
                error: None,
            }
        })
        .collect()
}

fn inspect_companion_targets() -> Vec<CompanionTargetStatus> {
    inspect_companion_targets_in_home(home_dir_fallback())
}

pub fn sync_companion_configs_in_home(
    home: Option<PathBuf>,
    srv_url: &str,
    wanted: &[String],
    pat_token: Option<&str>,
) -> (Vec<String>, Vec<CompanionTargetStatus>) {
    let mut errors = Vec::new();
    for (id, _name, path_opt) in companion_target_paths_for_home(home.clone()) {
        if !wanted.is_empty() && !wanted.iter().any(|w| w == id) {
            continue;
        }
        let Some(cfg_path) = path_opt else { continue };
        let cfg_exists = std::fs::symlink_metadata(&cfg_path).is_ok();
        let parent_exists = cfg_path
            .parent()
            .is_some_and(|d| std::fs::symlink_metadata(d).is_ok());
        if !cfg_exists && !parent_exists {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&cfg_path)
            && meta.file_type().is_symlink()
        {
            errors.push(format!("{id}: refusing to modify symlink config path"));
            continue;
        }
        let bak_path = cfg_path.with_extension("json.fdbase.bak");
        if let Ok(bmeta) = std::fs::symlink_metadata(&bak_path)
            && bmeta.file_type().is_symlink()
        {
            errors.push(format!("{id}: refusing to touch symlink backup path"));
            continue;
        }
        let raw_existing = std::fs::read(&cfg_path).ok();
        let mut root: serde_json::Value = raw_existing
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_else(|| serde_json::json!({}));
        if !root.is_object() {
            root = serde_json::json!({});
        }
        if let Some(ref orig_bytes) = raw_existing
            && std::fs::symlink_metadata(&bak_path).is_err()
            && let Err(err) = atomic_write_private_file(&bak_path, orig_bytes)
        {
            errors.push(format!("{id}: backup failed: {err}"));
            continue;
        }
        let mut env_obj = serde_json::json!({ "FDBASE_SERVER_URL": srv_url });
        if let Some(pat) = pat_token.map(str::trim).filter(|s| !s.is_empty()) {
            env_obj["FDBASE_API_TOKEN"] = serde_json::Value::String(pat.to_string());
        }
        if let Some(root_obj) = root.as_object_mut() {
            let mcp_servers = root_obj
                .entry("mcpServers")
                .or_insert_with(|| serde_json::json!({}));
            if let Some(obj) = mcp_servers.as_object_mut() {
                obj.insert(
                    "fdbase".to_string(),
                    serde_json::json!({
                        "command": "fdbase",
                        "args": ["mcp", "serve"],
                        "env": env_obj,
                    }),
                );
            }
        }
        if let Ok(mut text) = serde_json::to_string_pretty(&root) {
            text.push('\n');
            if let Err(err) = atomic_write_private_file(&cfg_path, text.as_bytes()) {
                errors.push(format!("{id}: {err}"));
            }
        }
    }
    (errors, inspect_companion_targets_in_home(home))
}

pub fn unsync_companion_configs_in_home(
    home: Option<PathBuf>,
    wanted: &[String],
) -> (Vec<String>, Vec<CompanionTargetStatus>) {
    let mut errors = Vec::new();
    for (id, _name, path_opt) in companion_target_paths_for_home(home.clone()) {
        if !wanted.is_empty() && !wanted.iter().any(|w| w == id) {
            continue;
        }
        let Some(cfg_path) = path_opt else { continue };
        let Ok(meta) = std::fs::symlink_metadata(&cfg_path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            errors.push(format!("{id}: refusing to modify symlink config path"));
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&cfg_path) else {
            continue;
        };
        let Ok(mut root) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        if let Some(obj) = root.get_mut("mcpServers").and_then(|m| m.as_object_mut())
            && obj.remove("fdbase").is_some()
            && let Ok(mut text) = serde_json::to_string_pretty(&root)
        {
            text.push('\n');
            if let Err(err) = atomic_write_private_file(&cfg_path, text.as_bytes()) {
                errors.push(format!("{id}: {err}"));
            }
        }
    }
    (errors, inspect_companion_targets_in_home(home))
}

async fn handle_companion_status(
    State(state): State<Arc<IpcAppState>>,
    Query(query): Query<ServerIdQuery>,
) -> impl IntoResponse {
    let servers = state.servers.read().await;
    let srv = query
        .server_id
        .as_deref()
        .and_then(|id| servers.iter().find(|s| s.id == id))
        .or_else(|| servers.first())
        .cloned();
    drop(servers);
    let (targets, fdbase_binary_found) = tokio::task::spawn_blocking(|| {
        (
            inspect_companion_targets(),
            resolve_binary_in_path("fdbase").is_some(),
        )
    })
    .await
    .unwrap_or_else(|_| (Vec::new(), false));
    Json(CompanionStatusResponse {
        active_server_url: srv.as_ref().map(|s| s.url.clone()),
        active_server_name: srv.as_ref().map(|s| s.name.clone()),
        fdbase_binary_found,
        targets,
    })
}

async fn handle_companion_sync(
    State(state): State<Arc<IpcAppState>>,
    Json(req): Json<CompanionSyncRequest>,
) -> impl IntoResponse {
    let servers = state.servers.read().await;
    let srv = req
        .server_id
        .as_deref()
        .and_then(|id| servers.iter().find(|s| s.id == id))
        .or_else(|| servers.first())
        .cloned();
    drop(servers);

    let Some(srv) = srv else {
        let targets = tokio::task::spawn_blocking(inspect_companion_targets)
            .await
            .unwrap_or_default();
        return Json(serde_json::json!({
            "ok": false,
            "targets": targets,
            "errors": ["No active server registered"]
        }));
    };

    let wanted = req.targets.unwrap_or_default();
    let pat_token = req.pat_token.map(Zeroizing::new);
    let srv_url = srv.url;
    let (errors, targets) = tokio::task::spawn_blocking(move || {
        sync_companion_configs_in_home(
            home_dir_fallback(),
            &srv_url,
            &wanted,
            pat_token.as_deref().map(String::as_str),
        )
    })
    .await
    .unwrap_or_else(|e| (vec![format!("companion sync task failed: {e}")], Vec::new()));

    Json(serde_json::json!({
        "ok": errors.is_empty(),
        "targets": targets,
        "errors": errors,
    }))
}

async fn handle_companion_unsync(
    Json(req): Json<Option<CompanionSyncRequest>>,
) -> impl IntoResponse {
    let wanted = req.and_then(|r| r.targets).unwrap_or_default();
    let (errors, targets) = tokio::task::spawn_blocking(move || {
        unsync_companion_configs_in_home(home_dir_fallback(), &wanted)
    })
    .await
    .unwrap_or_else(|e| {
        (
            vec![format!("companion unsync task failed: {e}")],
            Vec::new(),
        )
    });

    Json(serde_json::json!({
        "ok": errors.is_empty(),
        "targets": targets,
        "errors": errors,
    }))
}

async fn handle_start_local_run(
    State(state): State<Arc<IpcAppState>>,
    Json(req): Json<StartLocalRunRequest>,
) -> Response {
    if !state.local_capabilities.read().await.local_cli_agents {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "local run rejected: localCapabilities.localCliAgents is disabled",
                "code": "TOOL_GROUP_DISABLED",
            })),
        )
            .into_response();
    }
    if req.args.len() > 64 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "local run args exceed maximum argument count (64)",
                "code": "INJECTION_BLOCKED",
            })),
        )
            .into_response();
    }
    if let Err(err) = sanitize_extra_args(&req.args) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": err.to_string(),
                "code": "INJECTION_BLOCKED",
            })),
        )
            .into_response();
    }
    let roots = state.task_executor.get_allowed_roots().await;
    let cwd = req
        .cwd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| roots.first().map(|p| p.to_string_lossy().to_string()))
        .unwrap_or_default();
    let billing_mode = match req.billing_mode.as_deref() {
        Some("byos_local") => Some(LocalHarnessBillingMode::ByosLocal),
        Some("byok") | Some("api") => Some(LocalHarnessBillingMode::ByokApi),
        _ => None,
    };
    let h_req = LocalHarnessRunRequest {
        run_id: req.run_id.clone(),
        server_id: None,
        conversation_id: req.conversation_id.clone(),
        lease_epoch: req.lease_epoch,
        external_message_id: req.external_message_id.clone(),
        engine: req.engine.clone(),
        prompt: req.prompt.clone(),
        cwd: cwd.clone(),
        model: None,
        external_session_id: None,
        args: req.args.clone(),
        env: HashMap::new(),
        mcp_servers: Vec::new(),
        billing_mode,
        allow_personal_cli_opt_in: req.allow_personal_cli_opt_in,
        timeout_ms: req.timeout_ms,
    };
    {
        let active = state.active_runs.lock().await;
        if active.contains_key(&h_req.run_id) {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "error": format!("run '{}' is already active", h_req.run_id)
                })),
            )
                .into_response();
        }
    }
    let (ev_tx, mut ev_rx) = mpsc::channel(128);
    match start_harness_session(h_req, &roots, ev_tx).await {
        Ok(session) => {
            let run_id = session.run_id.clone();
            let engine = session.engine.clone();
            let session = Arc::new(session);
            {
                let mut active = state.active_runs.lock().await;
                if active.contains_key(&run_id) {
                    drop(active);
                    session.cancel("duplicate run_id").await;
                    return (
                        StatusCode::CONFLICT,
                        Json(serde_json::json!({
                            "error": format!("run '{run_id}' is already active")
                        })),
                    )
                        .into_response();
                }
                active.insert(run_id.clone(), session.clone());
            }
            let state_ev = state.clone();
            let rid_ev = run_id.clone();
            let sess_ev = session.clone();
            tokio::spawn(async move {
                while let Some(ev) = ev_rx.recv().await {
                    if let Ok(val) = serde_json::to_value(&ev) {
                        state_ev.emit_event("local_run_event", val);
                    }
                }
                let mut active = state_ev.active_runs.lock().await;
                if active
                    .get(&rid_ev)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &sess_ev))
                {
                    active.remove(&rid_ev);
                }
            });
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "runId": run_id,
                    "engine": engine,
                    "cwd": cwd,
                    "started": true,
                })),
            )
                .into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_steer_local_run(
    State(state): State<Arc<IpcAppState>>,
    AxumPath(run_id): AxumPath<String>,
    Json(req): Json<SteerLocalRunRequest>,
) -> Response {
    let sess = state.active_runs.lock().await.get(&run_id).cloned();
    let Some(sess) = sess else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("run '{run_id}' not active") })),
        )
            .into_response();
    };
    let mode = req.mode.as_deref().unwrap_or("steer");
    match sess.steer(req.prompt, mode).await {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_cancel_local_run(
    State(state): State<Arc<IpcAppState>>,
    AxumPath(run_id): AxumPath<String>,
    Json(req): Json<Option<CancelLocalRunRequest>>,
) -> impl IntoResponse {
    let sess = state.active_runs.lock().await.remove(&run_id);
    if let Some(sess) = sess {
        let reason = req
            .and_then(|r| r.reason)
            .unwrap_or_else(|| "cancelled".to_string());
        sess.cancel(&reason).await;
        return Json(serde_json::json!({ "ok": true, "cancelled": true }));
    }
    Json(serde_json::json!({ "ok": true, "cancelled": false }))
}

async fn handle_respond_local_permission(
    State(state): State<Arc<IpcAppState>>,
    AxumPath(run_id): AxumPath<String>,
    Json(req): Json<RespondLocalPermissionRequest>,
) -> Response {
    let sess = state.active_runs.lock().await.get(&run_id).cloned();
    let Some(sess) = sess else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("run '{run_id}' not active") })),
        )
            .into_response();
    };
    let (behavior, scope) = match req.decision.as_str() {
        "allow_always" => ("allow", Some("session".to_string())),
        "allow" | "allow_once" => ("allow", Some("once".to_string())),
        _ => ("deny", None),
    };
    let resolved = sess
        .respond_permission(PermissionDecision {
            request_id: req.request_id,
            behavior: behavior.to_string(),
            option_id: None,
            scope,
            reason: req.reason,
            updated_input: None,
        })
        .await;
    Json(serde_json::json!({ "ok": resolved })).into_response()
}

#[derive(Debug, Clone, Default, Deserialize)]
struct EventsSseQuery {
    #[serde(default, alias = "afterSeq")]
    after_seq: Option<u64>,
}

fn format_sse_edge_event(ev: EdgeEvent, fallback_ring: &EdgeEventReplayRing) -> (u64, bool, Event) {
    let seq = if ev.event_seq > 0 {
        ev.event_seq
    } else {
        fallback_ring.allocate_seq()
    };
    let mut normalized = ev;
    normalized.event_seq = seq;
    let is_shutdown = normalized.kind == "shutdown";
    let kind = normalized.kind.clone();
    let data = serde_json::to_string(&normalized).unwrap_or_else(|_| "{}".to_string());
    let event = Event::default().id(seq.to_string()).event(kind).data(data);
    (seq, is_shutdown, event)
}

async fn handle_events_sse(
    State(state): State<Arc<IpcAppState>>,
    headers: HeaderMap,
    Query(query): Query<EventsSseQuery>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    let header_after_seq = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let after_seq = match (header_after_seq, query.after_seq) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    // Subscribe to live broadcast BEFORE snapshotting replay ring so zero concurrent events are lost.
    let rx = state.events_tx.subscribe();
    let replayed: VecDeque<EdgeEvent> = after_seq
        .map(|seq| VecDeque::from(state.event_replay.events_after(seq)))
        .unwrap_or_default();
    let shutdown_tok = state.shutdown.token();
    let replay_ring = state.event_replay.clone();

    let stream = futures_util::stream::unfold(
        (
            replayed,
            BroadcastStream::new(rx),
            shutdown_tok,
            replay_ring,
            after_seq.unwrap_or(0),
            false,
        ),
        |(mut pending, mut rx, tok, ring, mut last_sent_seq, ended)| async move {
            if ended {
                return None;
            }
            if let Some(ev) = pending.pop_front() {
                let (seq, is_shutdown, item) = format_sse_edge_event(ev, &ring);
                last_sent_seq = last_sent_seq.max(seq);
                return Some((
                    Ok(item),
                    (pending, rx, tok, ring, last_sent_seq, is_shutdown),
                ));
            }
            loop {
                tokio::select! {
                    biased;
                    maybe_item = rx.next() => {
                        match maybe_item {
                            Some(Ok(ev)) => {
                                if ev.event_seq > 0 && ev.event_seq <= last_sent_seq {
                                    continue;
                                }
                                let (seq, is_shutdown, item) = format_sse_edge_event(ev, &ring);
                                last_sent_seq = last_sent_seq.max(seq);
                                return Some((Ok(item), (pending, rx, tok, ring, last_sent_seq, is_shutdown)));
                            }
                            Some(Err(tokio_stream::wrappers::errors::BroadcastStreamRecvError::Lagged(skipped))) => {
                                warn!(
                                    skipped,
                                    "IPC SSE subscriber lagged; dropped older events cleanly"
                                );
                                continue;
                            }
                            None => return None,
                        }
                    }
                    _ = tok.cancelled() => return None,
                }
            }
        },
    );
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

async fn handle_resolve_server_ui_route(
    State(state): State<Arc<IpcAppState>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<ResolveUiRouteRequest>,
) -> Response {
    let server = state
        .servers
        .read()
        .await
        .iter()
        .find(|s| s.id == id)
        .cloned();
    let Some(server) = server else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "code": "SERVER_NOT_FOUND",
                "error": format!("server '{id}' is not registered")
            })),
        )
            .into_response();
    };
    let bearer = lookup_server_bearer(state.credentials.as_ref(), &server.id);
    let res = resolve_server_ui_route(
        &server,
        bearer.as_deref(),
        req.cookie_header.as_deref(),
        req.kind,
    )
    .await;
    Json(res).into_response()
}

async fn handle_quick_capture_submit(
    State(state): State<Arc<IpcAppState>>,
    Json(req): Json<QuickCaptureSubmitRequest>,
) -> Response {
    let server = state
        .servers
        .read()
        .await
        .iter()
        .find(|s| s.id == req.server_id)
        .cloned();
    let Some(server) = server else {
        return Json(serde_json::json!({
            "ok": false,
            "errorCode": "NO_ACTIVE_SERVER",
        }))
        .into_response();
    };
    let bearer = lookup_server_bearer(state.credentials.as_ref(), &server.id);
    Json(submit_quick_capture(&server, bearer.as_deref(), req).await).into_response()
}

async fn handle_file_cache_stats(
    State(state): State<Arc<IpcAppState>>,
    Query(query): Query<FileCacheStatsQuery>,
) -> Response {
    let Some(cache_dir) = state.resolve_file_cache_dir() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "file cache directory not configured" })),
        )
            .into_response();
    };
    let max_bytes = query.max_bytes;
    match tokio::task::spawn_blocking(move || get_file_cache_stats(&cache_dir, max_bytes)).await {
        Ok(stats) => Json(stats).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("file cache stats task failed: {err}") })),
        )
            .into_response(),
    }
}

async fn handle_file_cache_clear(State(state): State<Arc<IpcAppState>>) -> Response {
    let Some(cache_dir) = state.resolve_file_cache_dir() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "file cache directory not configured" })),
        )
            .into_response();
    };
    match tokio::task::spawn_blocking(move || clear_file_cache(&cache_dir)).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("file cache clear task failed: {err}") })),
        )
            .into_response(),
    }
}

async fn handle_file_cache_download(
    State(state): State<Arc<IpcAppState>>,
    Json(req): Json<FileCacheDownloadRequest>,
) -> Response {
    let Some(cache_dir) = state.resolve_file_cache_dir() else {
        return Json(crate::desktop_ops::FileCacheDownloadResponse::fail(
            "DOWNLOAD_FAILED",
            Some("cache_dir_unavailable"),
        ))
        .into_response();
    };
    let server = state
        .servers
        .read()
        .await
        .iter()
        .find(|s| s.id == req.server_id)
        .cloned();
    let Some(server) = server else {
        return Json(crate::desktop_ops::FileCacheDownloadResponse::fail(
            "SERVER_NOT_FOUND",
            Some("server_not_registered"),
        ))
        .into_response();
    };
    let bearer = lookup_server_bearer(state.credentials.as_ref(), &server.id);
    Json(download_and_cache_file(&cache_dir, &server, bearer.as_deref(), req).await).into_response()
}

fn diagnostics_error_response(err: EdgeError) -> Response {
    let (status, code, msg) = match &err {
        EdgeError::Diagnostics { code, message } => {
            let st = match *code {
                "OFFLINE_MODE" => StatusCode::SERVICE_UNAVAILABLE,
                "CRASH_NOT_FOUND" => StatusCode::NOT_FOUND,
                "INVALID_CRASH_ID"
                | "INVALID_INPUT"
                | "INVALID_EXPORT_PATH"
                | "INVALID_INGEST_URL"
                | "INSECURE_INGEST_URL"
                | "INVALID_SCREENSHOT_BASE64" => StatusCode::BAD_REQUEST,
                "TOO_MANY_SCREENSHOTS" | "SCREENSHOT_TOO_LARGE" => StatusCode::PAYLOAD_TOO_LARGE,
                "INGEST_UNREACHABLE" | "INGEST_HTTP_ERROR" => StatusCode::BAD_GATEWAY,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (st, *code, message.clone())
        }
        other => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            other.to_string(),
        ),
    };
    (
        status,
        Json(serde_json::json!({
            "ok": false,
            "code": code,
            "error": msg,
            "message": msg,
        })),
    )
        .into_response()
}

async fn handle_get_diagnostics_preferences(State(state): State<Arc<IpcAppState>>) -> Response {
    match state.resolve_diagnostics() {
        Ok(mgr) => Json(mgr.get_preferences().await).into_response(),
        Err(err) => diagnostics_error_response(err),
    }
}

async fn handle_patch_diagnostics_preferences(
    State(state): State<Arc<IpcAppState>>,
    Json(patch): Json<DiagnosticsPreferencesPatch>,
) -> Response {
    let mgr = match state.resolve_diagnostics() {
        Ok(m) => m,
        Err(err) => return diagnostics_error_response(err),
    };
    match mgr.update_preferences(patch).await {
        Ok(prefs) => Json(prefs).into_response(),
        Err(err) => diagnostics_error_response(err),
    }
}

async fn handle_reset_diagnostics_install_id(State(state): State<Arc<IpcAppState>>) -> Response {
    let mgr = match state.resolve_diagnostics() {
        Ok(m) => m,
        Err(err) => return diagnostics_error_response(err),
    };
    match mgr.reset_install_id().await {
        Ok(prefs) => Json(prefs).into_response(),
        Err(err) => diagnostics_error_response(err),
    }
}

async fn handle_list_pending_crashes(State(state): State<Arc<IpcAppState>>) -> Response {
    let mgr = match state.resolve_diagnostics() {
        Ok(m) => m,
        Err(err) => return diagnostics_error_response(err),
    };
    match mgr.list_pending_crashes().await {
        Ok(crashes) => Json(serde_json::json!({ "crashes": crashes })).into_response(),
        Err(err) => diagnostics_error_response(err),
    }
}

async fn handle_record_crash(
    State(state): State<Arc<IpcAppState>>,
    Json(input): Json<RecordCrashInput>,
) -> Response {
    let mgr = match state.resolve_diagnostics() {
        Ok(m) => m,
        Err(err) => return diagnostics_error_response(err),
    };
    match mgr.record_crash(input).await {
        Ok(Some(crash)) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "ok": true, "recorded": true, "crash": crash })),
        )
            .into_response(),
        Ok(None) => Json(serde_json::json!({ "ok": true, "recorded": false, "crash": null }))
            .into_response(),
        Err(err) => diagnostics_error_response(err),
    }
}

async fn handle_submit_pending_crash(
    State(state): State<Arc<IpcAppState>>,
    AxumPath(id): AxumPath<String>,
    body: bytes::Bytes,
) -> Response {
    let mgr = match state.resolve_diagnostics() {
        Ok(m) => m,
        Err(err) => return diagnostics_error_response(err),
    };
    let input: SubmitCrashInput = if body.is_empty() {
        SubmitCrashInput::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                return diagnostics_error_response(EdgeError::Diagnostics {
                    code: "INVALID_INPUT",
                    message: format!("invalid crash submit JSON: {e}"),
                });
            }
        }
    };
    match mgr.submit_crash(&id, input.user_note, input.contact).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => diagnostics_error_response(err),
    }
}

async fn handle_dismiss_pending_crash(
    State(state): State<Arc<IpcAppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let mgr = match state.resolve_diagnostics() {
        Ok(m) => m,
        Err(err) => return diagnostics_error_response(err),
    };
    match mgr.dismiss_crash(&id).await {
        Ok(dismissed) => {
            Json(serde_json::json!({ "ok": true, "dismissed": dismissed })).into_response()
        }
        Err(err) => diagnostics_error_response(err),
    }
}

async fn handle_submit_feedback(
    State(state): State<Arc<IpcAppState>>,
    Json(req): Json<FeedbackRequest>,
) -> Response {
    let mgr = match state.resolve_diagnostics() {
        Ok(m) => m,
        Err(err) => return diagnostics_error_response(err),
    };
    match mgr.submit_feedback(req).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => diagnostics_error_response(err),
    }
}

async fn handle_flush_telemetry(
    State(state): State<Arc<IpcAppState>>,
    body: bytes::Bytes,
) -> Response {
    let mgr = match state.resolve_diagnostics() {
        Ok(m) => m,
        Err(err) => return diagnostics_error_response(err),
    };
    let req: TelemetryFlushRequest = if body.is_empty() {
        TelemetryFlushRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                return diagnostics_error_response(EdgeError::Diagnostics {
                    code: "INVALID_INPUT",
                    message: format!("invalid telemetry flush JSON: {e}"),
                });
            }
        }
    };
    match mgr.maybe_send_telemetry(req.counts, req.force).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => diagnostics_error_response(err),
    }
}

/// Endpoint descriptor for the platform-native IPC listener.
#[derive(Debug, Clone)]
pub enum IpcEndpoint {
    #[cfg(unix)]
    UnixSocket(PathBuf),
    #[cfg(windows)]
    NamedPipe(String),
}

/// Resolves the default Unix domain socket path for `data_dir`, automatically falling back to
/// a short UID-scoped `/tmp/fdbase-ipc-<uid>/<hash16>.sock` path when `data_dir/ipc/fdbase-edge.sock`
/// would approach the 104-byte macOS/BSD `sun_path` ceiling.
#[cfg(unix)]
pub fn resolve_default_unix_socket_path(data_dir: &std::path::Path) -> PathBuf {
    let preferred = data_dir.join("ipc").join("fdbase-edge.sock");
    if preferred.as_os_str().len() < 96 {
        return preferred;
    }
    let uid = unsafe { libc::geteuid() };
    let hash = blake3::hash(data_dir.to_string_lossy().as_bytes())
        .to_hex()
        .to_string();
    PathBuf::from(format!("/tmp/fdbase-ipc-{uid}/{}.sock", &hash[..16]))
}

/// Process-wide mutex serializing temporary `umask(0o077)` during Unix socket creation so
/// sockets are created atomically with zero group/other permissions (zero TOCTOU window before
/// `chmod 0600`) while keeping owner `+x` intact for any concurrent `mkdir` on other threads.
#[cfg(unix)]
static UDS_UMASK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(unix)]
struct UmaskGuard {
    prev: libc::mode_t,
}

#[cfg(unix)]
impl UmaskGuard {
    fn set_owner_only() -> Self {
        let prev = unsafe { libc::umask(0o077) };
        Self { prev }
    }
}

#[cfg(unix)]
impl Drop for UmaskGuard {
    fn drop(&mut self) {
        unsafe {
            libc::umask(self.prev);
        }
    }
}

/// Serves the `axum::Router` over a Unix Domain Socket (`0700` dir, `0600` socket, peer UID check)
/// until `shutdown` is cancelled.
#[cfg(unix)]
pub async fn serve_unix_ipc(
    socket_path: PathBuf,
    router: Router,
    shutdown: ShutdownController,
) -> EdgeResult<()> {
    serve_unix_ipc_with_ready(socket_path, router, shutdown, || {}).await
}

/// Same as `serve_unix_ipc`, invoking `on_ready` strictly AFTER the UDS listener has bound and
/// `0600` permissions are set (eliminating readiness-before-bind startup races).
#[cfg(unix)]
pub async fn serve_unix_ipc_with_ready<F>(
    socket_path: PathBuf,
    router: Router,
    shutdown: ShutdownController,
    on_ready: F,
) -> EdgeResult<()>
where
    F: FnOnce(),
{
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use tokio::net::UnixListener;

    let expected_uid = unsafe { libc::geteuid() };
    let bind_path = socket_path.clone();
    let listener =
        tokio::task::spawn_blocking(move || -> EdgeResult<std::os::unix::net::UnixListener> {
            if let Some(parent) = bind_path.parent() {
                // Distinguish shared sticky root-owned temp dirs (e.g. /tmp -> /private/tmp on macOS)
                // from dedicated private IPC directories (e.g. /tmp/fdbase-ipc-<uid> or <data_dir>/ipc).
                let is_sticky_system_tmp = std::fs::metadata(parent)
                    .map(|m| {
                        m.is_dir()
                            && m.uid() == 0
                            && (m.permissions().mode() & 0o1000) != 0
                            && (parent == std::path::Path::new("/tmp")
                                || parent == std::path::Path::new("/private/tmp"))
                    })
                    .unwrap_or(false);
                if !is_sticky_system_tmp {
                    ensure_private_dir(parent)?;
                    let pmeta = std::fs::symlink_metadata(parent)?;
                    if pmeta.file_type().is_symlink()
                        || !pmeta.is_dir()
                        || pmeta.uid() != expected_uid
                    {
                        return Err(EdgeError::Ipc(format!(
                            "refusing to bind IPC socket in untrusted directory '{}'",
                            parent.display()
                        )));
                    }
                }
            }
            if let Ok(smeta) = std::fs::symlink_metadata(&bind_path) {
                if smeta.file_type().is_symlink() {
                    return Err(EdgeError::Ipc(format!(
                        "refusing to unlink symlink at IPC socket path '{}'",
                        bind_path.display()
                    )));
                }
                if smeta.file_type().is_socket() || smeta.is_file() {
                    std::fs::remove_file(&bind_path)?;
                }
            }

            // Bind under serialized umask(0o077) so the socket inode is created atomically with
            // zero group/other access bits, then tighten to strict 0600 before releasing the lock.
            let std_listener = {
                let _lock = UDS_UMASK_LOCK
                    .lock()
                    .map_err(|_| EdgeError::Ipc("UDS umask mutex poisoned".to_string()))?;
                let _umask = UmaskGuard::set_owner_only();
                let listener = std::os::unix::net::UnixListener::bind(&bind_path)?;
                if let Err(err) =
                    std::fs::set_permissions(&bind_path, std::fs::Permissions::from_mode(0o600))
                        .and_then(|()| listener.set_nonblocking(true))
                {
                    let _ = std::fs::remove_file(&bind_path);
                    return Err(EdgeError::Io(err));
                }
                listener
            };
            Ok(std_listener)
        })
        .await
        .map_err(|e| EdgeError::Ipc(format!("UDS bind task failed: {e}")))??;

    let listener = UnixListener::from_std(listener)?;
    info!(path = %socket_path.display(), uid = expected_uid, "UDS IPC server listening (atomic 0600)");
    on_ready();

    let token = shutdown.token();
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CONNS));
    loop {
        tokio::select! {
            _ = token.cancelled() => break,
            accept_res = listener.accept() => {
                let (stream, _) = match accept_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(%err, "UDS accept failed");
                        continue;
                    }
                };
                // Enforce SO_PEERCRED (Linux) / getpeereid (macOS) UID equality before serving HTTP.
                match stream.peer_cred() {
                    Ok(cred) if cred.uid() == expected_uid => {}
                    Ok(cred) => {
                        warn!(peer_uid = cred.uid(), expected_uid, "rejected UDS connection from foreign UID");
                        continue;
                    }
                    Err(err) => {
                        warn!(%err, "failed to verify UDS peer_cred; dropping connection");
                        continue;
                    }
                }

                let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                    warn!(max = MAX_CONCURRENT_IPC_CONNS, "IPC connection limit reached; dropping UDS connection");
                    continue;
                };

                let svc = TowerToHyperService::new(router.clone());
                let conn_shutdown = token.clone();
                let drain_timeout = shutdown.flush_grace().clamp(
                    Duration::from_millis(200),
                    Duration::from_millis(2_000),
                );
                tokio::spawn(async move {
                    let _permit = permit;
                    let io = TokioIo::new(stream);
                    let conn = http1::Builder::new()
                        .keep_alive(true)
                        .timer(TokioTimer::new())
                        .header_read_timeout(IPC_HEADER_READ_TIMEOUT)
                        .max_buf_size(IPC_HTTP1_MAX_BUF_BYTES)
                        .serve_connection(io, svc);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        _ = conn_shutdown.cancelled() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = tokio::time::timeout(drain_timeout, conn).await;
                        }
                    }
                });
            }
        }
    }

    // Drain active IPC HTTP/SSE connections bounded by `shutdown.flush_grace()` before unlinking
    // the socket and returning, ensuring in-flight responses (including `/v1/shutdown` and SSE
    // `shutdown` frames) flush cleanly.
    let _ = tokio::time::timeout(
        shutdown.flush_grace(),
        conn_sem.acquire_many(MAX_CONCURRENT_IPC_CONNS as u32),
    )
    .await;

    let _ = tokio::fs::remove_file(&socket_path).await;
    Ok(())
}

/// Serves the `axum::Router` over a Windows Named Pipe with:
/// - `.first_pipe_instance(true)` on initial pipe creation
/// - `.pipe_mode(PipeMode::Byte)` called BEFORE `.reject_remote_clients(true)` (mitigating `RUSTSEC-2023-0001`)
/// - Custom current-user SID DACL (`SECURITY_ATTRIBUTES`) blocking all other local/remote users.
#[cfg(windows)]
pub async fn serve_windows_named_pipe_ipc(
    pipe_name: String,
    router: Router,
    shutdown: ShutdownController,
) -> EdgeResult<()> {
    serve_windows_named_pipe_ipc_with_ready(pipe_name, router, shutdown, || {}).await
}

#[cfg(windows)]
pub async fn serve_windows_named_pipe_ipc_with_ready<F>(
    pipe_name: String,
    router: Router,
    shutdown: ShutdownController,
    on_ready: F,
) -> EdgeResult<()>
where
    F: FnOnce(),
{
    use tokio::net::windows::named_pipe::{PipeMode, ServerOptions};

    let mut is_first = true;
    let mut ready_cb = Some(on_ready);
    let token = shutdown.token();
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CONNS));
    info!(%pipe_name, "Windows Named Pipe IPC server listening");

    loop {
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(is_first);
        // CRITICAL: `pipe_mode` MUST be called BEFORE `reject_remote_clients(true)` (RUSTSEC-2023-0001).
        opts.pipe_mode(PipeMode::Byte);
        opts.reject_remote_clients(true);
        is_first = false;

        let server = create_pipe_with_owner_dacl(&opts, &pipe_name)?;
        if let Some(cb) = ready_cb.take() {
            cb();
        }

        tokio::select! {
            _ = token.cancelled() => break,
            res = server.connect() => {
                if let Err(err) = res {
                    warn!(%err, "Named Pipe connect failed");
                    continue;
                }
                let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                    warn!(max = MAX_CONCURRENT_IPC_CONNS, "IPC connection limit reached; dropping Named Pipe connection");
                    continue;
                };
                let svc = TowerToHyperService::new(router.clone());
                let conn_shutdown = token.clone();
                let drain_timeout = shutdown.flush_grace().clamp(
                    Duration::from_millis(200),
                    Duration::from_millis(2_000),
                );
                tokio::spawn(async move {
                    let _permit = permit;
                    let io = TokioIo::new(server);
                    let conn = http1::Builder::new()
                        .keep_alive(true)
                        .timer(TokioTimer::new())
                        .header_read_timeout(IPC_HEADER_READ_TIMEOUT)
                        .max_buf_size(IPC_HTTP1_MAX_BUF_BYTES)
                        .serve_connection(io, svc);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        _ = conn_shutdown.cancelled() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = tokio::time::timeout(drain_timeout, conn).await;
                        }
                    }
                });
            }
        }
    }
    let _ = tokio::time::timeout(
        shutdown.flush_grace(),
        conn_sem.acquire_many(MAX_CONCURRENT_IPC_CONNS as u32),
    )
    .await;
    Ok(())
}

#[cfg(windows)]
fn create_pipe_with_owner_dacl(
    opts: &tokio::net::windows::named_pipe::ServerOptions,
    pipe_name: &str,
) -> EdgeResult<tokio::net::windows::named_pipe::NamedPipeServer> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token_handle: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle) == 0 {
            return Err(EdgeError::Ipc("OpenProcessToken failed".into()));
        }

        let mut needed: u32 = 0;
        let _ = GetTokenInformation(
            token_handle,
            TokenUser,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
        let mut buf = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            token_handle,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        );
        CloseHandle(token_handle);
        if ok == 0 {
            return Err(EdgeError::Ipc(
                "GetTokenInformation(TokenUser) failed".into(),
            ));
        }

        let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_wide: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(token_user.User.Sid, &mut sid_wide) == 0 || sid_wide.is_null() {
            return Err(EdgeError::Ipc("ConvertSidToStringSidW failed".into()));
        }

        let mut len = 0usize;
        while *sid_wide.add(len) != 0 {
            len += 1;
        }
        let sid_str = String::from_utf16_lossy(std::slice::from_raw_parts(sid_wide, len));
        LocalFree(sid_wide.cast());

        // Protected DACL granting GENERIC_ALL exclusively to the current user's SID.
        let sddl = format!("D:P(A;;GA;;;{sid_str})\0");
        let sddl_wide: Vec<u16> = sddl.encode_utf16().collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(EdgeError::Ipc(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed".into(),
            ));
        }

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let created = opts.create_with_security_attributes_raw(
            pipe_name,
            (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
        );
        LocalFree(sd);
        created.map_err(EdgeError::Io)
    }
}

/// Platform-dispatched IPC entrypoint.
pub async fn serve_ipc(
    endpoint: IpcEndpoint,
    router: Router,
    shutdown: ShutdownController,
) -> EdgeResult<()> {
    serve_ipc_with_ready(endpoint, router, shutdown, || {}).await
}

/// Platform-dispatched IPC entrypoint invoking `on_ready` strictly after the listener is bound.
pub async fn serve_ipc_with_ready<F>(
    endpoint: IpcEndpoint,
    router: Router,
    shutdown: ShutdownController,
    on_ready: F,
) -> EdgeResult<()>
where
    F: FnOnce(),
{
    match endpoint {
        #[cfg(unix)]
        IpcEndpoint::UnixSocket(path) => {
            serve_unix_ipc_with_ready(path, router, shutdown, on_ready).await
        }
        #[cfg(windows)]
        IpcEndpoint::NamedPipe(name) => {
            serve_windows_named_pipe_ipc_with_ready(name, router, shutdown, on_ready).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::EncryptedFileCredentialStore;
    use crate::watch_folder::{BoxFuture, UploadPayload, WatchUploader};
    use http_body_util::BodyExt;
    use std::io::Cursor;
    use tempfile::tempdir;
    use tower::ServiceExt;

    struct NoopUploader;
    impl WatchUploader for NoopUploader {
        fn upload<'a>(&'a self, _payload: UploadPayload) -> BoxFuture<'a, EdgeResult<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[test]
    fn handshake_validation_and_constant_time_token_check() {
        let token = "a".repeat(64);
        let line = format!(r#"{{"token":"{token}","app_version":"0.3.0","protocol_version":1}}"#);
        let mut cursor = Cursor::new(format!("{line}\n"));
        let hs = IpcHandshake::read_from_reader(&mut cursor).unwrap();
        assert_eq!(hs.app_version, "0.3.0");
        assert!(verify_ipc_token_ct(&hs.token, &token));
        assert!(!verify_ipc_token_ct(&hs.token, &"b".repeat(64)));

        // Short token must be rejected
        let mut short = Cursor::new(r#"{"token":"short","app_version":"0.3.0"}"#);
        assert!(IpcHandshake::read_from_reader(&mut short).is_err());

        // Oversized handshake line (> 16 KiB) must be rejected without unbounded allocation
        let oversized = format!(
            "{{\"token\":\"{}\",\"app_version\":\"0.3.0\"}}",
            "a".repeat((MAX_IPC_HANDSHAKE_BYTES as usize) + 128)
        );
        let mut huge_cursor = Cursor::new(oversized);
        assert!(IpcHandshake::read_from_reader(&mut huge_cursor).is_err());

        // Constant-time verification rejects empty, shorter, longer, and mismatched tokens
        assert!(!verify_ipc_token_ct("", ""));
        assert!(!verify_ipc_token_ct(&token, ""));
        assert!(!verify_ipc_token_ct(&token, &token[..32]));
        assert!(!verify_ipc_token_ct(&token, &format!("{token}x")));
    }

    #[tokio::test]
    async fn ipc_router_enforces_body_size_limit_and_bounded_sse_lag() {
        let dir = tempdir().unwrap();
        let creds = Arc::new(EncryptedFileCredentialStore::open_in_dir(dir.path()).unwrap());
        let exec = LocalTaskExecutor::new(&[], 2, None).unwrap();
        let watch = WatchFolderManager::open(dir.path(), Arc::new(NoopUploader)).unwrap();
        let (events_tx, _) = broadcast::channel(8);
        let shutdown = ShutdownController::default();
        let token = "c".repeat(64);

        let state = Arc::new(IpcAppState {
            data_dir: Some(dir.path().to_path_buf()),
            file_cache_dir: None,
            ipc_token: Zeroizing::new(token.clone()),
            app_version: "0.3.0".to_string(),
            shutdown,
            credentials: creds,
            task_executor: exec,
            watch_manager: watch,
            diagnostics: Some(DiagnosticsManager::open(dir.path(), "0.3.0").unwrap()),
            compute_node: RwLock::new(None),
            compute_node_cancel: Mutex::new(None),
            local_capabilities: RwLock::new(LocalCapabilities::default()),
            node_bindings: RwLock::new(HashMap::new()),
            servers: Arc::new(RwLock::new(Vec::new())),
            active_runs: Mutex::new(HashMap::new()),
            events_tx: events_tx.clone(),
            event_replay: Arc::new(EdgeEventReplayRing::default()),
        });
        let app = build_ipc_router(state.clone(), None);

        // 1. Oversized Content-Length header rejected immediately with 413 PAYLOAD_TOO_LARGE
        let over_cl = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/v1/servers")
                    .header("Authorization", format!("Bearer {token}"))
                    .header("Content-Type", "application/json")
                    .header("Content-Length", (MAX_IPC_BODY_BYTES + 1).to_string())
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(over_cl.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // 2. Oversized actual body (without Content-Length header) rejected with 413 PAYLOAD_TOO_LARGE
        let huge_body = vec![b' '; MAX_IPC_BODY_BYTES + 64];
        let over_body = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/v1/servers")
                    .header("Authorization", format!("Bearer {token}"))
                    .header("Content-Type", "application/json")
                    .body(axum::body::Body::from(huge_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(over_body.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // 3. Slow SSE subscriber lags cleanly without blocking producers or OOMing
        let mut rx = state.events_tx.subscribe();
        for i in 0..32u64 {
            state.emit_event("burst", serde_json::json!({ "seq": i }));
        }
        assert!(matches!(
            rx.recv().await,
            Err(broadcast::error::RecvError::Lagged(_))
        ));
        // Subsequent events still arrive cleanly after lag
        let next = rx.recv().await.unwrap();
        assert_eq!(next.kind, "burst");
    }

    #[tokio::test]
    async fn ipc_router_enforces_token_and_serves_uds_http() {
        let dir = tempdir().unwrap();
        let creds = Arc::new(EncryptedFileCredentialStore::open_in_dir(dir.path()).unwrap());
        let exec = LocalTaskExecutor::new(&[], 2, None).unwrap();
        let watch = WatchFolderManager::open(dir.path(), Arc::new(NoopUploader)).unwrap();
        let (events_tx, _) = broadcast::channel(16);
        let shutdown = ShutdownController::default();
        let token = "f".repeat(64);

        let state = Arc::new(IpcAppState {
            data_dir: Some(dir.path().to_path_buf()),
            file_cache_dir: None,
            ipc_token: Zeroizing::new(token.clone()),
            app_version: "0.3.0".to_string(),
            shutdown: shutdown.clone(),
            credentials: creds,
            task_executor: exec,
            watch_manager: watch,
            diagnostics: Some(DiagnosticsManager::open(dir.path(), "0.3.0").unwrap()),
            compute_node: RwLock::new(None),
            compute_node_cancel: Mutex::new(None),
            local_capabilities: RwLock::new(LocalCapabilities::default()),
            node_bindings: RwLock::new(HashMap::new()),
            servers: Arc::new(RwLock::new(Vec::new())),
            active_runs: Mutex::new(HashMap::new()),
            events_tx,
            event_replay: Arc::new(EdgeEventReplayRing::default()),
        });
        let app = build_ipc_router(state, None);

        // /health succeeds without token
        let health_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/health")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_resp.status(), StatusCode::OK);

        // /v1/node/status rejected without token
        let unauth_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/node/status")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

        // /v1/node/status succeeds with valid Bearer token
        let auth_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/node/status")
                    .header("Authorization", format!("Bearer {token}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_resp.status(), StatusCode::OK);
        let body = auth_resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["taskExecutor"]["failClosed"], true);

        // Real UDS socket test on Unix (verifies 0600 permissions + peer_cred + HTTP over UDS)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio::net::UnixStream;

            let sock_path = dir.path().join("ipc").join("fdbase.sock");
            let server_sock = sock_path.clone();
            let server_shutdown = shutdown.clone();
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
            let server_handle = tokio::spawn(async move {
                let _ = serve_unix_ipc_with_ready(server_sock, app, server_shutdown, move || {
                    let _ = ready_tx.send(());
                })
                .await;
            });

            // Await explicit post-bind + post-0600 readiness signal (zero race vs `sock_path.exists()`).
            tokio::time::timeout(Duration::from_secs(5), ready_rx)
                .await
                .expect("UDS IPC server should become ready within 5s")
                .expect("UDS IPC ready channel should signal before closing");
            let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            let mut client = UnixStream::connect(&sock_path).await.unwrap();
            let req = format!(
                "GET /v1/servers HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let mut raw_resp = String::new();
            client.read_to_string(&mut raw_resp).await.unwrap();
            assert!(raw_resp.starts_with("HTTP/1.1 200 OK"), "got: {raw_resp}");
            assert!(raw_resp.contains(r#""servers":[]"#));

            shutdown.trigger(ShutdownReason::Manual);
            let _ = server_handle.await;
        }
    }

    #[tokio::test]
    async fn server_backed_watch_uploader_pools_http_client_per_server_id() {
        let dir = tempdir().unwrap();
        let creds = Arc::new(EncryptedFileCredentialStore::open_in_dir(dir.path()).unwrap());
        let servers = Arc::new(RwLock::new(Vec::new()));
        let uploader = ServerBackedWatchUploader::new(servers, creds);

        assert_eq!(uploader.cached_client_count().await, 0);
        let _c1 = uploader.get_or_build_client("srv-a", None).await.unwrap();
        assert_eq!(uploader.cached_client_count().await, 1);

        // Re-fetching same server_id reuses pooled client (cache size stays 1)
        let _c1_again = uploader.get_or_build_client("srv-a", None).await.unwrap();
        assert_eq!(uploader.cached_client_count().await, 1);

        // Second server gets its own pooled client
        let pin = "ab".repeat(32);
        let _c2 = uploader
            .get_or_build_client("srv-b", Some(&pin))
            .await
            .unwrap();
        assert_eq!(uploader.cached_client_count().await, 2);

        // Changing pinned SPKI for srv-b transparently replaces entry without leaking
        let pin2 = "cd".repeat(32);
        let _c2_rotated = uploader
            .get_or_build_client("srv-b", Some(&pin2))
            .await
            .unwrap();
        assert_eq!(uploader.cached_client_count().await, 2);
    }

    #[tokio::test]
    async fn start_local_run_enforces_local_cli_agents_and_arg_limit() {
        let dir = tempdir().unwrap();
        let allowed_dir = dir.path().join("workspace");
        std::fs::create_dir_all(&allowed_dir).unwrap();
        let creds = Arc::new(EncryptedFileCredentialStore::open_in_dir(dir.path()).unwrap());
        let exec =
            LocalTaskExecutor::new(&[allowed_dir.to_string_lossy().to_string()], 2, None).unwrap();
        let watch = WatchFolderManager::open(dir.path(), Arc::new(NoopUploader)).unwrap();
        let (events_tx, _) = broadcast::channel(16);
        let shutdown = ShutdownController::default();
        let token = "e".repeat(64);

        let state = Arc::new(IpcAppState {
            data_dir: Some(dir.path().to_path_buf()),
            file_cache_dir: None,
            ipc_token: Zeroizing::new(token.clone()),
            app_version: "0.3.0".to_string(),
            shutdown,
            credentials: creds,
            task_executor: exec,
            watch_manager: watch,
            diagnostics: Some(DiagnosticsManager::open(dir.path(), "0.3.0").unwrap()),
            compute_node: RwLock::new(None),
            compute_node_cancel: Mutex::new(None),
            local_capabilities: RwLock::new(LocalCapabilities::default()),
            node_bindings: RwLock::new(HashMap::new()),
            servers: Arc::new(RwLock::new(Vec::new())),
            active_runs: Mutex::new(HashMap::new()),
            events_tx,
            event_replay: Arc::new(EdgeEventReplayRing::default()),
        });
        let app = build_ipc_router(state.clone(), None);

        let post_start = |body: serde_json::Value| {
            let router = app.clone();
            let auth = format!("Bearer {token}");
            async move {
                let resp = router
                    .oneshot(
                        axum::http::Request::builder()
                            .method("POST")
                            .uri("/v1/runs/start")
                            .header("Authorization", auth)
                            .header("Content-Type", "application/json")
                            .body(axum::body::Body::from(body.to_string()))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = resp.status();
                let raw = resp.into_body().collect().await.unwrap().to_bytes();
                let json: serde_json::Value = serde_json::from_slice(&raw).unwrap_or_default();
                (status, json)
            }
        };

        // 1. Fail-closed when local_cli_agents is false -> 403 TOOL_GROUP_DISABLED
        let (st_disabled, body_disabled) = post_start(serde_json::json!({
            "runId": "run-disabled",
            "engine": "unsupported-test-engine",
            "prompt": "hello",
            "cwd": allowed_dir.to_string_lossy(),
            "args": [],
        }))
        .await;
        assert_eq!(st_disabled, StatusCode::FORBIDDEN);
        assert_eq!(body_disabled["code"], "TOOL_GROUP_DISABLED");

        // Enable local_cli_agents via IPC capabilities route
        let cap_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/v1/node/capabilities")
                    .header("Authorization", format!("Bearer {token}"))
                    .header("Content-Type", "application/json")
                    .body(axum::body::Body::from(
                        serde_json::json!({ "localCliAgents": true }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cap_resp.status(), StatusCode::OK);

        // 2. Args > 64 -> 400 BAD_REQUEST before harness start
        let too_many_args: Vec<String> = (0..65).map(|i| format!("arg-{i}")).collect();
        let (st_args, body_args) = post_start(serde_json::json!({
            "runId": "run-too-many-args",
            "engine": "unsupported-test-engine",
            "prompt": "hello",
            "cwd": allowed_dir.to_string_lossy(),
            "args": too_many_args,
        }))
        .await;
        assert_eq!(st_args, StatusCode::BAD_REQUEST);
        assert_eq!(body_args["code"], "INJECTION_BLOCKED");

        // 2b. Forbidden permission-bypass CLI flag -> 400 INJECTION_BLOCKED
        let (st_flag, body_flag) = post_start(serde_json::json!({
            "runId": "run-bad-flag",
            "engine": "unsupported-test-engine",
            "prompt": "hello",
            "cwd": allowed_dir.to_string_lossy(),
            "args": ["--dangerously-skip-permissions"],
        }))
        .await;
        assert_eq!(st_flag, StatusCode::BAD_REQUEST);
        assert_eq!(body_flag["code"], "INJECTION_BLOCKED");

        // 3. Valid args (== 64) with local_cli_agents=true passes both guards and reaches harness resolution
        let exact_max_args: Vec<String> = (0..64).map(|i| format!("arg-{i}")).collect();
        let (st_allowed, body_allowed) = post_start(serde_json::json!({
            "runId": "run-allowed-boundary",
            "engine": "unsupported-test-engine",
            "prompt": "hello",
            "cwd": allowed_dir.to_string_lossy(),
            "args": exact_max_args,
        }))
        .await;
        assert_eq!(st_allowed, StatusCode::BAD_REQUEST);
        assert_ne!(body_allowed["code"], "TOOL_GROUP_DISABLED");
        assert_ne!(body_allowed["code"], "INJECTION_BLOCKED");
        assert!(
            body_allowed["error"]
                .as_str()
                .unwrap_or_default()
                .contains("unsupported local harness engine"),
            "expected harness resolution error after passing guards, got: {body_allowed}"
        );
    }

    #[tokio::test]
    async fn ipc_diagnostics_routes_preferences_crashes_feedback_and_telemetry() {
        let mock_ingest = Router::new()
            .route(
                "/v1/crashes",
                post(|| async {
                    (
                        StatusCode::ACCEPTED,
                        Json(serde_json::json!({ "ok": true, "ticketCode": "CRASH-IPC-1" })),
                    )
                }),
            )
            .route(
                "/v1/feedback",
                post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "ok": true,
                            "feedbackId": "fb-ipc-99",
                            "ticketCode": "FDB-IPC-99"
                        })),
                    )
                }),
            )
            .route(
                "/v1/telemetry",
                post(|| async { Json(serde_json::json!({ "ok": true })) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ingest_srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_ingest).await;
        });
        let ingest_url = format!("{}://{}", "http", addr);

        let dir = tempdir().unwrap();
        let creds = Arc::new(EncryptedFileCredentialStore::open_in_dir(dir.path()).unwrap());
        let exec = LocalTaskExecutor::new(&[], 2, None).unwrap();
        let watch = WatchFolderManager::open(dir.path(), Arc::new(NoopUploader)).unwrap();
        let diag = DiagnosticsManager::open(dir.path(), "0.3.0").unwrap();
        let (events_tx, _) = broadcast::channel(16);
        let token = "d".repeat(64);

        let state = Arc::new(IpcAppState {
            data_dir: Some(dir.path().to_path_buf()),
            file_cache_dir: None,
            ipc_token: Zeroizing::new(token.clone()),
            app_version: "0.3.0".to_string(),
            shutdown: ShutdownController::default(),
            credentials: creds,
            task_executor: exec,
            watch_manager: watch,
            diagnostics: Some(diag),
            compute_node: RwLock::new(None),
            compute_node_cancel: Mutex::new(None),
            local_capabilities: RwLock::new(LocalCapabilities::default()),
            node_bindings: RwLock::new(HashMap::new()),
            servers: Arc::new(RwLock::new(Vec::new())),
            active_runs: Mutex::new(HashMap::new()),
            events_tx,
            event_replay: Arc::new(EdgeEventReplayRing::default()),
        });
        let app = build_ipc_router(state, None);

        let call = |method: &str, uri: &str, body: Option<serde_json::Value>| {
            let router = app.clone();
            let auth = format!("Bearer {token}");
            let m = method.to_string();
            let u = uri.to_string();
            async move {
                let mut req = axum::http::Request::builder()
                    .method(m.as_str())
                    .uri(u.as_str())
                    .header("Authorization", auth);
                let raw_body = if let Some(b) = body {
                    req = req.header("Content-Type", "application/json");
                    axum::body::Body::from(b.to_string())
                } else {
                    axum::body::Body::empty()
                };
                let resp = router.oneshot(req.body(raw_body).unwrap()).await.unwrap();
                let st = resp.status();
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
                (st, json)
            }
        };

        // 1. GET & PATCH /v1/diagnostics/preferences + POST /v1/diagnostics/reset-id
        let (st_p1, p1) = call("GET", "/v1/diagnostics/preferences", None).await;
        assert_eq!(st_p1, StatusCode::OK);
        assert_eq!(p1["crashReportingEnabled"], true);
        assert_eq!(p1["telemetryEnabled"], true);
        let orig_id = p1["installId"].as_str().unwrap().to_string();

        let (st_patch, p2) = call(
            "PATCH",
            "/v1/diagnostics/preferences",
            Some(serde_json::json!({ "ingestUrl": ingest_url, "offlineMode": true })),
        )
        .await;
        assert_eq!(st_patch, StatusCode::OK);
        assert_eq!(p2["offlineMode"], true);

        let (st_reset, p3) = call("POST", "/v1/diagnostics/reset-id", None).await;
        assert_eq!(st_reset, StatusCode::OK);
        assert_ne!(p3["installId"].as_str().unwrap(), orig_id);

        // 2. Record crash -> list -> offline submit blocked (503 OFFLINE_MODE)
        let (st_rec, rec) = call(
            "POST",
            "/v1/diagnostics/crashes/record",
            Some(serde_json::json!({
                "source": "electron_main",
                "message": "TypeError with Bearer top_secret_ipc_tok"
            })),
        )
        .await;
        assert_eq!(st_rec, StatusCode::CREATED);
        let cid = rec["crash"]["crashId"].as_str().unwrap().to_string();
        assert_eq!(rec["crash"]["message"], "TypeError with Bearer [REDACTED]");

        let (st_list, list) = call("GET", "/v1/diagnostics/crashes/pending", None).await;
        assert_eq!(st_list, StatusCode::OK);
        assert_eq!(list["crashes"].as_array().unwrap().len(), 1);

        let (st_off_sub, off_sub) = call(
            "POST",
            &format!("/v1/diagnostics/crashes/{cid}/submit"),
            None,
        )
        .await;
        assert_eq!(st_off_sub, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(off_sub["code"], "OFFLINE_MODE");

        // 3. Offline feedback export works; online feedback without exportPath returns 503 OFFLINE_MODE
        let (st_off_fb, off_fb) = call(
            "POST",
            "/v1/diagnostics/feedback",
            Some(serde_json::json!({ "category": "bug", "message": "offline test" })),
        )
        .await;
        assert_eq!(st_off_fb, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(off_fb["code"], "OFFLINE_MODE");

        let bundle_file = dir.path().join("ipc-offline-bundle.json");
        let (st_exp, exp) = call(
            "POST",
            "/v1/diagnostics/feedback",
            Some(serde_json::json!({
                "category": "bug",
                "message": "offline export test",
                "exportPath": bundle_file.to_string_lossy()
            })),
        )
        .await;
        assert_eq!(st_exp, StatusCode::OK);
        assert_eq!(exp["offlineExported"], true);
        assert!(bundle_file.is_file());

        // 4. Switch online -> submit crash, record + dismiss crash, submit feedback, flush telemetry
        let _ = call(
            "PATCH",
            "/v1/diagnostics/preferences",
            Some(serde_json::json!({ "offlineMode": false })),
        )
        .await;

        let (st_sub, sub) = call(
            "POST",
            &format!("/v1/diagnostics/crashes/{cid}/submit"),
            Some(serde_json::json!({ "userNote": "reproduced on startup" })),
        )
        .await;
        assert_eq!(st_sub, StatusCode::OK);
        assert_eq!(sub["ticketCode"], "CRASH-IPC-1");

        let (_, rec2) = call(
            "POST",
            "/v1/diagnostics/crashes/record",
            Some(serde_json::json!({ "source": "edge_exit", "message": "code 1" })),
        )
        .await;
        let cid2 = rec2["crash"]["crashId"].as_str().unwrap().to_string();
        let (st_del, del) = call("DELETE", &format!("/v1/diagnostics/crashes/{cid2}"), None).await;
        assert_eq!(st_del, StatusCode::OK);
        assert_eq!(del["dismissed"], true);

        let (st_fb, fb) = call(
            "POST",
            "/v1/diagnostics/feedback",
            Some(serde_json::json!({ "category": "feature", "message": "dark theme polish" })),
        )
        .await;
        assert_eq!(st_fb, StatusCode::OK);
        assert_eq!(fb["ticketCode"], "FDB-IPC-99");

        let (st_tele, tele) = call("POST", "/v1/diagnostics/telemetry/flush", None).await;
        assert_eq!(st_tele, StatusCode::OK);
        assert_eq!(tele["sent"], true);

        ingest_srv.abort();
    }

    #[tokio::test]
    async fn ipc_events_sse_emits_monotonic_id_and_replays_after_seq_or_last_event_id() {
        let dir = tempdir().unwrap();
        let creds = Arc::new(EncryptedFileCredentialStore::open_in_dir(dir.path()).unwrap());
        let exec = LocalTaskExecutor::new(&[], 2, None).unwrap();
        let watch = WatchFolderManager::open(dir.path(), Arc::new(NoopUploader)).unwrap();
        let (events_tx, _) = broadcast::channel(32);
        let token = "a".repeat(64);
        let state = Arc::new(IpcAppState {
            data_dir: Some(dir.path().to_path_buf()),
            file_cache_dir: None,
            ipc_token: Zeroizing::new(token.clone()),
            app_version: "0.3.0".to_string(),
            shutdown: ShutdownController::default(),
            credentials: creds,
            task_executor: exec,
            watch_manager: watch,
            diagnostics: None,
            compute_node: RwLock::new(None),
            compute_node_cancel: Mutex::new(None),
            local_capabilities: RwLock::new(LocalCapabilities::default()),
            node_bindings: RwLock::new(HashMap::new()),
            servers: Arc::new(RwLock::new(Vec::new())),
            active_runs: Mutex::new(HashMap::new()),
            events_tx,
            event_replay: Arc::new(EdgeEventReplayRing::new(16)),
        });
        let app = build_ipc_router(state.clone(), None);

        state.emit_event("compute_node_state", serde_json::json!({ "step": 1 }));
        state.emit_event("local_run_event", serde_json::json!({ "step": 2 }));
        state.emit_event("meeting_detected", serde_json::json!({ "step": 3 }));
        state.emit_event("shutdown", serde_json::json!({ "reason": "test" }));

        // Reconnect using Last-Event-ID: 1 -> replays events 2, 3, and 4 (shutdown ends stream)
        let resp_hdr = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/events")
                    .header("Authorization", format!("Bearer {token}"))
                    .header("Last-Event-ID", "1")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_hdr.status(), StatusCode::OK);
        let raw_hdr = String::from_utf8(
            resp_hdr
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(
            !raw_hdr.contains("id: 1\n"),
            "event #1 must not be replayed: {raw_hdr}"
        );
        assert!(raw_hdr.contains("id: 2\n"), "missing id: 2 in {raw_hdr}");
        assert!(raw_hdr.contains("id: 3\n"), "missing id: 3 in {raw_hdr}");
        assert!(raw_hdr.contains("id: 4\n"), "missing id: 4 in {raw_hdr}");

        // Reconnect using ?after_seq=2 -> replays only events 3 and 4
        let resp_q = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/events?after_seq=2")
                    .header("Authorization", format!("Bearer {token}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_q.status(), StatusCode::OK);
        let raw_q = String::from_utf8(
            resp_q
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(
            !raw_q.contains("id: 2\n"),
            "event #2 must not be replayed: {raw_q}"
        );
        assert!(raw_q.contains("id: 3\n"), "missing id: 3 in {raw_q}");
        assert!(raw_q.contains("id: 4\n"), "missing id: 4 in {raw_q}");
    }
}
