//! Native local IPC control plane over Tokio Unix Domain Sockets (`0700` dir, `0600` socket,
//! `SO_PEERCRED`/`getpeereid` peer UID check) and Windows Named Pipes (`first_pipe_instance(true)`,
//! `pipe_mode(Byte)` BEFORE `reject_remote_clients(true)` avoiding `RUSTSEC-2023-0001`,
//! and custom current-user SID DACL).
//!
//! Zero `interprocess` crate dependency! Serves `axum` HTTP/1.1 + SSE directly over the OS IPC stream,
//! authenticated by a 256-bit random IPC token read from the first JSON line of `stdin` with
//! constant-time comparison and `app_version` handshake verification.

use std::convert::Infallible;
use std::io::BufRead;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path as AxumPath, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::Utc;
use futures_util::StreamExt;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::{RwLock, broadcast};
use tokio_stream::wrappers::BroadcastStream;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::compute_node::{ComputeNodeClient, LocalCapabilities};
use crate::credentials::{CredentialStore, ensure_private_dir};
use crate::discovery::discover_local_intelligence;
use crate::error::{EdgeError, EdgeResult};
use crate::lifecycle::{ShutdownController, ShutdownReason};
use crate::task_executor::{LocalTaskExecutor, LocalTaskRequest};
use crate::tls::inspect_server_tls_certificate;
use crate::watch_folder::{AddWatchFolderInput, WatchFolderManager};

pub const IPC_PROTOCOL_VERSION: u32 = 1;
pub const MIN_IPC_TOKEN_LEN: usize = 32; // >= 256-bit (32 raw bytes / 64 hex chars / 43 b64url)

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
    /// Reads and validates the first JSON line from `reader` (typically locked `stdin`).
    pub fn read_from_reader<R: BufRead>(reader: &mut R) -> EdgeResult<Self> {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Err(EdgeError::Ipc(
                "stdin closed before IPC handshake line was received".to_string(),
            ));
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

/// Constant-time token verification (`subtle::ConstantTimeEq`).
pub fn verify_ipc_token_ct(expected: &str, provided: &str) -> bool {
    let a = expected.as_bytes();
    let b = provided.as_bytes();
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Event pushed over `/v1/events` SSE stream to desktop clients.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgeEvent {
    pub kind: String,
    pub timestamp: String,
    pub payload: serde_json::Value,
}

impl EdgeEvent {
    pub fn new(kind: impl Into<String>, payload: serde_json::Value) -> Self {
        Self {
            kind: kind.into(),
            timestamp: Utc::now().to_rfc3339(),
            payload,
        }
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

/// Shared state mounted inside the local IPC `axum::Router`.
pub struct IpcAppState {
    pub ipc_token: Zeroizing<String>,
    pub app_version: String,
    pub shutdown: ShutdownController,
    pub credentials: Arc<dyn CredentialStore>,
    pub task_executor: Arc<LocalTaskExecutor>,
    pub watch_manager: Arc<WatchFolderManager>,
    pub compute_node: RwLock<Option<Arc<ComputeNodeClient>>>,
    pub servers: RwLock<Vec<ServerProfile>>,
    pub events_tx: broadcast::Sender<EdgeEvent>,
}

impl IpcAppState {
    pub fn emit_event(&self, kind: impl Into<String>, payload: serde_json::Value) {
        let _ = self.events_tx.send(EdgeEvent::new(kind, payload));
    }
}

/// Builds the authenticated `axum::Router` for local IPC, optionally nesting an external
/// `/v1/audio/*` router (supplied exclusively by `fdbase-edge` so `edge-core` stays audio-free).
pub fn build_ipc_router(
    state: Arc<IpcAppState>,
    audio_router: Option<Router>,
) -> Router {
    let mut v1 = Router::new()
        .route("/shutdown", post(handle_shutdown))
        .route("/servers", get(handle_list_servers).post(handle_add_server))
        .route("/servers/{id}", delete(handle_delete_server))
        .route("/servers/inspect-cert", post(handle_inspect_cert))
        .route("/node/status", get(handle_node_status))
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
        && let Some(token) = val.strip_prefix("Bearer ").or_else(|| val.strip_prefix("bearer "))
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
    if let Some(tok) = req.api_token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Err(err) = state.credentials.set_secret(&format!("server:{id}:token"), tok) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": err.to_string() })),
            )
                .into_response();
        }
        has_token = true;
    }
    let profile = ServerProfile {
        id,
        name: req.name.trim().to_string(),
        url: req.url.trim().trim_end_matches('/').to_string(),
        pinned_cert_spki_sha256: req.pinned_cert_spki_sha256,
        has_token,
        created_at: Utc::now().to_rfc3339(),
    };
    state.servers.write().await.push(profile.clone());
    (StatusCode::CREATED, Json(profile)).into_response()
}

async fn handle_delete_server(
    State(state): State<Arc<IpcAppState>>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    let mut servers = state.servers.write().await;
    let before = servers.len();
    servers.retain(|s| s.id != id);
    let _ = state.credentials.delete_secret(&format!("server:{id}:token"));
    Json(serde_json::json!({ "deleted": servers.len() != before }))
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
    if let Some(node) = state.compute_node.read().await.as_ref() {
        node.set_local_capabilities(caps).await;
    }
    Json(serde_json::json!({ "ok": true, "localCapabilities": caps }))
}

async fn handle_set_allowed_roots(
    State(state): State<Arc<IpcAppState>>,
    Json(req): Json<SetAllowedRootsRequest>,
) -> Response {
    match state.task_executor.set_allowed_roots(&req.allowed_roots).await {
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

async fn handle_discover() -> impl IntoResponse {
    let result = discover_local_intelligence().await;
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

async fn handle_events_sse(
    State(state): State<Arc<IpcAppState>>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    let rx = state.events_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|item| async move {
        match item {
            Ok(ev) => {
                let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
                Some(Ok(Event::default().event(ev.kind).data(data)))
            }
            Err(_) => None,
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

/// Endpoint descriptor for the platform-native IPC listener.
#[derive(Debug, Clone)]
pub enum IpcEndpoint {
    #[cfg(unix)]
    UnixSocket(PathBuf),
    #[cfg(windows)]
    NamedPipe(String),
}

/// Serves the `axum::Router` over a Unix Domain Socket (`0700` dir, `0600` socket, peer UID check)
/// until `shutdown` is cancelled.
#[cfg(unix)]
pub async fn serve_unix_ipc(
    socket_path: PathBuf,
    router: Router,
    shutdown: ShutdownController,
) -> EdgeResult<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    if let Some(parent) = socket_path.parent() {
        ensure_private_dir(parent)?;
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(&socket_path);
    }

    let listener = UnixListener::bind(&socket_path)?;
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
    let expected_uid = unsafe { libc::geteuid() };
    info!(path = %socket_path.display(), uid = expected_uid, "UDS IPC server listening (0600)");

    let token = shutdown.token();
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

                let svc = TowerToHyperService::new(router.clone());
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let _ = http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                });
            }
        }
    }

    let _ = std::fs::remove_file(&socket_path);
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
    use tokio::net::windows::named_pipe::{PipeMode, ServerOptions};

    let mut is_first = true;
    let token = shutdown.token();
    info!(%pipe_name, "Windows Named Pipe IPC server listening");

    loop {
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(is_first);
        // CRITICAL: `pipe_mode` MUST be called BEFORE `reject_remote_clients(true)` (RUSTSEC-2023-0001).
        opts.pipe_mode(PipeMode::Byte);
        opts.reject_remote_clients(true);
        is_first = false;

        let server = create_pipe_with_owner_dacl(&opts, &pipe_name)?;

        tokio::select! {
            _ = token.cancelled() => break,
            res = server.connect() => {
                if let Err(err) = res {
                    warn!(%err, "Named Pipe connect failed");
                    continue;
                }
                let svc = TowerToHyperService::new(router.clone());
                tokio::spawn(async move {
                    let io = TokioIo::new(server);
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        }
    }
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
        let _ = GetTokenInformation(token_handle, TokenUser, std::ptr::null_mut(), 0, &mut needed);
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
            return Err(EdgeError::Ipc("GetTokenInformation(TokenUser) failed".into()));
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
        let created = opts.create_with_security_attributes_raw(pipe_name, (&mut sa as *mut SECURITY_ATTRIBUTES).cast());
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
    match endpoint {
        #[cfg(unix)]
        IpcEndpoint::UnixSocket(path) => serve_unix_ipc(path, router, shutdown).await,
        #[cfg(windows)]
        IpcEndpoint::NamedPipe(name) => serve_windows_named_pipe_ipc(name, router, shutdown).await,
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
        let line = format!(r#"{{"token":"{token}","app_version":"0.2.0","protocol_version":1}}"#);
        let mut cursor = Cursor::new(format!("{line}\n"));
        let hs = IpcHandshake::read_from_reader(&mut cursor).unwrap();
        assert_eq!(hs.app_version, "0.2.0");
        assert!(verify_ipc_token_ct(&hs.token, &token));
        assert!(!verify_ipc_token_ct(&hs.token, &"b".repeat(64)));

        // Short token must be rejected
        let mut short = Cursor::new(r#"{"token":"short","app_version":"0.2.0"}"#);
        assert!(IpcHandshake::read_from_reader(&mut short).is_err());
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
            ipc_token: Zeroizing::new(token.clone()),
            app_version: "0.2.0".to_string(),
            shutdown: shutdown.clone(),
            credentials: creds,
            task_executor: exec,
            watch_manager: watch,
            compute_node: RwLock::new(None),
            servers: RwLock::new(Vec::new()),
            events_tx,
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
            let server_handle = tokio::spawn(async move {
                let _ = serve_unix_ipc(server_sock, app, server_shutdown).await;
            });

            // Wait for socket to appear
            for _ in 0..50 {
                if sock_path.exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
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
}
