//! `fdbase-edge`: Full FDBase Desktop native Rust sidecar combining `edge-core` + `edge-audio`.
//!
//! Startup contract:
//! 1. Reads first-line JSON handshake from `stdin`:
//!    `{"token":"<256-bit-hex>","app_version":"0.3.0","protocol_version":1}`
//! 2. Arms 3-line orphan-process defense (stdin EOF blocking thread, macOS `kqueue`/`getppid()`,
//!    OS signals + `/v1/shutdown` IPC endpoint).
//! 3. Mounts full local IPC control API (`/health`, `/v1/shutdown`, `/v1/servers/*`, `/v1/node/*`,
//!    `/v1/watch/*`, `/v1/file-cache/*`, `/v1/quick-capture/*`, `/v1/audio/*`, `/v1/events` SSE)
//!    over native UDS (`0600` + peer UID check) or Windows Named Pipe.
//! 4. Streams live `edge-audio` RMS/dBFS/VAD/TCC-silence telemetry over `/v1/events` SSE with
//!    monotonic sequence IDs and bounded replay ring.

use std::collections::HashMap;
use std::fs;
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use clap::Parser;
use reqwest::header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock, broadcast};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;
use zeroize::Zeroizing;

use edge_audio::meeting_detector::MeetingPresenceTracker;
use edge_audio::{AudioChannelLayout, AudioEngine, RecordingConsentMode, StartCaptureRequest};
use edge_core::compute_node::LocalCapabilities;
use edge_core::credentials::HybridCredentialStore;
use edge_core::desktop_ops::{
    UiTargetKind, attach_server_auth_and_origin, build_same_origin_http_client, fetch_ui_manifest,
    is_origin_mismatch_error, is_same_server_origin, lookup_server_bearer, resolve_same_origin_url,
    resolve_ui_manifest_target,
};
use edge_core::diagnostics::{DiagnosticsManager, install_panic_hook};
use edge_core::discovery::default_edge_data_dir;
#[cfg(unix)]
use edge_core::ipc::resolve_default_unix_socket_path;
use edge_core::ipc::{
    EdgeEvent, EdgeEventReplayRing, IPC_PROTOCOL_VERSION, IpcAppState, IpcEndpoint, IpcHandshake,
    ServerBackedWatchUploader, ServerProfile, build_ipc_router, load_persisted_bindings,
    load_persisted_servers, serve_ipc_with_ready,
};
use edge_core::lifecycle::ShutdownController;
use edge_core::task_executor::{LocalTaskExecutor, is_path_within_root};
use edge_core::tls::ensure_ring_crypto_provider;
use edge_core::watch_folder::WatchFolderManager;

pub const DEFAULT_AUDIO_CHUNK_THRESHOLD_BYTES: u64 = 60 * 1024 * 1024; // 60 MiB
const AUDIO_UPLOAD_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Parser)]
#[command(
    name = "fdbase-edge",
    version,
    about = "FDBase Desktop native Rust sidecar (edge-core + edge-audio)"
)]
struct Cli {
    /// Override sidecar data directory
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Override local file cache directory (defaults to <data_dir>/file-cache)
    #[arg(long)]
    file_cache_dir: Option<PathBuf>,

    /// Explicit IPC socket path (Unix) or Named Pipe path (Windows)
    #[arg(long)]
    ipc_path: Option<String>,

    /// Skip stdin handshake line and read token from FDBASE_IPC_TOKEN env (dev/testing only)
    #[arg(long, default_value_t = false)]
    no_stdin_handshake: bool,

    /// Prefer AES-256-GCM 0600 encrypted file fallback over OS keyring
    #[arg(long, default_value_t = false)]
    file_keystore: bool,
}

#[derive(Clone)]
struct AudioRouterState {
    audio: Arc<AudioEngine>,
    ipc: Arc<IpcAppState>,
    recordings_dir: PathBuf,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RetrySpooledAudioRequest {
    chunk_threshold_bytes: Option<u64>,
    cookie_header: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RetrySpooledAudioResponse {
    ok: bool,
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    meeting: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    segments_uploaded: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw_detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    missing_plugin_slug: Option<String>,
}

impl RetrySpooledAudioResponse {
    fn fail(
        id: impl Into<String>,
        code: &str,
        detail: Option<&str>,
        missing_slug: Option<&str>,
    ) -> Self {
        Self {
            ok: false,
            id: id.into(),
            meeting: None,
            segments_uploaded: None,
            error_code: Some(code.to_string()),
            raw_detail: detail.map(ToString::to_string),
            missing_plugin_slug: missing_slug.map(ToString::to_string),
        }
    }
}

/// Builds the `/v1/audio/*` Axum router backed by `edge_audio::AudioEngine` and `IpcAppState`.
fn build_audio_router(
    audio: Arc<AudioEngine>,
    ipc: Arc<IpcAppState>,
    recordings_dir: PathBuf,
) -> Router {
    let router_state = AudioRouterState {
        audio,
        ipc,
        recordings_dir,
    };
    Router::new()
        .route("/devices", get(handle_audio_devices))
        .route("/status", get(handle_audio_status))
        .route("/start", post(handle_audio_start))
        .route("/stop", post(handle_audio_stop))
        .route("/meeting-sessions", get(handle_meeting_sessions))
        .route("/spool/{server_id}", get(handle_audio_spool_list))
        .route("/spool/{server_id}/{id}", delete(handle_audio_spool_delete))
        .route(
            "/spool/{server_id}/{id}/segments",
            post(handle_audio_spool_segments),
        )
        .route(
            "/spool/{server_id}/{id}/retry",
            post(handle_audio_spool_retry),
        )
        .with_state(router_state)
}

async fn handle_audio_devices(State(st): State<AudioRouterState>) -> Response {
    let audio = st.audio;
    match tokio::task::spawn_blocking(move || audio.list_devices()).await {
        Ok(Ok(devices)) => Json(serde_json::json!({ "devices": devices })).into_response(),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("audio devices task failed: {err}") })),
        )
            .into_response(),
    }
}

async fn handle_audio_status(State(st): State<AudioRouterState>) -> impl IntoResponse {
    Json(st.audio.status().await)
}

async fn handle_audio_start(
    State(st): State<AudioRouterState>,
    Json(req): Json<StartCaptureRequest>,
) -> Response {
    match st.audio.start_capture(req).await {
        Ok(snap) => (StatusCode::CREATED, Json(snap)).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_audio_stop(State(st): State<AudioRouterState>) -> Response {
    match st.audio.stop_capture().await {
        Ok(res) => Json(res).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_audio_spool_list(
    State(st): State<AudioRouterState>,
    AxumPath(server_id): AxumPath<String>,
) -> Response {
    let audio = st.audio;
    match tokio::task::spawn_blocking(move || audio.spool().list(&server_id)).await {
        Ok(Ok(entries)) => Json(serde_json::json!({ "entries": entries })).into_response(),
        Ok(Err(err)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("audio spool list task failed: {err}") })),
        )
            .into_response(),
    }
}

async fn handle_audio_spool_delete(
    State(st): State<AudioRouterState>,
    AxumPath((server_id, id)): AxumPath<(String, String)>,
) -> Response {
    let audio = st.audio;
    match tokio::task::spawn_blocking(move || audio.spool().delete(&server_id, &id)).await {
        Ok(Ok(deleted)) => Json(serde_json::json!({ "deleted": deleted })).into_response(),
        Ok(Err(err)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("audio spool delete task failed: {err}") })),
        )
            .into_response(),
    }
}

async fn handle_meeting_sessions(State(st): State<AudioRouterState>) -> Response {
    let audio = st.audio;
    match tokio::task::spawn_blocking(move || audio.detect_meeting_sessions()).await {
        Ok(Ok(sessions)) => Json(serde_json::json!({
            "sessions": sessions,
            "autoRecordStarted": false,
        }))
        .into_response(),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("meeting session scan failed: {err}") })),
        )
            .into_response(),
    }
}

async fn handle_audio_spool_segments(
    State(st): State<AudioRouterState>,
    AxumPath((server_id, id)): AxumPath<(String, String)>,
    body: Option<Json<serde_json::Value>>,
) -> Response {
    let target_ms = body
        .as_ref()
        .and_then(|Json(v)| v.get("targetMs").and_then(|x| x.as_u64()));
    let max_ms = body
        .as_ref()
        .and_then(|Json(v)| v.get("maxMs").and_then(|x| x.as_u64()));
    let audio = st.audio;
    match tokio::task::spawn_blocking(move || {
        audio.chunk_spooled_recording(&server_id, &id, target_ms, max_ms)
    })
    .await
    {
        Ok(Ok(segments)) => Json(serde_json::json!({ "segments": segments })).into_response(),
        Ok(Err(err)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(
                serde_json::json!({ "error": format!("audio spool chunking task failed: {err}") }),
            ),
        )
            .into_response(),
    }
}

fn open_regular_file_nofollow(path: &Path) -> std::io::Result<(fs::File, u64)> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok((file, meta.len()))
}

fn stream_file_body(std_file: fs::File) -> reqwest::Body {
    let file = tokio::fs::File::from_std(std_file);
    let stream = futures_util::stream::unfold(file, |mut f| async move {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 64 * 1024];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((
                    Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(buf)),
                    f,
                ))
            }
            Err(err) => Some((Err(err), f)),
        }
    });
    reqwest::Body::wrap_stream(stream)
}

enum MultipartStreamPhase {
    Prefix,
    File,
    Suffix,
    Done,
}

fn build_streaming_multipart_body(
    std_file: fs::File,
    file_len: u64,
    file_name: &str,
    file_mime: &str,
    fields: &[(&str, String)],
) -> (reqwest::Body, String, u64) {
    let boundary = format!("----fdbaseEdgeBoundary{}", Uuid::new_v4().simple());
    let safe_fname = file_name.replace(['"', '\r', '\n'], "_");
    let safe_mime = file_mime.replace(['\r', '\n'], "");

    let mut prefix = Vec::with_capacity(512);
    let _ = write!(
        &mut prefix,
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{safe_fname}\"\r\nContent-Type: {safe_mime}\r\n\r\n"
    );

    let mut suffix = Vec::with_capacity(512);
    suffix.extend_from_slice(b"\r\n");
    for (k, v) in fields {
        let safe_k = k.replace(['"', '\r', '\n'], "_");
        let _ = write!(
            &mut suffix,
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{safe_k}\"\r\n\r\n{v}\r\n"
        );
    }
    let _ = write!(&mut suffix, "--{boundary}--\r\n");

    let total_len = (prefix.len() as u64)
        .saturating_add(file_len)
        .saturating_add(suffix.len() as u64);
    let content_type = format!("multipart/form-data; boundary={boundary}");
    let async_file = tokio::fs::File::from_std(std_file);

    let stream = futures_util::stream::unfold(
        (
            MultipartStreamPhase::Prefix,
            Some(bytes::Bytes::from(prefix)),
            async_file,
            Some(bytes::Bytes::from(suffix)),
        ),
        |(phase, mut pre, mut f, mut suf)| async move {
            use tokio::io::AsyncReadExt;
            match phase {
                MultipartStreamPhase::Prefix => {
                    let b = pre.take().unwrap_or_default();
                    Some((
                        Ok::<bytes::Bytes, std::io::Error>(b),
                        (MultipartStreamPhase::File, None, f, suf),
                    ))
                }
                MultipartStreamPhase::File => {
                    let mut buf = vec![0u8; 64 * 1024];
                    match f.read(&mut buf).await {
                        Ok(0) => {
                            let b = suf.take().unwrap_or_default();
                            Some((Ok(b), (MultipartStreamPhase::Done, None, f, None)))
                        }
                        Ok(n) => {
                            buf.truncate(n);
                            Some((
                                Ok(bytes::Bytes::from(buf)),
                                (MultipartStreamPhase::File, None, f, suf),
                            ))
                        }
                        Err(err) => Some((Err(err), (MultipartStreamPhase::Suffix, None, f, None))),
                    }
                }
                MultipartStreamPhase::Suffix | MultipartStreamPhase::Done => None,
            }
        },
    );

    (reqwest::Body::wrap_stream(stream), content_type, total_len)
}

#[derive(Clone)]
struct UploadSegmentSpec {
    path: PathBuf,
    filename: String,
    mime_type: String,
    segment_meta: Option<(u32, usize, u64, u64)>,
}

fn extract_ticket_stream_url(val: &serde_json::Value) -> (String, Option<String>) {
    let Some(obj) = val.as_object() else {
        return (String::new(), None);
    };
    let rel_path = obj
        .get("rel_path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    if let Some(u) = obj
        .get("stream_url")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        return (u.to_string(), rel_path);
    }
    if let Some(u) = obj
        .get("attachment")
        .and_then(|a| a.as_object())
        .and_then(|a| a.get("stream_url"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        return (u.to_string(), rel_path);
    }
    if let Some(ticket) = obj
        .get("ticket")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let encoded: String = url::form_urlencoded::byte_serialize(ticket.as_bytes()).collect();
        return (format!("/api/v1/ext/vfs-stream/{encoded}"), rel_path);
    }
    (String::new(), rel_path)
}

fn cleanup_chunk_files(chunks_dir: &Path, specs: &[UploadSegmentSpec], is_chunked: bool) {
    if !is_chunked {
        return;
    }
    for spec in specs {
        let _ = fs::remove_file(&spec.path);
    }
    let _ = fs::remove_dir(chunks_dir);
}

struct ResolveUploadTargetsArgs<'a> {
    audio: &'a Arc<AudioEngine>,
    recordings_dir: &'a Path,
    server_id: &'a str,
    id: &'a str,
    audio_path: &'a Path,
    safe_file: &'a str,
    mime: &'a str,
    stat_size: u64,
    chunk_threshold_bytes: u64,
}

type RetryFail = Box<RetrySpooledAudioResponse>;

fn resolve_upload_targets(
    args: ResolveUploadTargetsArgs<'_>,
) -> Result<(Vec<UploadSegmentSpec>, bool, PathBuf), RetryFail> {
    let ResolveUploadTargetsArgs {
        audio,
        recordings_dir,
        server_id,
        id,
        audio_path,
        safe_file,
        mime,
        stat_size,
        chunk_threshold_bytes,
    } = args;
    let chunks_root = recordings_dir.join("chunks");
    let rec_chunks_dir = chunks_root.join(id);
    if stat_size <= chunk_threshold_bytes {
        return Ok((
            vec![UploadSegmentSpec {
                path: audio_path.to_path_buf(),
                filename: safe_file.to_string(),
                mime_type: mime.to_string(),
                segment_meta: None,
            }],
            false,
            rec_chunks_dir,
        ));
    }

    let segments = audio
        .chunk_spooled_recording(server_id, id, None, None)
        .map_err(|e| {
            Box::new(RetrySpooledAudioResponse::fail(
                id,
                "UPLOAD_FAILED",
                Some(&e.to_string()),
                None,
            ))
        })?;
    if segments.is_empty() {
        return Err(Box::new(RetrySpooledAudioResponse::fail(
            id,
            "UPLOAD_FAILED",
            Some("streaming_chunker_empty"),
            None,
        )));
    }

    let total = segments.len();
    let mut specs = Vec::with_capacity(total);
    for seg in segments {
        let seg_path = PathBuf::from(&seg.path);
        let is_valid = is_path_within_root(&seg_path, &chunks_root, false)
            && fs::symlink_metadata(&seg_path)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file());
        if !is_valid {
            cleanup_chunk_files(&rec_chunks_dir, &specs, true);
            return Err(Box::new(RetrySpooledAudioResponse::fail(
                id,
                "UPLOAD_FAILED",
                Some("segment_missing"),
                None,
            )));
        }
        let seg_fname = seg_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| format!("{id}-seg-{:05}.flac", seg.segment_seq));
        let seg_mime = if seg.mime_type.trim().is_empty() {
            "audio/flac".to_string()
        } else {
            seg.mime_type
        };
        specs.push(UploadSegmentSpec {
            path: seg_path,
            filename: seg_fname,
            mime_type: seg_mime,
            segment_meta: Some((seg.segment_seq, total, seg.start_ms, seg.end_ms)),
        });
    }

    Ok((specs, true, rec_chunks_dir))
}

#[allow(clippy::too_many_arguments, clippy::result_large_err)]
async fn retry_plugin_workspace_meetings(
    client: &reqwest::Client,
    server: &ServerProfile,
    bearer: Option<&str>,
    cookie_header: Option<&str>,
    id: &str,
    slug: &str,
    title: &str,
    safe_file: &str,
    mime: &str,
    stat_size: u64,
    source_kind: &str,
    consent_mode: &str,
    retention_policy: &str,
    targets: &[UploadSegmentSpec],
    is_chunked: bool,
) -> Result<RetrySpooledAudioResponse, RetrySpooledAudioResponse> {
    let base = server.url.trim_end_matches('/');
    let create_url = format!("{base}/api/v1/ext/routes/workspace-meetings/meetings");
    let create_req = attach_server_auth_and_origin(
        client
            .post(&create_url)
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/json")
            .json(&serde_json::json!({
                "space_slug": slug,
                "title": title,
                "source": source_kind,
                "consent_ack": true,
                "consent_mode": consent_mode,
                "enable_cross_meeting_voiceprint": false,
                "retention_policy": retention_policy,
                "audio_filename": safe_file,
                "audio_mime_type": mime,
                "audio_size_bytes": stat_size,
            })),
        &server.url,
        bearer,
        cookie_header,
        true,
    );

    let create_resp = create_req.send().await.map_err(|err| {
        if is_origin_mismatch_error(&err) {
            RetrySpooledAudioResponse::fail(id, "ORIGIN_MISMATCH", None, None)
        } else {
            RetrySpooledAudioResponse::fail(id, "UPLOAD_FAILED", Some(&err.to_string()), None)
        }
    })?;
    if !is_same_server_origin(create_resp.url().as_str(), &server.url) {
        return Err(RetrySpooledAudioResponse::fail(
            id,
            "ORIGIN_MISMATCH",
            None,
            None,
        ));
    }
    let c_status = create_resp.status().as_u16();
    if c_status == 404 {
        return Err(RetrySpooledAudioResponse::fail(
            id,
            "PLUGIN_NOT_INSTALLED",
            Some("workspace_meetings_not_installed"),
            Some("workspace-meetings"),
        ));
    }
    if !create_resp.status().is_success() {
        return Err(RetrySpooledAudioResponse::fail(
            id,
            &format!("HTTP_{c_status}"),
            Some(&format!("HTTP {c_status}")),
            None,
        ));
    }

    let created_meeting = create_resp.json::<serde_json::Value>().await.ok();
    let meeting_id = created_meeting
        .as_ref()
        .and_then(|m| m.get("id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            RetrySpooledAudioResponse::fail(id, "UPLOAD_FAILED", Some("missing_meeting_id"), None)
        })?
        .to_string();

    let encoded_meeting_id: String =
        url::form_urlencoded::byte_serialize(meeting_id.as_bytes()).collect();
    let encoded_slug: String = url::form_urlencoded::byte_serialize(slug.as_bytes()).collect();
    let mut final_meeting = created_meeting;

    for (idx, spec) in targets.iter().enumerate() {
        let is_last = idx + 1 == targets.len();
        let default_rel_path = format!("meetings/{meeting_id}/{}", spec.filename);
        let ticket_url = format!(
            "{base}/api/v1/ext/routes/workspace-meetings/meetings/{encoded_meeting_id}/audio/ticket"
        );
        let ticket_req = attach_server_auth_and_origin(
            client
                .post(&ticket_url)
                .header(ACCEPT, "application/json")
                .header(CONTENT_TYPE, "application/json")
                .json(&serde_json::json!({
                    "operation": "audio_upload",
                    "rel_path": default_rel_path,
                    "mime_type": spec.mime_type,
                })),
            &server.url,
            bearer,
            cookie_header,
            true,
        );

        let mut stream_url = String::new();
        let mut resolved_rel_path = default_rel_path.clone();

        match ticket_req.send().await {
            Ok(resp) => {
                if !is_same_server_origin(resp.url().as_str(), &server.url) {
                    return Err(RetrySpooledAudioResponse::fail(
                        id,
                        "ORIGIN_MISMATCH",
                        None,
                        None,
                    ));
                }
                if resp.status().is_success()
                    && let Ok(td) = resp.json::<serde_json::Value>().await
                {
                    let (su, rp) = extract_ticket_stream_url(&td);
                    stream_url = su;
                    if let Some(r) = rp {
                        resolved_rel_path = r;
                    }
                }
            }
            Err(err) if is_origin_mismatch_error(&err) => {
                return Err(RetrySpooledAudioResponse::fail(
                    id,
                    "ORIGIN_MISMATCH",
                    None,
                    None,
                ));
            }
            Err(_) => {}
        }

        if stream_url.is_empty() {
            let host_ticket_url =
                format!("{base}/api/v1/spaces/{encoded_slug}/files/scoped-ticket");
            let host_req = attach_server_auth_and_origin(
                client
                    .post(&host_ticket_url)
                    .header(ACCEPT, "application/json")
                    .header(CONTENT_TYPE, "application/json")
                    .json(&serde_json::json!({
                        "rel_path": default_rel_path,
                        "plugin_id": "workspace-meetings",
                        "mode": "write",
                    })),
                &server.url,
                bearer,
                cookie_header,
                true,
            );
            let host_resp = host_req.send().await.map_err(|err| {
                if is_origin_mismatch_error(&err) {
                    RetrySpooledAudioResponse::fail(id, "ORIGIN_MISMATCH", None, None)
                } else {
                    RetrySpooledAudioResponse::fail(
                        id,
                        "UPLOAD_FAILED",
                        Some(&err.to_string()),
                        None,
                    )
                }
            })?;
            if !is_same_server_origin(host_resp.url().as_str(), &server.url) {
                return Err(RetrySpooledAudioResponse::fail(
                    id,
                    "ORIGIN_MISMATCH",
                    None,
                    None,
                ));
            }
            if !host_resp.status().is_success() {
                let st = host_resp.status().as_u16();
                return Err(RetrySpooledAudioResponse::fail(
                    id,
                    &format!("HTTP_{st}"),
                    Some(&format!("HTTP {st}")),
                    None,
                ));
            }
            if let Ok(hd) = host_resp.json::<serde_json::Value>().await {
                let (su, rp) = extract_ticket_stream_url(&hd);
                stream_url = su;
                if let Some(r) = rp {
                    resolved_rel_path = r;
                }
            }
        }

        if stream_url.is_empty() {
            return Err(RetrySpooledAudioResponse::fail(
                id,
                "UPLOAD_FAILED",
                Some("scoped_ticket_missing_stream_url"),
                None,
            ));
        }

        // Strict same-origin SSRF guard on server-returned stream_url
        let upload_url = resolve_same_origin_url(&stream_url, &server.url)
            .map_err(|_| RetrySpooledAudioResponse::fail(id, "ORIGIN_MISMATCH", None, None))?;

        let open_path = spec.path.clone();
        let (std_file, file_len) =
            tokio::task::spawn_blocking(move || open_regular_file_nofollow(&open_path))
                .await
                .map_err(|e| {
                    RetrySpooledAudioResponse::fail(id, "UPLOAD_FAILED", Some(&e.to_string()), None)
                })?
                .map_err(|e| {
                    RetrySpooledAudioResponse::fail(id, "UPLOAD_FAILED", Some(&e.to_string()), None)
                })?;

        let put_req = attach_server_auth_and_origin(
            client
                .put(upload_url)
                .header(CONTENT_TYPE, &spec.mime_type)
                .header(CONTENT_LENGTH, file_len)
                .body(stream_file_body(std_file)),
            &server.url,
            bearer,
            cookie_header,
            true,
        );
        let put_resp = put_req.send().await.map_err(|err| {
            if is_origin_mismatch_error(&err) {
                RetrySpooledAudioResponse::fail(id, "ORIGIN_MISMATCH", None, None)
            } else {
                RetrySpooledAudioResponse::fail(id, "UPLOAD_FAILED", Some(&err.to_string()), None)
            }
        })?;
        if !is_same_server_origin(put_resp.url().as_str(), &server.url) {
            return Err(RetrySpooledAudioResponse::fail(
                id,
                "ORIGIN_MISMATCH",
                None,
                None,
            ));
        }
        if !put_resp.status().is_success() {
            let st = put_resp.status().as_u16();
            return Err(RetrySpooledAudioResponse::fail(
                id,
                &format!("HTTP_{st}"),
                Some(&format!("HTTP {st}")),
                None,
            ));
        }

        // Explicitly invoke workspace-meetings /transcribe and require 2xx BEFORE deleting local spool
        let transcribe_url = format!(
            "{base}/api/v1/ext/routes/workspace-meetings/meetings/{encoded_meeting_id}/transcribe"
        );
        let mut transcribe_body = serde_json::json!({
            "rel_path": resolved_rel_path,
            "filename": spec.filename,
            "mime_type": spec.mime_type,
            "consent_ack": true,
            "auto_enhance": is_last,
        });
        if let Some((seg_seq, total_segs, start_ms, end_ms)) = spec.segment_meta
            && let Some(obj) = transcribe_body.as_object_mut()
        {
            obj.insert("segment_seq".to_string(), serde_json::json!(seg_seq));
            obj.insert("total_segments".to_string(), serde_json::json!(total_segs));
            obj.insert("offset_start_ms".to_string(), serde_json::json!(start_ms));
            obj.insert("offset_end_ms".to_string(), serde_json::json!(end_ms));
        }

        let tr_req = attach_server_auth_and_origin(
            client
                .post(&transcribe_url)
                .header(ACCEPT, "application/json")
                .header(CONTENT_TYPE, "application/json")
                .json(&transcribe_body),
            &server.url,
            bearer,
            cookie_header,
            true,
        );
        let tr_resp = tr_req.send().await.map_err(|err| {
            if is_origin_mismatch_error(&err) {
                RetrySpooledAudioResponse::fail(id, "ORIGIN_MISMATCH", None, None)
            } else {
                RetrySpooledAudioResponse::fail(id, "UPLOAD_FAILED", Some(&err.to_string()), None)
            }
        })?;
        if !is_same_server_origin(tr_resp.url().as_str(), &server.url) {
            return Err(RetrySpooledAudioResponse::fail(
                id,
                "ORIGIN_MISMATCH",
                None,
                None,
            ));
        }
        let tr_status = tr_resp.status().as_u16();
        if tr_status == 404 {
            return Err(RetrySpooledAudioResponse::fail(
                id,
                "PLUGIN_NOT_INSTALLED",
                Some("workspace_meetings_not_installed"),
                Some("workspace-meetings"),
            ));
        }
        if !tr_resp.status().is_success() {
            return Err(RetrySpooledAudioResponse::fail(
                id,
                &format!("HTTP_{tr_status}"),
                Some(&format!("HTTP {tr_status}")),
                None,
            ));
        }
        if let Ok(tr_json) = tr_resp.json::<serde_json::Value>().await {
            final_meeting = Some(tr_json);
        }
    }

    Ok(RetrySpooledAudioResponse {
        ok: true,
        id: id.to_string(),
        meeting: final_meeting,
        segments_uploaded: is_chunked.then_some(targets.len()),
        error_code: None,
        raw_detail: None,
        missing_plugin_slug: None,
    })
}

#[allow(clippy::too_many_arguments, clippy::result_large_err)]
async fn retry_legacy_builtin_meetings(
    client: &reqwest::Client,
    server: &ServerProfile,
    bearer: Option<&str>,
    cookie_header: Option<&str>,
    id: &str,
    slug: &str,
    title: &str,
    consent_mode: &str,
    retention_policy: &str,
    targets: &[UploadSegmentSpec],
    is_chunked: bool,
) -> Result<RetrySpooledAudioResponse, RetrySpooledAudioResponse> {
    let encoded_slug: String = url::form_urlencoded::byte_serialize(slug.as_bytes()).collect();
    // @legacy-fallback: pre-Stage-3 servers advertising builtin `meetings` in ui-manifest
    let endpoint = format!(
        "{}/api/v1/spaces/{encoded_slug}/meetings/transcribe",
        server.url.trim_end_matches('/')
    );
    let mut last_meeting: Option<serde_json::Value> = None;

    for spec in targets {
        let open_path = spec.path.clone();
        let (std_file, file_len) =
            tokio::task::spawn_blocking(move || open_regular_file_nofollow(&open_path))
                .await
                .map_err(|e| {
                    RetrySpooledAudioResponse::fail(id, "UPLOAD_FAILED", Some(&e.to_string()), None)
                })?
                .map_err(|e| {
                    RetrySpooledAudioResponse::fail(id, "UPLOAD_FAILED", Some(&e.to_string()), None)
                })?;

        let mut fields = vec![
            ("title", title.to_string()),
            ("filename", spec.filename.clone()),
            ("mime_type", spec.mime_type.clone()),
            ("source", "audio_ingest".to_string()),
            ("consent_ack", "true".to_string()),
            ("consent_mode", consent_mode.to_string()),
            ("enable_cross_meeting_voiceprint", "false".to_string()),
            ("retention_policy", retention_policy.to_string()),
            ("auto_enhance", "true".to_string()),
            ("async", "true".to_string()),
        ];
        if let Some((seg_seq, total_segs, start_ms, end_ms)) = spec.segment_meta {
            fields.push(("segment_seq", seg_seq.to_string()));
            fields.push(("total_segments", total_segs.to_string()));
            fields.push(("offset_start_ms", start_ms.to_string()));
            fields.push(("offset_end_ms", end_ms.to_string()));
        }

        let (body, content_type, total_len) = build_streaming_multipart_body(
            std_file,
            file_len,
            &spec.filename,
            &spec.mime_type,
            &fields,
        );

        let req = attach_server_auth_and_origin(
            client
                .post(&endpoint)
                .header(CONTENT_TYPE, content_type)
                .header(CONTENT_LENGTH, total_len)
                .body(body),
            &server.url,
            bearer,
            cookie_header,
            true,
        );
        let resp = req.send().await.map_err(|err| {
            if is_origin_mismatch_error(&err) {
                RetrySpooledAudioResponse::fail(id, "ORIGIN_MISMATCH", None, None)
            } else {
                RetrySpooledAudioResponse::fail(id, "UPLOAD_FAILED", Some(&err.to_string()), None)
            }
        })?;
        if !is_same_server_origin(resp.url().as_str(), &server.url) {
            return Err(RetrySpooledAudioResponse::fail(
                id,
                "ORIGIN_MISMATCH",
                None,
                None,
            ));
        }
        let st = resp.status().as_u16();
        if st == 404 {
            return Err(RetrySpooledAudioResponse::fail(
                id,
                "PLUGIN_NOT_INSTALLED",
                Some("workspace_meetings_not_installed"),
                Some("workspace-meetings"),
            ));
        }
        if !resp.status().is_success() {
            return Err(RetrySpooledAudioResponse::fail(
                id,
                &format!("HTTP_{st}"),
                Some(&format!("HTTP {st}")),
                None,
            ));
        }
        last_meeting = resp.json::<serde_json::Value>().await.ok();
    }

    Ok(RetrySpooledAudioResponse {
        ok: true,
        id: id.to_string(),
        meeting: last_meeting,
        segments_uploaded: is_chunked.then_some(targets.len()),
        error_code: None,
        raw_detail: None,
        missing_plugin_slug: None,
    })
}

async fn handle_audio_spool_retry(
    State(st): State<AudioRouterState>,
    AxumPath((server_id, raw_id)): AxumPath<(String, String)>,
    body: Option<Json<RetrySpooledAudioRequest>>,
) -> Response {
    let id = raw_id.trim().to_string();
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Json(RetrySpooledAudioResponse::fail(
            &id,
            "INVALID_INPUT",
            None,
            None,
        ))
        .into_response();
    }
    let opts = body.map(|Json(v)| v).unwrap_or_default();
    let chunk_threshold_bytes = opts
        .chunk_threshold_bytes
        .unwrap_or(DEFAULT_AUDIO_CHUNK_THRESHOLD_BYTES)
        .max(1024);

    let server = st
        .ipc
        .servers
        .read()
        .await
        .iter()
        .find(|s| s.id == server_id)
        .cloned();
    let Some(server) = server else {
        return Json(RetrySpooledAudioResponse::fail(
            &id,
            "SERVER_NOT_FOUND",
            Some("server_not_registered"),
            None,
        ))
        .into_response();
    };

    let audio_resolve = st.audio.clone();
    let srv_id_resolve = server_id.clone();
    let id_resolve = id.clone();
    let resolved = tokio::task::spawn_blocking(move || {
        let (entry, audio_path) = audio_resolve
            .spool()
            .resolve_audio_path(&srv_id_resolve, &id_resolve)?;
        let meta = fs::symlink_metadata(&audio_path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(edge_audio::AudioError::Spool(
                "spooled audio must be a regular file".to_string(),
            ));
        }
        Ok((entry, audio_path, meta.len()))
    })
    .await;

    let (entry, audio_path, stat_size) = match resolved {
        Ok(Ok(tuple)) => tuple,
        _ => {
            return Json(RetrySpooledAudioResponse::fail(
                &id,
                "SERVER_NOT_FOUND",
                Some("spooled_audio_not_found"),
                None,
            ))
            .into_response();
        }
    };

    let bearer = lookup_server_bearer(st.ipc.credentials.as_ref(), &server.id);
    let fetched =
        fetch_ui_manifest(&server, bearer.as_deref(), opts.cookie_header.as_deref()).await;
    if fetched.origin_mismatch {
        return Json(RetrySpooledAudioResponse::fail(
            &id,
            "ORIGIN_MISMATCH",
            None,
            None,
        ))
        .into_response();
    }
    let mtg = resolve_ui_manifest_target(fetched.manifest.as_ref(), UiTargetKind::Meetings);
    let use_plugin = mtg.provider == "plugin";
    let use_builtin = mtg.provider == "builtin" || fetched.status == 404 || fetched.status == 501;

    if !use_plugin && !use_builtin {
        if fetched.status >= 500 || fetched.status == 0 {
            let code = if fetched.status > 0 {
                format!("HTTP_{}", fetched.status)
            } else {
                "UPLOAD_FAILED".to_string()
            };
            let detail = if fetched.status > 0 {
                format!("HTTP {}", fetched.status)
            } else {
                "ui_manifest_unreachable".to_string()
            };
            return Json(RetrySpooledAudioResponse::fail(
                &id,
                &code,
                Some(&detail),
                None,
            ))
            .into_response();
        }
        return Json(RetrySpooledAudioResponse::fail(
            &id,
            "PLUGIN_NOT_INSTALLED",
            Some("workspace_meetings_not_installed"),
            Some("workspace-meetings"),
        ))
        .into_response();
    }

    let Ok(client) = build_same_origin_http_client(
        &server.url,
        server.pinned_cert_spki_sha256.as_deref(),
        AUDIO_UPLOAD_TIMEOUT,
    ) else {
        return Json(RetrySpooledAudioResponse::fail(
            &id,
            "UPLOAD_FAILED",
            Some("http_client_init_failed"),
            None,
        ))
        .into_response();
    };

    let slug: String = entry
        .space_slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("personal")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(64)
        .collect();
    let slug = if slug.is_empty() {
        "personal".to_string()
    } else {
        slug
    };
    let safe_file = entry.filename.clone();
    let title = if entry.title.trim().is_empty() {
        safe_file.clone()
    } else {
        entry.title.trim().to_string()
    };
    let mime = if entry.mime_type.trim().is_empty() {
        "audio/wav".to_string()
    } else {
        entry.mime_type.trim().to_string()
    };
    let consent = entry
        .consent_mode
        .unwrap_or(RecordingConsentMode::AnnouncedNotice);
    let consent_str = consent.as_str();
    let retention_policy = if consent == RecordingConsentMode::LocalPrivate {
        "burn_24h"
    } else {
        "keep"
    };
    let source_kind = if entry.channel_layout == Some(AudioChannelLayout::DualTrackLr) {
        "desktop_dual_track"
    } else {
        "audio_ingest"
    };

    let audio_for_chunks = st.audio.clone();
    let rec_dir_for_chunks = st.recordings_dir.clone();
    let srv_for_chunks = server_id.clone();
    let id_for_chunks = id.clone();
    let path_for_chunks = audio_path.clone();
    let file_for_chunks = safe_file.clone();
    let mime_for_chunks = mime.clone();
    let targets_res = tokio::task::spawn_blocking(move || {
        resolve_upload_targets(ResolveUploadTargetsArgs {
            audio: &audio_for_chunks,
            recordings_dir: &rec_dir_for_chunks,
            server_id: &srv_for_chunks,
            id: &id_for_chunks,
            audio_path: &path_for_chunks,
            safe_file: &file_for_chunks,
            mime: &mime_for_chunks,
            stat_size,
            chunk_threshold_bytes,
        })
    })
    .await;

    let (targets, is_chunked, rec_chunks_dir) = match targets_res {
        Ok(Ok(v)) => v,
        Ok(Err(err_resp)) => return Json(*err_resp).into_response(),
        Err(join_err) => {
            return Json(RetrySpooledAudioResponse::fail(
                &id,
                "UPLOAD_FAILED",
                Some(&join_err.to_string()),
                None,
            ))
            .into_response();
        }
    };

    let outcome = if use_plugin {
        retry_plugin_workspace_meetings(
            &client,
            &server,
            bearer.as_deref(),
            opts.cookie_header.as_deref(),
            &id,
            &slug,
            &title,
            &safe_file,
            &mime,
            stat_size,
            source_kind,
            consent_str,
            retention_policy,
            &targets,
            is_chunked,
        )
        .await
    } else {
        retry_legacy_builtin_meetings(
            &client,
            &server,
            bearer.as_deref(),
            opts.cookie_header.as_deref(),
            &id,
            &slug,
            &title,
            consent_str,
            retention_policy,
            &targets,
            is_chunked,
        )
        .await
    };

    // Always clean up temporary generated FLAC segments; delete original spool ONLY on 2xx success!
    let targets_cleanup = targets.clone();
    let chunks_dir_cleanup = rec_chunks_dir.clone();
    let _ = tokio::task::spawn_blocking(move || {
        cleanup_chunk_files(&chunks_dir_cleanup, &targets_cleanup, is_chunked);
    })
    .await;

    match outcome {
        Ok(ok_resp) => {
            let audio_del = st.audio.clone();
            let srv_del = server_id;
            let id_del = id;
            let _ =
                tokio::task::spawn_blocking(move || audio_del.spool().delete(&srv_del, &id_del))
                    .await;
            Json(ok_resp).into_response()
        }
        Err(err_resp) => Json(err_resp).into_response(),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    ensure_ring_crypto_provider();
    // Log diagnostics to stderr so stdout stays clean for JSON readiness signaling.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let data_dir = cli.data_dir.unwrap_or_else(default_edge_data_dir);
    // Arm synchronous redacted Rust panic persistence as early as data_dir is known.
    install_panic_hook(&data_dir, env!("CARGO_PKG_VERSION"));
    let shutdown = ShutdownController::default();

    // 1. Acquire 256-bit IPC token + app_version via stdin first-line JSON handshake
    let handshake = if cli.no_stdin_handshake {
        let token = std::env::var("FDBASE_IPC_TOKEN")
            .map_err(|_| anyhow::anyhow!("--no-stdin-handshake requires FDBASE_IPC_TOKEN env"))?;
        let hs = IpcHandshake {
            token,
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            protocol_version: IPC_PROTOCOL_VERSION,
        };
        hs.validate()?;
        hs
    } else {
        let mut stdin_reader = BufReader::new(std::io::stdin());
        let hs = IpcHandshake::read_from_reader(&mut stdin_reader)?;
        // Arm Defense Line 1: dedicated OS blocking thread monitoring remaining stdin for EOF
        shutdown.spawn_stdin_eof_watcher(stdin_reader);
        hs
    };
    install_panic_hook(&data_dir, &handshake.app_version);

    // Arm Defense Lines 2 & 3: macOS kqueue / getppid parent exit watchdog + OS signal handlers
    shutdown.spawn_parent_exit_watcher();
    shutdown.spawn_signal_handlers();

    // 2. Initialize edge-core + edge-audio subsystems with real Space VFS uploader
    let diagnostics = DiagnosticsManager::open(&data_dir, &handshake.app_version)?;
    let credentials = Arc::new(HybridCredentialStore::open(&data_dir, cli.file_keystore)?);
    let servers = Arc::new(RwLock::new(load_persisted_servers(&data_dir)));
    let node_bindings = RwLock::new(load_persisted_bindings(&data_dir));
    let task_executor = LocalTaskExecutor::new(&[], 4, None)?;
    let uploader = Arc::new(ServerBackedWatchUploader::new(
        servers.clone(),
        credentials.clone(),
    ));
    let watch_manager = WatchFolderManager::open(&data_dir, uploader)?;
    watch_manager.start_all_enabled().await;
    let recordings_dir = data_dir.join("recordings");
    let audio_engine = AudioEngine::new(&recordings_dir)?;
    let (events_tx, _) = broadcast::channel::<EdgeEvent>(256);
    let event_replay = Arc::new(EdgeEventReplayRing::default());

    // 3. Bridge real-time edge-audio RMS/VAD/TCC-silence frames and streaming FLAC segments into /v1/events SSE
    {
        let mut level_rx = audio_engine.subscribe_levels();
        let mut seg_rx = audio_engine.subscribe_segments();
        let ev_tx = events_tx.clone();
        let replay = event_replay.clone();
        let tok = shutdown.token();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tok.cancelled() => break,
                    item = level_rx.recv() => {
                        match item {
                            Ok(frame) => {
                                if let Ok(val) = serde_json::to_value(&frame) {
                                    replay.emit(&ev_tx, "audio_level", val);
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    seg = seg_rx.recv() => {
                        match seg {
                            Ok(chunk) => {
                                if let Ok(val) = serde_json::to_value(&chunk) {
                                    replay.emit(&ev_tx, "audio_segment_ready", val);
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });
    }

    // 4. Non-intrusive Tencent Meeting audio session detector (notification prompt ONLY; ZERO silent recording)
    {
        let audio_for_detect = audio_engine.clone();
        let ev_tx = events_tx.clone();
        let replay = event_replay.clone();
        let tok = shutdown.token();
        tokio::spawn(async move {
            let mut tracker = MeetingPresenceTracker::default();
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = tok.cancelled() => break,
                    _ = ticker.tick() => {
                        if audio_for_detect.status().await.active {
                            continue;
                        }
                        let engine_ref = audio_for_detect.clone();
                        let sessions = match tokio::task::spawn_blocking(move || engine_ref.detect_meeting_sessions()).await {
                            Ok(Ok(list)) => list,
                            _ => continue,
                        };
                        let newly_detected = tracker.observe(&sessions, Instant::now());
                        for sess in newly_detected {
                            if let Ok(val) = serde_json::to_value(&sess) {
                                replay.emit(&ev_tx, "meeting_detected", val);
                            }
                        }
                    }
                }
            }
        });
    }

    let state = Arc::new(IpcAppState {
        data_dir: Some(data_dir.clone()),
        file_cache_dir: cli.file_cache_dir,
        ipc_token: Zeroizing::new(handshake.token),
        app_version: handshake.app_version.clone(),
        shutdown: shutdown.clone(),
        credentials,
        task_executor,
        watch_manager: watch_manager.clone(),
        diagnostics: Some(diagnostics),
        compute_node: RwLock::new(None),
        compute_node_cancel: Mutex::new(None),
        local_capabilities: RwLock::new(LocalCapabilities::default()),
        node_bindings,
        servers,
        active_runs: Mutex::new(HashMap::new()),
        events_tx,
        event_replay,
    });

    let audio_router = build_audio_router(audio_engine.clone(), state.clone(), recordings_dir);
    let app = build_ipc_router(state.clone(), Some(audio_router));

    #[cfg(unix)]
    let (endpoint, ipc_display) = {
        let p = cli
            .ipc_path
            .map(PathBuf::from)
            .unwrap_or_else(|| resolve_default_unix_socket_path(&data_dir));
        let disp = p.to_string_lossy().to_string();
        (IpcEndpoint::UnixSocket(p), disp)
    };

    #[cfg(windows)]
    let (endpoint, ipc_display) = {
        let pipe = cli
            .ipc_path
            .unwrap_or_else(|| format!(r"\\.\pipe\fdbase-edge-{}", std::process::id()));
        (IpcEndpoint::NamedPipe(pipe.clone()), pipe)
    };

    // Emit single-line JSON readiness announcement on stdout strictly AFTER the IPC listener
    // has bound and set 0600 permissions (eliminating startup readiness-before-bind races).
    let ready_ipc = ipc_display.clone();
    let ready_app_ver = handshake.app_version.clone();
    let serve_res = serve_ipc_with_ready(endpoint, app, shutdown.clone(), move || {
        println!(
            "{}",
            serde_json::json!({
                "ready": true,
                "ipc": ready_ipc,
                "protocol_version": IPC_PROTOCOL_VERSION,
                "app_version": ready_app_ver,
                "sidecar_version": env!("CARGO_PKG_VERSION"),
            })
        );
        let _ = std::io::stdout().flush();
        info!(ipc = %ready_ipc, "fdbase-edge sidecar ready");
    })
    .await;
    if let Err(ref err) = serve_res {
        warn!(%err, "IPC server exited with error");
    }

    // Bounded 500ms graceful flush on shutdown (finalize active WAV, stop watch folders & runs)
    shutdown
        .run_bounded_flush(|| async move {
            if let Some(cancel) = state.compute_node_cancel.lock().await.take() {
                cancel.cancel();
            }
            let runs: Vec<_> = state
                .active_runs
                .lock()
                .await
                .drain()
                .map(|(_, s)| s)
                .collect();
            for sess in runs {
                sess.cancel("sidecar shutdown").await;
            }
            if audio_engine.status().await.active {
                let _ = audio_engine.stop_capture().await;
            }
            watch_manager.stop_all().await;
        })
        .await;

    info!(reason = ?shutdown.reason(), "fdbase-edge exited cleanly");
    serve_res?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::put;
    use edge_audio::capture::CaptureMode;
    use edge_audio::spool::SaveSpooledAudioParams;
    use edge_core::credentials::EncryptedFileCredentialStore;
    use edge_core::watch_folder::{BoxFuture, UploadPayload, WatchUploader};
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
    use tempfile::tempdir;
    use tower::ServiceExt;

    struct NoopUploader;
    impl WatchUploader for NoopUploader {
        fn upload<'a>(
            &'a self,
            _payload: UploadPayload,
        ) -> BoxFuture<'a, edge_core::EdgeResult<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    fn build_test_app(dir: &Path, token: &str) -> (Router, Arc<AudioEngine>, Arc<IpcAppState>) {
        let creds = Arc::new(EncryptedFileCredentialStore::open_in_dir(dir).unwrap());
        let exec = LocalTaskExecutor::new(&[], 2, None).unwrap();
        let watch = WatchFolderManager::open(dir, Arc::new(NoopUploader)).unwrap();
        let recordings_dir = dir.join("recordings");
        let audio = AudioEngine::new(&recordings_dir).unwrap();
        let (events_tx, _) = broadcast::channel(16);
        let state = Arc::new(IpcAppState {
            data_dir: Some(dir.to_path_buf()),
            file_cache_dir: Some(dir.join("file-cache")),
            ipc_token: Zeroizing::new(token.to_string()),
            app_version: "0.3.0".to_string(),
            shutdown: ShutdownController::default(),
            credentials: creds,
            task_executor: exec,
            watch_manager: watch,
            diagnostics: Some(DiagnosticsManager::open(dir, "0.3.0").unwrap()),
            compute_node: RwLock::new(None),
            compute_node_cancel: Mutex::new(None),
            local_capabilities: RwLock::new(LocalCapabilities::default()),
            node_bindings: RwLock::new(HashMap::new()),
            servers: Arc::new(RwLock::new(Vec::new())),
            active_runs: Mutex::new(HashMap::new()),
            events_tx,
            event_replay: Arc::new(EdgeEventReplayRing::default()),
        });
        let audio_router = build_audio_router(audio.clone(), state.clone(), recordings_dir);
        (
            build_ipc_router(state.clone(), Some(audio_router)),
            audio,
            state,
        )
    }

    #[test]
    fn cli_parses_defaults_and_all_flags() {
        let def = Cli::try_parse_from(["fdbase-edge"]).unwrap();
        assert!(def.data_dir.is_none());
        assert!(def.file_cache_dir.is_none());
        assert!(def.ipc_path.is_none());
        assert!(!def.no_stdin_handshake);
        assert!(!def.file_keystore);

        let full = Cli::try_parse_from([
            "fdbase-edge",
            "--data-dir",
            "/tmp/edge-test",
            "--file-cache-dir",
            "/tmp/edge-cache",
            "--ipc-path",
            "/tmp/edge.sock",
            "--no-stdin-handshake",
            "--file-keystore",
        ])
        .unwrap();
        assert_eq!(full.data_dir, Some(PathBuf::from("/tmp/edge-test")));
        assert_eq!(full.file_cache_dir, Some(PathBuf::from("/tmp/edge-cache")));
        assert_eq!(full.ipc_path.as_deref(), Some("/tmp/edge.sock"));
        assert!(full.no_stdin_handshake);
        assert!(full.file_keystore);

        assert!(Cli::try_parse_from(["fdbase-edge", "--unknown-flag"]).is_err());
    }

    #[tokio::test]
    async fn audio_router_requires_ipc_auth_and_serves_status_devices_stop_and_spool() {
        let dir = tempdir().unwrap();
        let token = "e".repeat(64);
        let (app, audio, _) = build_test_app(dir.path(), &token);

        // Unauthenticated request to /v1/audio/status -> 401
        let unauth = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/audio/status")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Authenticated GET /v1/audio/status -> 200 active=false
        let st_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/audio/status")
                    .header("Authorization", format!("Bearer {token}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(st_resp.status(), StatusCode::OK);
        let st_body: serde_json::Value =
            serde_json::from_slice(&st_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(st_body["active"], false);

        // Authenticated GET /v1/audio/devices -> 200 with devices array
        let dev_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/audio/devices")
                    .header("Authorization", format!("Bearer {token}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dev_resp.status(), StatusCode::OK);
        let dev_body: serde_json::Value =
            serde_json::from_slice(&dev_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert!(dev_body["devices"].is_array());

        // POST /v1/audio/stop when idle -> 400
        let stop_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/v1/audio/stop")
                    .header("Authorization", format!("Bearer {token}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stop_resp.status(), StatusCode::BAD_REQUEST);

        // Spool save -> GET /v1/audio/spool/{srv} -> DELETE /v1/audio/spool/{srv}/{id}
        let saved = audio
            .spool()
            .save_bytes(SaveSpooledAudioParams {
                server_id: "srv-edge",
                title: "Clip 1",
                space_slug: Some("notes".into()),
                mime_type: "audio/wav",
                bytes: b"RIFF0000WAVE",
                duration_ms: Some(500),
                capture_mode: CaptureMode::Mic,
            })
            .unwrap();

        let list_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/audio/spool/srv-edge")
                    .header("Authorization", format!("Bearer {token}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_json: serde_json::Value =
            serde_json::from_slice(&list_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(list_json["entries"].as_array().unwrap().len(), 1);
        assert_eq!(list_json["entries"][0]["id"], saved.id);

        // Path traversal on spool delete -> 400
        let bad_del = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("DELETE")
                    .uri("/v1/audio/spool/srv-edge/..evil")
                    .header("Authorization", format!("Bearer {token}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_del.status(), StatusCode::BAD_REQUEST);

        // Valid delete -> 200 deleted=true
        let ok_del = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("DELETE")
                    .uri(format!("/v1/audio/spool/srv-edge/{}", saved.id))
                    .header("Authorization", format!("Bearer {token}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_del.status(), StatusCode::OK);
        let del_json: serde_json::Value =
            serde_json::from_slice(&ok_del.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(del_json["deleted"], true);
    }

    #[tokio::test]
    async fn audio_router_rejects_invalid_spool_server_id() {
        let dir = tempdir().unwrap();
        let token = "d".repeat(64);
        let (app, _, _) = build_test_app(dir.path(), &token);

        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/audio/spool/.hidden")
                    .header("Authorization", format!("Bearer {token}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn audio_router_enforces_pipl_consent_voiceprint_and_chunks_spooled_wav() {
        let dir = tempdir().unwrap();
        let token = "c".repeat(64);
        let (app, audio, _) = build_test_app(dir.path(), &token);

        // 1. consentMode="none" MUST be rejected for audio capture
        let bad_consent = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/v1/audio/start")
                    .header("Authorization", format!("Bearer {token}"))
                    .header("Content-Type", "application/json")
                    .body(axum::body::Body::from(
                        r#"{"title":"Meet","consentMode":"none"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(bad_consent.status().is_client_error());

        // 2. enableCrossMeetingVoiceprint=true MUST be hard-rejected (PIPL redline)
        let bad_vp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/v1/audio/start")
                    .header("Authorization", format!("Bearer {token}"))
                    .header("Content-Type", "application/json")
                    .body(axum::body::Body::from(
                        r#"{"title":"Meet","consentMode":"announced_notice","enableCrossMeetingVoiceprint":true}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_vp.status(), StatusCode::BAD_REQUEST);

        // 3. GET /v1/audio/meeting-sessions returns sessions array with autoRecordStarted=false
        let mtg_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/audio/meeting-sessions")
                    .header("Authorization", format!("Bearer {token}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mtg_resp.status(), StatusCode::OK);
        let mtg_json: serde_json::Value =
            serde_json::from_slice(&mtg_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert!(mtg_json["sessions"].is_array());
        assert_eq!(mtg_json["autoRecordStarted"], false);

        // 4. POST /v1/audio/spool/{srv}/{id}/segments streams a real WAV through StreamingAudioChunker
        let wav_tmp = dir.path().join("sample.wav");
        let mut writer =
            edge_audio::recorder::CrashSafeWavWriter::create(&wav_tmp, 16_000, 1).unwrap();
        let tone: Vec<i16> = (0..16_000)
            .map(|i| (((i as f32) * 0.08).sin() * 8000.0) as i16)
            .collect();
        writer.write_i16_samples(&tone).unwrap();
        let _ = writer.finalize().unwrap();
        let wav_bytes = std::fs::read(&wav_tmp).unwrap();

        let saved = audio
            .spool()
            .save_bytes(SaveSpooledAudioParams {
                server_id: "srv-chunk",
                title: "Chunk Test",
                space_slug: Some("personal".into()),
                mime_type: "audio/wav",
                bytes: &wav_bytes,
                duration_ms: Some(1_000),
                capture_mode: CaptureMode::Mic,
            })
            .unwrap();

        let seg_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/v1/audio/spool/srv-chunk/{}/segments", saved.id))
                    .header("Authorization", format!("Bearer {token}"))
                    .header("Content-Type", "application/json")
                    .body(axum::body::Body::from(r#"{"targetMs":400,"maxMs":600}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(seg_resp.status(), StatusCode::OK);
        let seg_json: serde_json::Value =
            serde_json::from_slice(&seg_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let segs = seg_json["segments"].as_array().unwrap();
        assert!(
            segs.len() >= 2,
            "expected >=2 FLAC segments, got {}",
            segs.len()
        );
        assert_eq!(segs[0]["mimeType"], "audio/flac");
    }

    #[tokio::test]
    async fn audio_spool_retry_calls_transcribe_before_delete_and_chunks_large_plugin_audio() {
        let dir = tempdir().unwrap();
        let token = "f".repeat(64);
        let (app, audio, state) = build_test_app(dir.path(), &token);

        let transcribe_status = Arc::new(AtomicU16::new(503));
        let transcribe_calls = Arc::new(AtomicUsize::new(0));
        let put_calls = Arc::new(AtomicUsize::new(0));
        let evil_ticket = Arc::new(std::sync::Mutex::new(false));

        let tr_st = transcribe_status.clone();
        let tr_cnt = transcribe_calls.clone();
        let put_cnt = put_calls.clone();
        let evil_t = evil_ticket.clone();

        let mock_fdbase = Router::new()
            .route(
                "/api/v1/extensions/ui-manifest",
                get(|| async {
                    Json(serde_json::json!({
                        "extensions": [
                            { "slug": "workspace-meetings", "enabled": true, "capabilities": ["cap.workspace.meetings/v1"] }
                        ]
                    }))
                }),
            )
            .route(
                "/api/v1/ext/routes/workspace-meetings/meetings",
                post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({ "id": "mtg-sidecar-1", "status": "uploaded" })),
                    )
                }),
            )
            .route(
                "/api/v1/ext/routes/workspace-meetings/meetings/{id}/audio/ticket",
                post(move |Json(body): Json<serde_json::Value>| {
                    let is_evil = *evil_t.lock().unwrap();
                    async move {
                        let stream_url = if is_evil {
                            "https://evil.example/steal"
                        } else {
                            "/api/v1/ext/vfs-stream/fdft_v1.ok"
                        };
                        Json(serde_json::json!({
                            "ticket": "fdft_v1.ok",
                            "stream_url": stream_url,
                            "rel_path": body["rel_path"],
                        }))
                    }
                }),
            )
            .route(
                "/api/v1/ext/vfs-stream/{ticket}",
                put(move |raw: bytes::Bytes| {
                    let cnt = put_cnt.clone();
                    async move {
                        assert!(!raw.is_empty());
                        cnt.fetch_add(1, Ordering::SeqCst);
                        Json(serde_json::json!({ "ok": true }))
                    }
                }),
            )
            .route(
                "/api/v1/ext/routes/workspace-meetings/meetings/{id}/transcribe",
                post(move |Json(body): Json<serde_json::Value>| {
                    let st = tr_st.load(Ordering::SeqCst);
                    let cnt = tr_cnt.clone();
                    async move {
                        assert_eq!(body["consent_ack"], true);
                        assert!(body["rel_path"].as_str().unwrap().starts_with("meetings/mtg-sidecar-1/"));
                        cnt.fetch_add(1, Ordering::SeqCst);
                        let code = StatusCode::from_u16(st).unwrap();
                        if code.is_success() {
                            (
                                code,
                                Json(serde_json::json!({ "id": "mtg-sidecar-1", "status": "ready" })),
                            )
                                .into_response()
                        } else {
                            (code, "asr unavailable").into_response()
                        }
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_fdbase).await;
        });

        state.servers.write().await.push(ServerProfile {
            id: "local".into(),
            name: "Local".into(),
            url: format!("http://{addr}"),
            pinned_cert_spki_sha256: None,
            has_token: false,
            created_at: "2026-01-01T00:00:00Z".to_string(),
        });

        // Build a real 62-second WAV so >threshold chunking splits it into >= 2 FLAC segments
        let wav_tmp = dir.path().join("long.wav");
        let mut writer =
            edge_audio::recorder::CrashSafeWavWriter::create(&wav_tmp, 16_000, 1).unwrap();
        let tone: Vec<i16> = (0..(16_000 * 62))
            .map(|i| (((i as f32) * 0.05).sin() * 6000.0) as i16)
            .collect();
        writer.write_i16_samples(&tone).unwrap();
        let _ = writer.finalize().unwrap();
        let wav_bytes = std::fs::read(&wav_tmp).unwrap();

        let saved = audio
            .spool()
            .save_bytes(SaveSpooledAudioParams {
                server_id: "local",
                title: "Sidecar Retry Meeting",
                space_slug: Some("eng".into()),
                mime_type: "audio/wav",
                bytes: &wav_bytes,
                duration_ms: Some(62_000),
                capture_mode: CaptureMode::SystemAndMic,
            })
            .unwrap();

        let call_retry = |app: Router, tok: String, id: String, threshold: u64| async move {
            let resp = app
                .oneshot(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri(format!("/v1/audio/spool/local/{id}/retry"))
                        .header("Authorization", format!("Bearer {tok}"))
                        .header("Content-Type", "application/json")
                        .body(axum::body::Body::from(
                            serde_json::json!({ "chunkThresholdBytes": threshold }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            let raw = resp.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice::<serde_json::Value>(&raw).unwrap()
        };

        // 1. SSRF defense: cross-origin stream_url rejected with ORIGIN_MISMATCH, spool preserved!
        *evil_ticket.lock().unwrap() = true;
        let ssrf_res = call_retry(app.clone(), token.clone(), saved.id.clone(), 90_000_000).await;
        assert_eq!(ssrf_res["ok"], false);
        assert_eq!(ssrf_res["errorCode"], "ORIGIN_MISMATCH");
        assert_eq!(audio.spool().list("local").unwrap().len(), 1);
        *evil_ticket.lock().unwrap() = false;

        // 2. PUT succeeds (200), but /transcribe returns 503 -> MUST NOT delete local spooled audio!
        let tr_fail = call_retry(app.clone(), token.clone(), saved.id.clone(), 90_000_000).await;
        assert_eq!(tr_fail["ok"], false);
        assert_eq!(tr_fail["errorCode"], "HTTP_503");
        assert_eq!(put_calls.load(Ordering::SeqCst), 1);
        assert_eq!(transcribe_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            audio.spool().list("local").unwrap().len(),
            1,
            "local spooled audio MUST be preserved when /transcribe fails!"
        );

        // 3. /transcribe returns 200 AND chunkThresholdBytes < wav_bytes.len() -> automatic FLAC chunking in plugin mode!
        put_calls.store(0, Ordering::SeqCst);
        transcribe_calls.store(0, Ordering::SeqCst);
        transcribe_status.store(200, Ordering::SeqCst);
        let ok_res = call_retry(app.clone(), token.clone(), saved.id.clone(), 4_096).await;
        assert_eq!(ok_res["ok"], true, "expected ok=true, got {ok_res}");
        let segs_up = ok_res["segmentsUploaded"].as_u64().unwrap() as usize;
        assert!(
            segs_up >= 2,
            "expected >=2 FLAC segments uploaded in plugin mode, got {segs_up}"
        );
        assert_eq!(put_calls.load(Ordering::SeqCst), segs_up);
        assert_eq!(transcribe_calls.load(Ordering::SeqCst), segs_up);
        assert_eq!(ok_res["meeting"]["status"], "ready");
        assert_eq!(
            audio.spool().list("local").unwrap().len(),
            0,
            "local spooled audio must be deleted only after /transcribe succeeds"
        );

        srv_task.abort();
    }
}
