//! `fdbase-edge`: Full FDBase Desktop native Rust sidecar combining `edge-core` + `edge-audio`.
//!
//! Startup contract:
//! 1. Reads first-line JSON handshake from `stdin`:
//!    `{"token":"<256-bit-hex>","app_version":"0.3.0","protocol_version":1}`
//! 2. Arms 3-line orphan-process defense (stdin EOF blocking thread, macOS `kqueue`/`getppid()`,
//!    OS signals + `/v1/shutdown` IPC endpoint).
//! 3. Mounts full local IPC control API (`/health`, `/v1/shutdown`, `/v1/servers/*`, `/v1/node/*`,
//!    `/v1/watch/*`, `/v1/audio/*`, `/v1/events` SSE) over native UDS (`0600` + peer UID check)
//!    or Windows Named Pipe (current-user SID DACL + `RUSTSEC-2023-0001` safe ordering).
//! 4. Streams live `edge-audio` RMS/dBFS/VAD/TCC-silence telemetry over `/v1/events` SSE.

use std::collections::HashMap;
use std::io::{BufReader, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use clap::Parser;
use tokio::sync::{Mutex, RwLock, broadcast};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use edge_audio::meeting_detector::MeetingPresenceTracker;
use edge_audio::{AudioEngine, StartCaptureRequest};
use edge_core::compute_node::LocalCapabilities;
use edge_core::credentials::HybridCredentialStore;
use edge_core::diagnostics::{DiagnosticsManager, install_panic_hook};
use edge_core::discovery::default_edge_data_dir;
#[cfg(unix)]
use edge_core::ipc::resolve_default_unix_socket_path;
use edge_core::ipc::{
    EdgeEvent, IPC_PROTOCOL_VERSION, IpcAppState, IpcEndpoint, IpcHandshake,
    ServerBackedWatchUploader, build_ipc_router, load_persisted_bindings, load_persisted_servers,
    serve_ipc_with_ready,
};
use edge_core::lifecycle::ShutdownController;
use edge_core::task_executor::LocalTaskExecutor;
use edge_core::tls::ensure_ring_crypto_provider;
use edge_core::watch_folder::WatchFolderManager;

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

/// Builds the `/v1/audio/*` Axum router backed by `edge_audio::AudioEngine`.
fn build_audio_router(audio: Arc<AudioEngine>) -> Router {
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
        .with_state(audio)
}

async fn handle_audio_devices(State(audio): State<Arc<AudioEngine>>) -> Response {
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

async fn handle_audio_status(State(audio): State<Arc<AudioEngine>>) -> impl IntoResponse {
    Json(audio.status().await)
}

async fn handle_audio_start(
    State(audio): State<Arc<AudioEngine>>,
    Json(req): Json<StartCaptureRequest>,
) -> Response {
    match audio.start_capture(req).await {
        Ok(snap) => (StatusCode::CREATED, Json(snap)).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_audio_stop(State(audio): State<Arc<AudioEngine>>) -> Response {
    match audio.stop_capture().await {
        Ok(res) => Json(res).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_audio_spool_list(
    State(audio): State<Arc<AudioEngine>>,
    AxumPath(server_id): AxumPath<String>,
) -> Response {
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
    State(audio): State<Arc<AudioEngine>>,
    AxumPath((server_id, id)): AxumPath<(String, String)>,
) -> Response {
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

async fn handle_meeting_sessions(State(audio): State<Arc<AudioEngine>>) -> Response {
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
    State(audio): State<Arc<AudioEngine>>,
    AxumPath((server_id, id)): AxumPath<(String, String)>,
    body: Option<Json<serde_json::Value>>,
) -> Response {
    let target_ms = body
        .as_ref()
        .and_then(|Json(v)| v.get("targetMs").and_then(|x| x.as_u64()));
    let max_ms = body
        .as_ref()
        .and_then(|Json(v)| v.get("maxMs").and_then(|x| x.as_u64()));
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
    let audio_engine = AudioEngine::new(data_dir.join("recordings"))?;
    let (events_tx, _) = broadcast::channel::<EdgeEvent>(256);

    // 3. Bridge real-time edge-audio RMS/VAD/TCC-silence frames and streaming FLAC segments into /v1/events SSE
    {
        let mut level_rx = audio_engine.subscribe_levels();
        let mut seg_rx = audio_engine.subscribe_segments();
        let ev_tx = events_tx.clone();
        let tok = shutdown.token();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tok.cancelled() => break,
                    item = level_rx.recv() => {
                        match item {
                            Ok(frame) => {
                                if let Ok(val) = serde_json::to_value(&frame) {
                                    let _ = ev_tx.send(EdgeEvent::new("audio_level", val));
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
                                    let _ = ev_tx.send(EdgeEvent::new("audio_segment_ready", val));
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
                                let _ = ev_tx.send(EdgeEvent::new("meeting_detected", val));
                            }
                        }
                    }
                }
            }
        });
    }

    let state = Arc::new(IpcAppState {
        data_dir: Some(data_dir.clone()),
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
    });

    let audio_router = build_audio_router(audio_engine.clone());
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
    use edge_audio::capture::CaptureMode;
    use edge_audio::spool::SaveSpooledAudioParams;
    use edge_core::credentials::EncryptedFileCredentialStore;
    use edge_core::watch_folder::{BoxFuture, UploadPayload, WatchUploader};
    use http_body_util::BodyExt;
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

    fn build_test_app(dir: &std::path::Path, token: &str) -> (Router, Arc<AudioEngine>) {
        let creds = Arc::new(EncryptedFileCredentialStore::open_in_dir(dir).unwrap());
        let exec = LocalTaskExecutor::new(&[], 2, None).unwrap();
        let watch = WatchFolderManager::open(dir, Arc::new(NoopUploader)).unwrap();
        let audio = AudioEngine::new(dir.join("recordings")).unwrap();
        let (events_tx, _) = broadcast::channel(16);
        let state = Arc::new(IpcAppState {
            data_dir: Some(dir.to_path_buf()),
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
        });
        let audio_router = build_audio_router(audio.clone());
        (build_ipc_router(state, Some(audio_router)), audio)
    }

    #[test]
    fn cli_parses_defaults_and_all_flags() {
        let def = Cli::try_parse_from(["fdbase-edge"]).unwrap();
        assert!(def.data_dir.is_none());
        assert!(def.ipc_path.is_none());
        assert!(!def.no_stdin_handshake);
        assert!(!def.file_keystore);

        let full = Cli::try_parse_from([
            "fdbase-edge",
            "--data-dir",
            "/tmp/edge-test",
            "--ipc-path",
            "/tmp/edge.sock",
            "--no-stdin-handshake",
            "--file-keystore",
        ])
        .unwrap();
        assert_eq!(full.data_dir, Some(PathBuf::from("/tmp/edge-test")));
        assert_eq!(full.ipc_path.as_deref(), Some("/tmp/edge.sock"));
        assert!(full.no_stdin_handshake);
        assert!(full.file_keystore);

        assert!(Cli::try_parse_from(["fdbase-edge", "--unknown-flag"]).is_err());
    }

    #[tokio::test]
    async fn audio_router_requires_ipc_auth_and_serves_status_devices_stop_and_spool() {
        let dir = tempdir().unwrap();
        let token = "e".repeat(64);
        let (app, audio) = build_test_app(dir.path(), &token);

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
        let (app, _) = build_test_app(dir.path(), &token);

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
        let (app, audio) = build_test_app(dir.path(), &token);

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
}
