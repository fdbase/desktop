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
use std::io::BufReader;
use std::path::PathBuf;
use std::sync::Arc;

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

use edge_audio::{AudioEngine, StartCaptureRequest};
use edge_core::compute_node::LocalCapabilities;
use edge_core::credentials::HybridCredentialStore;
use edge_core::discovery::default_edge_data_dir;
use edge_core::ipc::{
    EdgeEvent, IPC_PROTOCOL_VERSION, IpcAppState, IpcEndpoint, IpcHandshake,
    ServerBackedWatchUploader, build_ipc_router, load_persisted_bindings, load_persisted_servers,
    serve_ipc,
};
#[cfg(unix)]
use edge_core::ipc::resolve_default_unix_socket_path;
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
        .route("/spool/{server_id}", get(handle_audio_spool_list))
        .route("/spool/{server_id}/{id}", delete(handle_audio_spool_delete))
        .with_state(audio)
}

async fn handle_audio_devices(State(audio): State<Arc<AudioEngine>>) -> Response {
    match audio.list_devices() {
        Ok(devices) => Json(serde_json::json!({ "devices": devices })).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": err.to_string() })),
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
    match audio.spool().list(&server_id) {
        Ok(entries) => Json(serde_json::json!({ "entries": entries })).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_audio_spool_delete(
    State(audio): State<Arc<AudioEngine>>,
    AxumPath((server_id, id)): AxumPath<(String, String)>,
) -> Response {
    match audio.spool().delete(&server_id, &id) {
        Ok(deleted) => Json(serde_json::json!({ "deleted": deleted })).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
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

    // Arm Defense Lines 2 & 3: macOS kqueue / getppid parent exit watchdog + OS signal handlers
    shutdown.spawn_parent_exit_watcher();
    shutdown.spawn_signal_handlers();

    // 2. Initialize edge-core + edge-audio subsystems with real Space VFS uploader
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

    // 3. Bridge real-time edge-audio RMS/VAD/TCC-silence frames into /v1/events SSE stream
    {
        let mut level_rx = audio_engine.subscribe_levels();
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

    // Emit single-line JSON readiness announcement on stdout for the desktop shell launcher.
    println!(
        "{}",
        serde_json::json!({
            "ready": true,
            "ipc": ipc_display,
            "protocol_version": IPC_PROTOCOL_VERSION,
            "app_version": handshake.app_version,
            "sidecar_version": env!("CARGO_PKG_VERSION"),
        })
    );

    info!(ipc = %ipc_display, "fdbase-edge sidecar ready");
    if let Err(err) = serve_ipc(endpoint, app, shutdown.clone()).await {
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
    Ok(())
}
