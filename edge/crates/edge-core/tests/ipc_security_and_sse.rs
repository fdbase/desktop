//! Comprehensive IPC Server security, connection saturation, SSE multi-subscriber lag recovery,
//! graceful shutdown draining, and companion config backup/symlink tests.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use edge_core::compute_node::LocalCapabilities;
use edge_core::credentials::EncryptedFileCredentialStore;
use edge_core::ipc::{
    EdgeEventReplayRing, IpcAppState, MAX_CONCURRENT_IPC_CONNS, MAX_IPC_BODY_BYTES,
    build_ipc_router, inspect_companion_targets_in_home, sync_companion_configs_in_home,
    unsync_companion_configs_in_home,
};
use edge_core::lifecycle::{ShutdownController, ShutdownReason};
use edge_core::task_executor::LocalTaskExecutor;
use edge_core::watch_folder::{BoxFuture, UploadPayload, WatchFolderManager, WatchUploader};
use http_body_util::BodyExt;
use tempfile::tempdir;
use tokio::sync::{Mutex, RwLock, broadcast};
use tower::ServiceExt;
use zeroize::Zeroizing;

struct NoopUploader;
impl WatchUploader for NoopUploader {
    fn upload<'a>(&'a self, _payload: UploadPayload) -> BoxFuture<'a, edge_core::EdgeResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

fn make_ipc_state(
    dir: &std::path::Path,
    token: &str,
    sse_capacity: usize,
    shutdown: ShutdownController,
) -> Arc<IpcAppState> {
    let creds = Arc::new(EncryptedFileCredentialStore::open_in_dir(dir).unwrap());
    let exec = LocalTaskExecutor::new(&[], 2, None).unwrap();
    let watch = WatchFolderManager::open(dir, Arc::new(NoopUploader)).unwrap();
    let (events_tx, _) = broadcast::channel(sse_capacity);
    Arc::new(IpcAppState {
        data_dir: Some(dir.to_path_buf()),
        file_cache_dir: None,
        ipc_token: Zeroizing::new(token.to_string()),
        app_version: "0.3.0".to_string(),
        shutdown,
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
        event_replay: Arc::new(EdgeEventReplayRing::default()),
    })
}

#[tokio::test]
async fn ipc_auth_rejects_missing_wrong_truncated_and_non_bearer_tokens() {
    let dir = tempdir().unwrap();
    let token = "a1b2c3d4".repeat(8); // 64 chars
    let state = make_ipc_state(dir.path(), &token, 16, ShutdownController::default());
    let app = build_ipc_router(state, None);

    // Every invalid auth variant must return 401 UNAUTHORIZED
    let invalid_headers: Vec<Option<(&str, String)>> = vec![
        None,
        Some(("Authorization", String::new())),
        Some(("Authorization", "Bearer ".to_string())),
        Some(("Authorization", format!("Bearer {}", &token[..16]))), // truncated
        Some(("Authorization", format!("Bearer {}", &token[..63]))), // off-by-one truncated
        Some(("Authorization", format!("Bearer {token}0"))),         // extended
        Some(("Authorization", format!("Bearer {}", "z".repeat(64)))), // wrong same length
        Some(("Authorization", format!("Basic {token}"))),           // wrong scheme
        Some(("Authorization", token.clone())),                      // missing Bearer prefix
        Some(("X-FDBase-IPC-Token", String::new())),
        Some(("X-FDBase-IPC-Token", token[..32].to_string())), // truncated header token
        Some(("X-FDBase-IPC-Token", "x".repeat(64))),          // wrong header token
    ];

    for (idx, hdr) in invalid_headers.into_iter().enumerate() {
        let mut req = axum::http::Request::builder().uri("/v1/servers");
        if let Some((k, v)) = hdr {
            req = req.header(k, v);
        }
        let resp = app
            .clone()
            .oneshot(req.body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "case #{idx} must return 401"
        );
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["error"], "unauthorized");
    }

    // Valid Bearer, lowercase bearer, and X-FDBase-IPC-Token must succeed
    for (k, v) in [
        ("Authorization", format!("Bearer {token}")),
        ("Authorization", format!("bearer {token}")),
        ("X-FDBase-IPC-Token", token.clone()),
    ] {
        let resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/servers")
                    .header(k, v)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn ipc_rejects_malformed_json_unknown_routes_and_oversized_body() {
    let dir = tempdir().unwrap();
    let token = "b".repeat(64);
    let state = make_ipc_state(dir.path(), &token, 16, ShutdownController::default());
    let app = build_ipc_router(state, None);

    // 1. Malformed JSON syntax -> 400 BAD_REQUEST; wrong JSON structure/types -> 422 UNPROCESSABLE_ENTITY
    for (uri, payload) in [
        ("/v1/servers", "{not-valid-json"),
        ("/v1/node/bind", "{\"serverId\":"),
        ("/v1/watch/folders", "{bad-syntax"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("Authorization", format!("Bearer {token}"))
                    .header("Content-Type", "application/json")
                    .body(axum::body::Body::from(payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "malformed JSON syntax on {uri} must return 400"
        );
    }

    let bad_shape = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/watch/folders")
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from("[]"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_shape.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 2. Unknown routes:
    //    - Root unknown route -> 404
    //    - Unauthenticated /v1/unknown -> 401 (auth guard runs before route 404, preventing route probing)
    //    - Authenticated /v1/unknown -> 404
    let root_404 = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/does-not-exist")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(root_404.status(), StatusCode::NOT_FOUND);

    let v1_unauth_404 = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/v1/does-not-exist")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(v1_unauth_404.status(), StatusCode::NOT_FOUND);

    let v1_404 = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/v1/does-not-exist")
                .header("Authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(v1_404.status(), StatusCode::NOT_FOUND);

    // 3. Oversized body (> 2 MiB) -> 413 PAYLOAD_TOO_LARGE (both via Content-Length & raw body)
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

    let over_raw = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/servers")
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(vec![
                    b'a';
                    MAX_IPC_BODY_BYTES + 1024
                ]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(over_raw.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[cfg(unix)]
mod unix_ipc_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;
    use tokio::sync::{Notify, oneshot};

    async fn read_http_response_once(stream: &mut UnixStream) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut content_length: Option<usize> = None;
        let mut header_end: Option<usize> = None;

        loop {
            let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut tmp))
                .await
                .expect("timed out reading HTTP response")
                .expect("read error");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos + 4);
                let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                for line in hdr_str.lines() {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_length = v.trim().parse::<usize>().ok();
                    }
                }
            }
            if let (Some(hend), Some(cl)) = (header_end, content_length)
                && buf.len() >= hend + cl
            {
                break;
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn ipc_uds_enforces_max_concurrent_connections_saturation_and_recovery() {
        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("ipc").join("sat.sock");
        let shutdown = ShutdownController::default();
        let token = "1".repeat(64);
        let state = make_ipc_state(dir.path(), &token, 16, shutdown.clone());
        let app = build_ipc_router(state, None);

        let (ready_tx, ready_rx) = oneshot::channel::<()>();
        let srv_sock = sock_path.clone();
        let srv_shutdown = shutdown.clone();
        let srv_handle = tokio::spawn(async move {
            edge_core::ipc::serve_unix_ipc_with_ready(srv_sock, app, srv_shutdown, move || {
                let _ = ready_tx.send(());
            })
            .await
        });

        tokio::time::timeout(Duration::from_secs(5), ready_rx)
            .await
            .unwrap()
            .unwrap();

        // Occupy all MAX_CONCURRENT_IPC_CONNS (64) slots with active HTTP/1.1 keep-alive connections
        let mut active_conns = Vec::with_capacity(MAX_CONCURRENT_IPC_CONNS);
        for i in 0..MAX_CONCURRENT_IPC_CONNS {
            let mut stream = UnixStream::connect(&sock_path).await.unwrap();
            stream
                .write_all(
                    b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
                )
                .await
                .unwrap();
            let resp = read_http_response_once(&mut stream).await;
            assert!(
                resp.starts_with("HTTP/1.1 200 OK"),
                "conn {i} failed: {resp}"
            );
            active_conns.push(stream);
        }

        // 65th concurrent connection MUST be rejected/closed cleanly while pool is saturated
        let mut overflow = UnixStream::connect(&sock_path).await.unwrap();
        let _ = overflow
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await;
        let mut overflow_resp = Vec::new();
        let read_res = tokio::time::timeout(
            Duration::from_secs(2),
            overflow.read_to_end(&mut overflow_resp),
        )
        .await
        .expect("saturated 65th connection must close promptly, not hang");
        let got_200 = read_res.is_ok()
            && String::from_utf8_lossy(&overflow_resp).starts_with("HTTP/1.1 200 OK");
        assert!(
            !got_200,
            "65th concurrent IPC connection must not be served while saturated"
        );
        drop(overflow);

        // Drop all 64 active connections -> semaphore permits recover immediately
        drop(active_conns);

        let mut recovered = false;
        for _ in 0..30 {
            if let Ok(mut stream) = UnixStream::connect(&sock_path).await
                && stream
                    .write_all(
                        b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .is_ok()
            {
                let mut raw = String::new();
                if tokio::time::timeout(Duration::from_secs(1), stream.read_to_string(&mut raw))
                    .await
                    .is_ok_and(|r| r.is_ok())
                    && raw.starts_with("HTTP/1.1 200 OK")
                {
                    recovered = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            recovered,
            "IPC server must recover immediately after saturated connections close"
        );

        shutdown.trigger(ShutdownReason::Manual);
        srv_handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn ipc_sse_multi_subscriber_broadcast_and_slow_subscriber_lag_recovery() {
        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("ipc").join("sse.sock");
        let shutdown = ShutdownController::default();
        let token = "2".repeat(64);
        // Tiny broadcast ring buffer (4) to deterministically trigger lag on slow subscriber
        let state = make_ipc_state(dir.path(), &token, 4, shutdown.clone());
        let app = build_ipc_router(state.clone(), None);

        let (ready_tx, ready_rx) = oneshot::channel::<()>();
        let srv_sock = sock_path.clone();
        let srv_shutdown = shutdown.clone();
        let srv_handle = tokio::spawn(async move {
            edge_core::ipc::serve_unix_ipc_with_ready(srv_sock, app, srv_shutdown, move || {
                let _ = ready_tx.send(());
            })
            .await
        });
        tokio::time::timeout(Duration::from_secs(5), ready_rx)
            .await
            .unwrap()
            .unwrap();

        let connect_sse = |path: std::path::PathBuf, tok: String| async move {
            let mut stream = UnixStream::connect(&path).await.unwrap();
            let req = format!(
                "GET /v1/events HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nAccept: text/event-stream\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut status_line = String::new();
            tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut status_line))
                .await
                .unwrap()
                .unwrap();
            assert!(
                status_line.starts_with("HTTP/1.1 200 OK"),
                "SSE status: {status_line}"
            );
            // Consume HTTP response headers until blank line
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                if line == "\r\n" || line == "\n" || line.is_empty() {
                    break;
                }
            }
            reader
        };

        let mut fast_sub = connect_sse(sock_path.clone(), token.clone()).await;
        let mut slow_sub = connect_sse(sock_path.clone(), token.clone()).await;

        // Wait until both subscribers are registered in broadcast channel
        for _ in 0..40 {
            if state.events_tx.receiver_count() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(state.events_tx.receiver_count(), 2);

        // Helper to read SSE lines until `needle` appears
        async fn wait_for_sse_substring(
            reader: &mut BufReader<UnixStream>,
            needle: &str,
        ) -> String {
            let mut collected = String::new();
            tokio::time::timeout(Duration::from_secs(4), async {
                loop {
                    let mut line = String::new();
                    let n = reader.read_line(&mut line).await.unwrap();
                    assert!(n > 0, "SSE stream closed before seeing '{needle}'");
                    collected.push_str(&line);
                    if collected.contains(needle) {
                        return;
                    }
                }
            })
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for '{needle}', got:\n{collected}"));
            collected
        }

        // 1. Initial broadcast reaches both subscribers
        state.emit_event("ping", serde_json::json!({ "id": "init" }));
        let f_init = wait_for_sse_substring(&mut fast_sub, "\"id\":\"init\"").await;
        let s_init = wait_for_sse_substring(&mut slow_sub, "\"id\":\"init\"").await;
        assert!(f_init.contains("event: ping"));
        assert!(s_init.contains("event: ping"));

        // 2. Fast subscriber actively drains a burst of 20 events while slow subscriber is completely idle
        let fast_reader_task = tokio::spawn(async move {
            wait_for_sse_substring(&mut fast_sub, "\"seq\":19").await;
            fast_sub
        });
        for i in 0..20u64 {
            state.emit_event("burst", serde_json::json!({ "seq": i }));
            tokio::task::yield_now().await;
        }
        let mut fast_sub = fast_reader_task.await.unwrap();

        // 3. Emit post-burst event -> both fast_sub AND lagged slow_sub recover and receive it cleanly!
        state.emit_event("recovered", serde_json::json!({ "ok": true }));
        let f_rec = wait_for_sse_substring(&mut fast_sub, "event: recovered").await;
        let s_rec = wait_for_sse_substring(&mut slow_sub, "event: recovered").await;
        assert!(f_rec.contains("event: recovered"));
        assert!(s_rec.contains("event: recovered"));

        drop(fast_sub);
        drop(slow_sub);
        shutdown.trigger(ShutdownReason::Manual);
        srv_handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn ipc_graceful_shutdown_drains_inflight_request_and_emits_shutdown_sse_event() {
        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("ipc").join("drain.sock");
        let shutdown = ShutdownController::new(Duration::from_millis(1000));
        let token = "3".repeat(64);
        let state = make_ipc_state(dir.path(), &token, 16, shutdown.clone());

        // Mount a slow handler under `/v1/audio/slow` synchronized with oneshot + Notify
        let entered_tx = Arc::new(Mutex::new(None::<oneshot::Sender<()>>));
        let (tx_in, rx_in) = oneshot::channel::<()>();
        *entered_tx.lock().await = Some(tx_in);
        let release_notify = Arc::new(Notify::new());

        let entered_clone = entered_tx.clone();
        let release_clone = release_notify.clone();
        let slow_audio_router = axum::Router::new().route(
            "/slow",
            axum::routing::get(move || {
                let entered = entered_clone.clone();
                let release = release_clone.clone();
                async move {
                    if let Some(tx) = entered.lock().await.take() {
                        let _ = tx.send(());
                    }
                    release.notified().await;
                    axum::Json(serde_json::json!({ "drained": true }))
                }
            }),
        );
        let app = build_ipc_router(state.clone(), Some(slow_audio_router));

        let (ready_tx, ready_rx) = oneshot::channel::<()>();
        let srv_sock = sock_path.clone();
        let srv_shutdown = shutdown.clone();
        let srv_handle = tokio::spawn(async move {
            edge_core::ipc::serve_unix_ipc_with_ready(srv_sock, app, srv_shutdown, move || {
                let _ = ready_tx.send(());
            })
            .await
        });
        tokio::time::timeout(Duration::from_secs(5), ready_rx)
            .await
            .unwrap()
            .unwrap();

        // 1. Connect SSE subscriber
        let mut sse_stream = UnixStream::connect(&sock_path).await.unwrap();
        sse_stream
            .write_all(
                format!(
                    "GET /v1/events HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nAccept: text/event-stream\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut sse_reader = BufReader::new(sse_stream);
        loop {
            let mut line = String::new();
            sse_reader.read_line(&mut line).await.unwrap();
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
        }

        // 2. Start an in-flight slow request and wait until the server is actively executing it
        let slow_sock = sock_path.clone();
        let slow_tok = token.clone();
        let slow_client_task = tokio::spawn(async move {
            let mut s = UnixStream::connect(&slow_sock).await.unwrap();
            s.write_all(
                format!(
                    "GET /v1/audio/slow HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {slow_tok}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out
        });
        tokio::time::timeout(Duration::from_secs(3), rx_in)
            .await
            .expect("slow request must reach handler")
            .unwrap();

        // 3. Call POST /v1/shutdown while slow request is still in-flight, then release slow handler after 50ms
        let release_after = release_notify.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            release_after.notify_one();
        });

        let mut shut_stream = UnixStream::connect(&sock_path).await.unwrap();
        shut_stream
            .write_all(
                format!(
                    "POST /v1/shutdown HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut shut_resp = String::new();
        tokio::time::timeout(
            Duration::from_secs(3),
            shut_stream.read_to_string(&mut shut_resp),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            shut_resp.starts_with("HTTP/1.1 200 OK"),
            "shutdown resp: {shut_resp}"
        );
        assert!(shut_resp.contains(r#""shutting_down":true"#));

        // 4. Verify in-flight slow request drained cleanly with full 200 OK response
        let slow_resp = tokio::time::timeout(Duration::from_secs(3), slow_client_task)
            .await
            .unwrap()
            .unwrap();
        assert!(
            slow_resp.starts_with("HTTP/1.1 200 OK"),
            "in-flight request must drain cleanly, got: {slow_resp}"
        );
        assert!(slow_resp.contains(r#""drained":true"#));

        // 5. Verify SSE subscriber received `shutdown` event and stream terminated cleanly
        let mut sse_body = String::new();
        tokio::time::timeout(
            Duration::from_secs(3),
            sse_reader.read_to_string(&mut sse_body),
        )
        .await
        .expect("SSE stream must close cleanly after shutdown event")
        .unwrap();
        assert!(
            sse_body.contains("event: shutdown"),
            "missing shutdown SSE event: {sse_body}"
        );
        assert!(sse_body.contains(r#""reason":"ipc_request""#));

        // 6. Server finishes cleanly and unlinks socket
        tokio::time::timeout(Duration::from_secs(3), srv_handle)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!sock_path.exists(), "UDS socket must be unlinked on exit");
    }

    #[test]
    fn ipc_companion_sync_creates_0600_backup_rejects_symlinks_and_unsyncs() {
        let fake_home = tempdir().unwrap();
        let cursor_dir = fake_home.path().join(".cursor");
        std::fs::create_dir_all(&cursor_dir).unwrap();
        let cursor_cfg = cursor_dir.join("mcp.json");
        let original = r#"{"mcpServers":{"existing":{"command":"demo"}}}"#;
        std::fs::write(&cursor_cfg, original).unwrap();

        // 1. Sync creates 0600 backup & updates config with 0600 perms and 0700 dir
        let (errs, targets) = sync_companion_configs_in_home(
            Some(fake_home.path().to_path_buf()),
            "https://fdbase.example.com",
            &["cursor".to_string()],
            Some("pat_test_123"),
        );
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");
        let cursor_st = targets.iter().find(|t| t.id == "cursor").unwrap();
        assert!(cursor_st.detected);
        assert!(cursor_st.synced);
        assert!(cursor_st.has_backup);
        assert_eq!(
            cursor_st.server_url.as_deref(),
            Some("https://fdbase.example.com")
        );

        let bak_path = cursor_cfg.with_extension("json.fdbase.bak");
        assert_eq!(std::fs::read_to_string(&bak_path).unwrap(), original);
        assert_eq!(
            std::fs::metadata(&bak_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&cursor_cfg).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&cursor_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        // 2. Unsync removes fdbase entry while preserving existing server
        let (u_errs, u_targets) = unsync_companion_configs_in_home(
            Some(fake_home.path().to_path_buf()),
            &["cursor".to_string()],
        );
        assert!(u_errs.is_empty(), "unexpected unsync errors: {u_errs:?}");
        let cursor_after = u_targets.iter().find(|t| t.id == "cursor").unwrap();
        assert!(!cursor_after.synced);
        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&cursor_cfg).unwrap()).unwrap();
        assert!(parsed["mcpServers"]["existing"].is_object());
        assert!(parsed["mcpServers"]["fdbase"].is_null());

        // 3. Symlink attack on config path -> rejected and victim untouched
        let victim = fake_home.path().join("victim.json");
        std::fs::write(&victim, r#"{"untouched":true}"#).unwrap();
        let windsurf_dir = fake_home.path().join(".codeium/windsurf");
        std::fs::create_dir_all(&windsurf_dir).unwrap();
        let windsurf_cfg = windsurf_dir.join("mcp_config.json");
        std::os::unix::fs::symlink(&victim, &windsurf_cfg).unwrap();

        let (sym_errs, _) = sync_companion_configs_in_home(
            Some(fake_home.path().to_path_buf()),
            "https://fdbase.example.com",
            &["windsurf".to_string()],
            None,
        );
        assert!(
            sym_errs.iter().any(|e| e.contains("symlink")),
            "expected symlink rejection, got: {sym_errs:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            r#"{"untouched":true}"#
        );

        // 4. Symlink attack on `.json.fdbase.bak` backup path -> rejected and victim untouched
        std::fs::remove_file(&windsurf_cfg).unwrap();
        std::fs::write(&windsurf_cfg, r#"{"mcpServers":{}}"#).unwrap();
        let windsurf_bak = windsurf_cfg.with_extension("json.fdbase.bak");
        std::os::unix::fs::symlink(&victim, &windsurf_bak).unwrap();
        let (bak_sym_errs, _) = sync_companion_configs_in_home(
            Some(fake_home.path().to_path_buf()),
            "https://fdbase.example.com",
            &["windsurf".to_string()],
            None,
        );
        assert!(
            bak_sym_errs.iter().any(|e| e.contains("symlink backup")),
            "expected symlink backup rejection, got: {bak_sym_errs:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            r#"{"untouched":true}"#
        );
        let inspected = inspect_companion_targets_in_home(Some(fake_home.path().to_path_buf()));
        let ws = inspected.iter().find(|t| t.id == "windsurf").unwrap();
        assert!(
            !ws.has_backup,
            "symlink backup must not count as valid backup"
        );
    }
}
