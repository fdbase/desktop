//! Live Reverse WebSocket protocol, HTTP Heartbeat, Local LLM Proxy, Offboarding Kill Switch,
//! and malformed/oversized frame resilience tests for `edge_core::compute_node`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use edge_core::compute_node::{
    ComputeNodeClient, ComputeNodeConfig, LocalCapabilities, MAX_WS_FRAME_BYTES,
    METHOD_LOCAL_LLM_PROXY, METHOD_NODE_REGISTER_CAPABILITIES, METHOD_RUN_CANCEL,
    METHOD_RUN_DISPATCH, METHOD_RUN_EVENT, METHOD_RUN_PERMISSION_REQUEST, NodeRpcFrame,
    WS_CLOSE_CODE_AUTH_REVOKED, WS_CLOSE_CODE_TLS_PIN_MISMATCH, WS_CLOSE_CODE_USER_DISABLED,
    WsPermissionRequestParams, WsRunEventParams, build_compute_node_ws_url,
    compute_backoff_with_jitter, normalize_node_slug, validate_local_llm_proxy_params,
    validate_run_dispatch_params,
};
use futures_util::{SinkExt, StreamExt};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn live_reverse_ws_register_dispatch_permission_cancel_and_resilience() {
    let dir = tempdir().unwrap();
    let dir_path_srv = dir.path().to_path_buf();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let saw_auth = Arc::new(AtomicBool::new(false));
    let saw_auth_srv = saw_auth.clone();
    let saw_register = Arc::new(AtomicBool::new(false));
    let saw_register_srv = saw_register.clone();
    let saw_run_event = Arc::new(AtomicBool::new(false));
    let saw_run_event_srv = saw_run_event.clone();
    let saw_perm_req = Arc::new(AtomicBool::new(false));
    let saw_perm_req_srv = saw_perm_req.clone();
    let cancel_ok = Arc::new(AtomicBool::new(false));
    let cancel_ok_srv = cancel_ok.clone();

    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let ws = accept_hdr_async(
            stream,
            |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
                if let Some(auth) = req.headers().get("authorization")
                    && auth.to_str().ok() == Some("Bearer fdbnode_live_tok")
                {
                    saw_auth_srv.store(true, Ordering::SeqCst);
                }
                Ok(resp)
            },
        )
        .await
        .unwrap();

        let (mut sink, mut read) = ws.split();

        // 1. Expect node.register_capabilities immediately on connect
        let first = read.next().await.unwrap().unwrap();
        let cap_frame: NodeRpcFrame = serde_json::from_str(first.to_text().unwrap()).unwrap();
        assert_eq!(
            cap_frame.method.as_deref(),
            Some(METHOD_NODE_REGISTER_CAPABILITIES)
        );
        saw_register_srv.store(true, Ordering::SeqCst);
        let ack = NodeRpcFrame::ok_response(
            cap_frame.id.unwrap(),
            serde_json::json!({"ok": true, "slug": "test-node"}),
        );
        sink.send(Message::Text(serde_json::to_string(&ack).unwrap().into()))
            .await
            .unwrap();

        // 2. Send malformed JSON -> expect -32700 parse error
        sink.send(Message::Text("{broken".into())).await.unwrap();
        let parse_err_msg = read.next().await.unwrap().unwrap();
        let parse_err: NodeRpcFrame =
            serde_json::from_str(parse_err_msg.to_text().unwrap()).unwrap();
        assert_eq!(parse_err.error.unwrap().code, -32700);

        // 3. Dispatch a run
        let disp = NodeRpcFrame::request(
            serde_json::json!("srv-disp-1"),
            METHOD_RUN_DISPATCH,
            serde_json::json!({
                "run_id": "live-run-1",
                "engine": "pi",
                "args": [],
                "cwd": dir_path_srv.to_string_lossy()
            }),
        );
        sink.send(Message::Text(serde_json::to_string(&disp).unwrap().into()))
            .await
            .unwrap();

        // Read frames until we see dispatch ack, run.permission_request, and run.event
        let mut got_disp_ack = false;
        for _ in 0..10 {
            let msg = tokio::time::timeout(Duration::from_secs(3), read.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let f: NodeRpcFrame = serde_json::from_str(msg.to_text().unwrap()).unwrap();
            if f.id == Some(serde_json::json!("srv-disp-1")) {
                assert_eq!(f.result.unwrap()["status"], "dispatched");
                got_disp_ack = true;
            } else if f.method.as_deref() == Some(METHOD_RUN_PERMISSION_REQUEST) {
                saw_perm_req_srv.store(true, Ordering::SeqCst);
                let perm_resp = NodeRpcFrame::ok_response(
                    f.id.unwrap(),
                    serde_json::json!({
                        "approval_id": "appr-live-1",
                        "approved": true,
                        "note": "ok"
                    }),
                );
                sink.send(Message::Text(
                    serde_json::to_string(&perm_resp).unwrap().into(),
                ))
                .await
                .unwrap();
            } else if f.method.as_deref() == Some(METHOD_RUN_EVENT) {
                saw_run_event_srv.store(true, Ordering::SeqCst);
            }
            if got_disp_ack
                && saw_perm_req_srv.load(Ordering::SeqCst)
                && saw_run_event_srv.load(Ordering::SeqCst)
            {
                break;
            }
        }

        // 4. Cancel the running job
        let cancel_req = NodeRpcFrame::request(
            serde_json::json!("srv-cancel-1"),
            METHOD_RUN_CANCEL,
            serde_json::json!({ "run_id": "live-run-1", "reason": "stop" }),
        );
        sink.send(Message::Text(
            serde_json::to_string(&cancel_req).unwrap().into(),
        ))
        .await
        .unwrap();
        let cancel_msg = tokio::time::timeout(Duration::from_secs(3), read.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let cancel_resp: NodeRpcFrame =
            serde_json::from_str(cancel_msg.to_text().unwrap()).unwrap();
        if cancel_resp.result.and_then(|v| v["cancelled"].as_bool()) == Some(true) {
            cancel_ok_srv.store(true, Ordering::SeqCst);
        }
    });

    let mut cfg = ComputeNodeConfig::default_for_server(format!("http://{addr}"), "desktop_local");
    cfg.slug = "test-node".into();
    cfg.initial_backoff_ms = 50;
    let client = ComputeNodeClient::new(cfg, "fdbnode_live_tok".into()).unwrap();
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

    let perm_approved = Arc::new(AtomicBool::new(false));
    let perm_approved_cb = perm_approved.clone();
    let client_for_cb = Arc::clone(&client);
    client
        .set_dispatch_handler(Arc::new(move |params, ev_tx, cancel_tok| {
            let c = Arc::clone(&client_for_cb);
            let approved_flag = perm_approved_cb.clone();
            tokio::spawn(async move {
                let resp = c
                    .send_permission_request(
                        WsPermissionRequestParams {
                            run_id: params.run_id.clone(),
                            request_id: "p-1".into(),
                            conversation_id: None,
                            space_id: None,
                            tool_name: Some("bash".into()),
                            summary: "Run test".into(),
                            payload: None,
                        },
                        Duration::from_secs(3),
                    )
                    .await
                    .unwrap();
                if resp.approved {
                    approved_flag.store(true, Ordering::SeqCst);
                }
                let _ = ev_tx
                    .send(WsRunEventParams {
                        run_id: params.run_id,
                        conversation_id: None,
                        seq: 1,
                        kind: "text_delta".into(),
                        payload: serde_json::json!({"delta": "live hello"}),
                        timestamp: "2026-12-23T00:00:00Z".into(),
                    })
                    .await;
                cancel_tok.cancelled().await;
            })
        }))
        .await;

    let shutdown = CancellationToken::new();
    let ws_task = {
        let c = Arc::clone(&client);
        let tok = shutdown.clone();
        tokio::spawn(async move { c.run_ws_loop(tok).await })
    };

    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("WS server scenario timed out")
        .unwrap();
    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), ws_task).await;

    assert!(saw_auth.load(Ordering::SeqCst));
    assert!(saw_register.load(Ordering::SeqCst));
    assert!(saw_perm_req.load(Ordering::SeqCst));
    assert!(perm_approved.load(Ordering::SeqCst));
    assert!(saw_run_event.load(Ordering::SeqCst));
    assert!(cancel_ok.load(Ordering::SeqCst));
}

#[tokio::test]
async fn live_reverse_ws_terminal_close_codes_trigger_3s_offboarding() {
    for close_code in [
        WS_CLOSE_CODE_AUTH_REVOKED,
        WS_CLOSE_CODE_USER_DISABLED,
        WS_CLOSE_CODE_TLS_PIN_MISMATCH,
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let _ = ws.next().await; // read register_capabilities
            let _ = ws
                .send(Message::Close(Some(CloseFrame {
                    code: CloseCode::from(close_code),
                    reason: "revoked_by_control_plane".into(),
                })))
                .await;
        });

        let mut cfg =
            ComputeNodeConfig::default_for_server(format!("http://{addr}"), "desktop_local");
        cfg.slug = "offboard-node".into();
        let client = ComputeNodeClient::new(cfg, "secret-tok".into()).unwrap();

        let offboard_code = Arc::new(AtomicU16::new(0));
        let oc = offboard_code.clone();
        client
            .set_offboard_handler(Arc::new(move |code, _| {
                oc.store(code, Ordering::SeqCst);
            }))
            .await;

        let shutdown = CancellationToken::new();
        let started = Instant::now();
        tokio::time::timeout(Duration::from_secs(3), client.clone().run_ws_loop(shutdown))
            .await
            .expect("WS loop must exit cleanly on terminal offboard code")
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(offboard_code.load(Ordering::SeqCst), close_code);
        assert_eq!(client.status_snapshot().await.ws_state, "disconnected");
    }
}

#[tokio::test]
async fn live_reverse_ws_http_401_triggers_offboarding_and_503_retries_with_backoff() {
    // Case 1: HTTP 401 on WS upgrade -> immediate offboarding (4401)
    let listener_401 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_401 = listener_401.local_addr().unwrap();
    let app_401 = Router::new().route(
        "/api/v1/compute-nodes/{slug}/ws",
        get(|| async { StatusCode::UNAUTHORIZED }),
    );
    let srv_401 = tokio::spawn(async move {
        let _ = axum::serve(listener_401, app_401).await;
    });

    let cfg = ComputeNodeConfig::default_for_server(format!("http://{addr_401}"), "server");
    let client = ComputeNodeClient::new(cfg, "revoked-tok".into()).unwrap();
    let offboard_code = Arc::new(AtomicU16::new(0));
    let oc = offboard_code.clone();
    client
        .set_offboard_handler(Arc::new(move |code, _| {
            oc.store(code, Ordering::SeqCst);
        }))
        .await;
    tokio::time::timeout(
        Duration::from_secs(3),
        client.clone().run_ws_loop(CancellationToken::new()),
    )
    .await
    .expect("HTTP 401 must exit WS loop immediately")
    .unwrap();
    assert_eq!(
        offboard_code.load(Ordering::SeqCst),
        WS_CLOSE_CODE_AUTH_REVOKED
    );
    srv_401.abort();

    // Case 2: Transient HTTP 503 retries with backoff (does NOT trigger offboarding)
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = attempts.clone();
    let listener_503 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_503 = listener_503.local_addr().unwrap();
    let app_503 = Router::new().route(
        "/api/v1/compute-nodes/{slug}/ws",
        get(move || {
            let a = attempts_srv.clone();
            async move {
                a.fetch_add(1, Ordering::SeqCst);
                StatusCode::SERVICE_UNAVAILABLE
            }
        }),
    );
    let srv_503 = tokio::spawn(async move {
        let _ = axum::serve(listener_503, app_503).await;
    });

    let mut cfg2 = ComputeNodeConfig::default_for_server(format!("http://{addr_503}"), "server");
    cfg2.initial_backoff_ms = 30;
    cfg2.max_backoff_ms = 60;
    let client2 = ComputeNodeClient::new(cfg2, "valid-tok".into()).unwrap();
    let offboarded2 = Arc::new(AtomicBool::new(false));
    let ob2 = offboarded2.clone();
    client2
        .set_offboard_handler(Arc::new(move |_, _| {
            ob2.store(true, Ordering::SeqCst);
        }))
        .await;
    let tok2 = CancellationToken::new();
    let t_cancel = tok2.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(160)).await;
        t_cancel.cancel();
    });
    client2.clone().run_ws_loop(tok2).await.unwrap();
    assert!(!offboarded2.load(Ordering::SeqCst));
    assert!(
        attempts.load(Ordering::SeqCst) >= 2,
        "expected reconnect retries on 503"
    );
    srv_503.abort();
}

#[tokio::test]
async fn live_http_heartbeat_loop_handles_failures_recovery_and_offline_release() {
    struct HbState {
        calls: AtomicUsize,
        saw_offline: AtomicBool,
    }
    let st = Arc::new(HbState {
        calls: AtomicUsize::new(0),
        saw_offline: AtomicBool::new(false),
    });

    let app = Router::new()
        .route(
            "/api/v1/compute-nodes/heartbeat",
            post(
                |State(st): State<Arc<HbState>>,
                 axum::Json(body): axum::Json<serde_json::Value>| async move {
                    let n = st.calls.fetch_add(1, Ordering::SeqCst);
                    if body["status"] == "offline" {
                        st.saw_offline.store(true, Ordering::SeqCst);
                        return (StatusCode::OK, axum::Json(serde_json::json!({"ok": true})));
                    }
                    if n == 0 {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            axum::Json(serde_json::json!({"error": "temp"})),
                        )
                    } else {
                        (StatusCode::OK, axum::Json(serde_json::json!({"ok": true})))
                    }
                },
            ),
        )
        .with_state(st.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut cfg = ComputeNodeConfig::default_for_server(format!("http://{addr}"), "server");
    cfg.initial_backoff_ms = 50;
    cfg.heartbeat_interval_ms = 60;
    let client = ComputeNodeClient::new(cfg, "hb-tok".into()).unwrap();

    let shutdown = CancellationToken::new();
    let c_loop = Arc::clone(&client);
    let s_loop = shutdown.clone();
    let hb_task = tokio::spawn(async move {
        c_loop.run_heartbeat_loop(s_loop).await;
    });

    // Wait until at least 2 calls happen (1st 500 -> backoff -> 2nd 200)
    for _ in 0..40 {
        if client.status_snapshot().await.heartbeat_count >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let snap = client.status_snapshot().await;
    assert!(snap.heartbeat_count >= 1);
    assert_eq!(snap.consecutive_failures, 0);
    assert!(snap.last_heartbeat_at.is_some());

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(3), hb_task)
        .await
        .unwrap()
        .unwrap();
    assert!(st.saw_offline.load(Ordering::SeqCst));
    srv.abort();
}

#[tokio::test]
async fn dispatch_validation_security_matrix_oversized_frame_and_llm_proxy_guards() {
    let dir = tempdir().unwrap();
    let roots = vec![dir.path().to_path_buf()];
    let caps = LocalCapabilities {
        local_cli_agents: true,
        local_model_bridge: true,
        local_files: true,
        browser_automation: false,
    };

    // Forbidden shell/exec parameters
    for forbidden in [
        "shell",
        "command",
        "cmd",
        "binary",
        "executable",
        "bin",
        "execPath",
    ] {
        let p = serde_json::json!({
            "run_id": "r1",
            "engine": "pi",
            "cwd": dir.path().to_string_lossy(),
            forbidden: "/bin/sh"
        });
        assert!(
            validate_run_dispatch_params(&p, caps, &roots).is_err(),
            "{forbidden} must be rejected"
        );
    }

    // Forbidden env keys
    for env_key in [
        "PATH",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "NODE_OPTIONS",
        "FDBASE_MASTER_KEY",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "DATABASE_URL",
    ] {
        let p = serde_json::json!({
            "run_id": "r1",
            "engine": "pi",
            "cwd": dir.path().to_string_lossy(),
            "env": { env_key: "evil" }
        });
        assert!(
            validate_run_dispatch_params(&p, caps, &roots).is_err(),
            "env {env_key} must be rejected"
        );
    }

    // Disallowed engine, invalid run_id, >64 args, control char in arg
    assert!(validate_run_dispatch_params(
        &serde_json::json!({"run_id": "r1", "engine": "sh", "cwd": dir.path().to_string_lossy()}),
        caps,
        &roots
    ).is_err());
    assert!(validate_run_dispatch_params(
        &serde_json::json!({"run_id": "../bad", "engine": "pi", "cwd": dir.path().to_string_lossy()}),
        caps,
        &roots
    ).is_err());
    let too_many_args: Vec<String> = (0..65).map(|i| format!("a{i}")).collect();
    assert!(validate_run_dispatch_params(
        &serde_json::json!({"run_id": "r1", "engine": "pi", "cwd": dir.path().to_string_lossy(), "args": too_many_args}),
        caps,
        &roots
    ).is_err());
    assert!(validate_run_dispatch_params(
        &serde_json::json!({"run_id": "r1", "engine": "pi", "cwd": dir.path().to_string_lossy(), "args": ["ok\0bad"]}),
        caps,
        &roots
    ).is_err());

    // Oversized WS frame (> 4 MiB) rejected with FRAME_TOO_LARGE
    let huge = " ".repeat(MAX_WS_FRAME_BYTES + 1);
    assert!(NodeRpcFrame::parse_bounded(&huge).is_err());

    // Duplicate run_id (-32016) & slots exhausted (-32017)
    let mut cfg = ComputeNodeConfig::default_for_server("http://127.0.0.1:8080", "desktop_local");
    cfg.max_slots = 1;
    let client = ComputeNodeClient::new(cfg, "tok".into()).unwrap();
    client.set_local_capabilities(caps).await;
    client.set_allowed_roots(roots.clone()).await;

    // No dispatch handler registered -> fails closed with -32003 (DISPATCHER_UNAVAILABLE)
    let d1 = serde_json::to_string(&NodeRpcFrame::request(
        serde_json::json!("1"),
        METHOD_RUN_DISPATCH,
        serde_json::json!({"run_id": "slot-1", "engine": "pi", "cwd": dir.path().to_string_lossy()}),
    ))
    .unwrap();
    assert_eq!(
        client
            .handle_raw_frame(&d1)
            .await
            .unwrap()
            .error
            .unwrap()
            .code,
        -32003
    );

    // Register a handler -> dispatches cleanly, then duplicate (-32016) & slots exhausted (-32017)
    client
        .set_dispatch_handler(Arc::new(|_params, _ev_tx, cancel| {
            tokio::spawn(async move {
                cancel.cancelled().await;
            })
        }))
        .await;
    assert!(client.handle_raw_frame(&d1).await.unwrap().error.is_none());
    // Duplicate run_id -> -32016
    assert_eq!(
        client
            .handle_raw_frame(&d1)
            .await
            .unwrap()
            .error
            .unwrap()
            .code,
        -32016
    );
    // Second run when max_slots=1 -> -32017
    let d2 = serde_json::to_string(&NodeRpcFrame::request(
        serde_json::json!("2"),
        METHOD_RUN_DISPATCH,
        serde_json::json!({"run_id": "slot-2", "engine": "pi", "cwd": dir.path().to_string_lossy()}),
    ))
    .unwrap();
    assert_eq!(
        client
            .handle_raw_frame(&d2)
            .await
            .unwrap()
            .error
            .unwrap()
            .code,
        -32017
    );

    // local_llm.proxy validation guards
    assert!(
        validate_local_llm_proxy_params(
            &serde_json::json!({"engine": "ollama", "method": "GET", "path": "/api/tags"}),
            LocalCapabilities::default()
        )
        .is_err()
    );
    assert!(validate_local_llm_proxy_params(
        &serde_json::json!({"engine": "ollama", "method": "GET", "path": "/api/tags", "url": "http://169.254.169.254"}),
        caps
    ).is_err());
    assert!(
        validate_local_llm_proxy_params(
            &serde_json::json!({"engine": "ollama", "method": "DELETE", "path": "/api/tags"}),
            caps
        )
        .is_err()
    );
    assert!(
        validate_local_llm_proxy_params(
            &serde_json::json!({"engine": "ollama", "method": "GET", "path": "/admin/secret"}),
            caps
        )
        .is_err()
    );
    assert!(
        validate_local_llm_proxy_params(
            &serde_json::json!({"engine": "unknown_llm", "method": "GET", "path": "/v1/models"}),
            caps
        )
        .is_err()
    );

    // send_permission_request when disconnected fails with WS_NOT_CONNECTED
    let perm_err = client
        .send_permission_request(
            WsPermissionRequestParams {
                run_id: "r1".into(),
                request_id: "p1".into(),
                conversation_id: None,
                space_id: None,
                tool_name: None,
                summary: "test".into(),
                payload: None,
            },
            Duration::from_millis(50),
        )
        .await;
    assert!(perm_err.is_err());

    // URL builder, slug normalization, and backoff jitter bounds
    assert_eq!(normalize_node_slug("___123!!!", "node"), "node-local");
    assert_eq!(normalize_node_slug(&"a".repeat(100), "node").len(), 64);
    assert!(build_compute_node_ws_url("ftp://example.com", "n1", true).is_err());
    assert_eq!(
        build_compute_node_ws_url("http://example.com:8080", "n1", true).unwrap(),
        "ws://example.com:8080/api/v1/compute-nodes/n1/ws"
    );
    for attempt in 1..=12 {
        let d = compute_backoff_with_jitter(100, 1_000, attempt);
        assert!(d >= Duration::from_millis(20) && d <= Duration::from_millis(1_300));
    }
    let _ = METHOD_LOCAL_LLM_PROXY;
}

#[tokio::test]
async fn local_llm_proxy_e2e_handles_get_post_redirect_block_and_oversized_response() {
    use edge_core::compute_node::MAX_LOCAL_LLM_PROXY_RESPONSE_BYTES;

    let app = Router::new()
        .route(
            "/api/tags",
            get(|| async { axum::Json(serde_json::json!({"models": [{"name": "llama3"}]})) }),
        )
        .route(
            "/api/chat",
            post(
                |axum::Json(body): axum::Json<serde_json::Value>| async move {
                    axum::Json(serde_json::json!({
                        "echo_model": body["model"],
                        "done": true
                    }))
                },
            ),
        )
        .route(
            "/api/generate",
            post(|| async {
                (
                    StatusCode::FOUND,
                    [(axum::http::header::LOCATION, "http://169.254.169.254/")],
                )
            }),
        )
        .route(
            "/api/embed",
            post(|| async { vec![b'x'; MAX_LOCAL_LLM_PROXY_RESPONSE_BYTES + 1024] }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Point OLLAMA_HOST to our loopback mock server for this test
    // SAFETY: Test-only loopback env override restored before returning.
    let prev_ollama = std::env::var_os("OLLAMA_HOST");
    unsafe {
        std::env::set_var("OLLAMA_HOST", format!("http://{addr}"));
    }

    let cfg = ComputeNodeConfig::default_for_server("http://127.0.0.1:8080", "desktop_local");
    let client = ComputeNodeClient::new(cfg, "tok".into()).unwrap();
    client
        .set_local_capabilities(LocalCapabilities {
            local_model_bridge: true,
            ..Default::default()
        })
        .await;

    // 1. GET /api/tags succeeds
    let get_req = serde_json::to_string(&NodeRpcFrame::request(
        serde_json::json!("p1"),
        METHOD_LOCAL_LLM_PROXY,
        serde_json::json!({"engine": "ollama", "method": "GET", "path": "/api/tags"}),
    ))
    .unwrap();
    let get_resp = client.handle_raw_frame(&get_req).await.unwrap();
    assert!(get_resp.error.is_none(), "got err: {:?}", get_resp.error);
    let get_res = get_resp.result.unwrap();
    assert_eq!(get_res["status"], 200);
    assert_eq!(get_res["body"]["models"][0]["name"], "llama3");

    // 2. POST /api/chat forwards JSON body
    let post_req = serde_json::to_string(&NodeRpcFrame::request(
        serde_json::json!("p2"),
        METHOD_LOCAL_LLM_PROXY,
        serde_json::json!({
            "engine": "ollama",
            "method": "POST",
            "path": "/api/chat",
            "body": {"model": "qwen2.5:7b"}
        }),
    ))
    .unwrap();
    let post_resp = client.handle_raw_frame(&post_req).await.unwrap();
    assert!(post_resp.error.is_none());
    assert_eq!(
        post_resp.result.unwrap()["body"]["echo_model"],
        "qwen2.5:7b"
    );

    // 3. HTTP 302 redirect is blocked as SSRF (-32012)
    let redir_req = serde_json::to_string(&NodeRpcFrame::request(
        serde_json::json!("p3"),
        METHOD_LOCAL_LLM_PROXY,
        serde_json::json!({"engine": "ollama", "method": "POST", "path": "/api/generate"}),
    ))
    .unwrap();
    let redir_resp = client.handle_raw_frame(&redir_req).await.unwrap();
    assert_eq!(redir_resp.error.unwrap().code, -32012);

    // 4. Oversized >4 MiB response rejected (-32018 RESPONSE_TOO_LARGE)
    let huge_req = serde_json::to_string(&NodeRpcFrame::request(
        serde_json::json!("p4"),
        METHOD_LOCAL_LLM_PROXY,
        serde_json::json!({"engine": "ollama", "method": "POST", "path": "/api/embed"}),
    ))
    .unwrap();
    let huge_resp = client.handle_raw_frame(&huge_req).await.unwrap();
    assert_eq!(huge_resp.error.unwrap().code, -32018);

    // Restore OLLAMA_HOST
    unsafe {
        match prev_ollama {
            Some(v) => std::env::set_var("OLLAMA_HOST", v),
            None => std::env::remove_var("OLLAMA_HOST"),
        }
    }
    srv.abort();
}

#[tokio::test]
async fn permission_request_timeout_cleans_up_pending_and_disconnect_wakes_waiter() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Server accepts WS, ignores permission requests, then drops connection after 180ms
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        let _ = ws.next().await; // register_capabilities
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(ws);
    });

    let cfg = ComputeNodeConfig::default_for_server(format!("http://{addr}"), "desktop_local");
    let client = ComputeNodeClient::new(cfg, "tok".into()).unwrap();
    let shutdown = CancellationToken::new();
    let c_ws = Arc::clone(&client);
    let s_ws = shutdown.clone();
    let ws_task = tokio::spawn(async move { c_ws.run_ws_loop(s_ws).await });

    // Wait until connected
    for _ in 0..40 {
        if client.status_snapshot().await.ws_state == "connected" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(client.status_snapshot().await.ws_state, "connected");

    // 1. Short timeout returns Timeout error and cleans up pending map
    let t_err = client
        .send_permission_request(
            WsPermissionRequestParams {
                run_id: "r1".into(),
                request_id: "p-timeout".into(),
                conversation_id: None,
                space_id: None,
                tool_name: Some("bash".into()),
                summary: "timeout test".into(),
                payload: None,
            },
            Duration::from_millis(40),
        )
        .await
        .unwrap_err();
    assert!(matches!(t_err, edge_core::EdgeError::Timeout(_)));

    // 2. Long timeout wakes immediately when server drops WS (not waiting 5s!)
    let started = Instant::now();
    let d_err = client
        .send_permission_request(
            WsPermissionRequestParams {
                run_id: "r1".into(),
                request_id: "p-disc".into(),
                conversation_id: None,
                space_id: None,
                tool_name: Some("bash".into()),
                summary: "disconnect test".into(),
                payload: None,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "waiter should wake immediately on WS drop"
    );
    assert!(matches!(d_err, edge_core::EdgeError::Ipc(_)));

    shutdown.cancel();
    let _ = server_task.await;
    let _ = tokio::time::timeout(Duration::from_secs(2), ws_task).await;
}

#[tokio::test]
async fn seal35_security_utf8_truncation_ws_scheme_env_flags_and_discovery_unity() {
    use edge_core::compute_node::{build_compute_node_ws_url, truncate_utf8_bytes};
    use edge_core::discovery::{LOCAL_CLI_AGENT_SPECS, get_cli_agent_spec};
    use edge_core::harness::acp_stdio::ACP_ENGINE_SPECS;

    // 1. UTF-8 300-byte multi-byte truncation straddling byte 200 must NEVER panic
    let cjk_body = "错".repeat(100); // 300 UTF-8 bytes (each char is 3 bytes; byte 200 splits char #66)
    assert_eq!(cjk_body.len(), 300);
    let truncated = truncate_utf8_bytes(&cjk_body, 200);
    assert!(truncated.len() <= 200);
    assert_eq!(truncated.len(), 198);
    assert!(std::str::from_utf8(truncated.as_bytes()).is_ok());

    // 2. ws:// non-loopback scheme must be rejected (Finding #7)
    assert!(build_compute_node_ws_url("ws://remote.example.com:8080", "n1", false).is_err());
    assert!(build_compute_node_ws_url("http://remote.example.com:8080", "n1", false).is_err());
    assert!(build_compute_node_ws_url("ws://127.0.0.1:8080", "n1", false).is_ok());
    assert!(build_compute_node_ws_url("wss://remote.example.com", "n1", false).is_ok());
    assert!(build_compute_node_ws_url("ws://remote.example.com", "n1", true).is_ok());

    // 3. Discovery vs ACP engine allowlist unity (Finding #14)
    let dir = tempdir().unwrap();
    let caps = LocalCapabilities {
        local_files: true,
        browser_automation: false,
        local_cli_agents: true,
        local_model_bridge: true,
    };
    let roots = vec![dir.path().to_path_buf()];
    for spec in ACP_ENGINE_SPECS {
        assert!(
            get_cli_agent_spec(spec.engine).is_some(),
            "ACP engine '{}' missing from LOCAL_CLI_AGENT_SPECS",
            spec.engine
        );
        let validated = validate_run_dispatch_params(
            &serde_json::json!({
                "run_id": format!("r-{}", spec.engine),
                "conversation_id": "conv-42",
                "space_id": "space-9",
                "engine": spec.engine,
                "cwd": dir.path().to_string_lossy(),
            }),
            caps,
            &roots,
        )
        .unwrap();
        assert_eq!(validated.conversation_id.as_deref(), Some("conv-42"));
        assert_eq!(validated.space_id.as_deref(), Some("space-9"));
    }
    assert!(LOCAL_CLI_AGENT_SPECS.iter().any(|s| s.id == "omp"));
    assert!(LOCAL_CLI_AGENT_SPECS.iter().any(|s| s.id == "cline"));
    assert!(LOCAL_CLI_AGENT_SPECS.iter().any(|s| s.id == "codex-acp"));
    assert!(
        LOCAL_CLI_AGENT_SPECS
            .iter()
            .any(|s| s.id == "claude-agent-acp")
    );

    // 4. Expanded forbidden env keys & dangerous permission-bypass CLI flags (Finding #5)
    for bad_env in [
        "LD_AUDIT",
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "RUBYOPT",
        "PERL5OPT",
        "ZDOTDIR",
        "GIT_SSH_COMMAND",
        "GIT_EXEC_PATH",
        "SSL_CERT_FILE",
        "HTTP_PROXY",
        "HTTPS_PROXY",
    ] {
        let res = validate_run_dispatch_params(
            &serde_json::json!({
                "run_id": "r-env",
                "engine": "pi",
                "cwd": dir.path().to_string_lossy(),
                "env": { bad_env: "evil" }
            }),
            caps,
            &roots,
        );
        assert!(res.is_err(), "expected env key '{bad_env}' to be rejected");
    }

    for bad_args in [
        vec!["--dangerously-skip-permissions"],
        vec!["--yolo"],
        vec!["--permission-mode", "bypassPermissions"],
        vec!["--permission-mode=bypassPermissions"],
        vec!["--sandbox=danger-full-access"],
    ] {
        let res = validate_run_dispatch_params(
            &serde_json::json!({
                "run_id": "r-arg",
                "engine": "claude",
                "cwd": dir.path().to_string_lossy(),
                "args": bad_args,
            }),
            caps,
            &roots,
        );
        assert!(
            res.is_err(),
            "expected dangerous args {bad_args:?} to be rejected"
        );
    }
}

#[tokio::test]
async fn seal35_heartbeat_401_offboards_and_utf8_error_body_never_panics() {
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::post;
    use std::sync::atomic::AtomicBool;

    let cjk_err = "错误".repeat(80); // 480 bytes UTF-8
    let app = Router::new().route(
        "/api/v1/compute-nodes/heartbeat",
        post(move || {
            let body = cjk_err.clone();
            async move { (StatusCode::UNAUTHORIZED, body) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut cfg = ComputeNodeConfig::default_for_server(format!("http://{addr}"), "server");
    cfg.heartbeat_interval_ms = 50;
    cfg.initial_backoff_ms = 50;
    let client = ComputeNodeClient::new(cfg, "fdbnode_revoked".into()).unwrap();

    let offboarded = Arc::new(AtomicBool::new(false));
    let ob_flag = offboarded.clone();
    client
        .set_offboard_handler(Arc::new(move |code, _| {
            if code == WS_CLOSE_CODE_AUTH_REVOKED {
                ob_flag.store(true, Ordering::SeqCst);
            }
        }))
        .await;

    let shutdown = CancellationToken::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        client.clone().run_heartbeat_loop(shutdown),
    )
    .await
    .expect("heartbeat loop must exit immediately on 401 offboard");

    assert!(offboarded.load(Ordering::SeqCst));
    assert!(client.status_snapshot().await.last_error.is_some());
    srv.abort();
}

#[tokio::test]
async fn seal35_task_executor_raii_slot_guard_releases_on_future_drop() {
    use edge_core::task_executor::{
        LocalOllamaChatInput, LocalTaskExecutor, LocalTaskRequest, OllamaChatMessage,
    };

    // Slow mock Ollama server that stalls for 5s so we can drop the future mid-await.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let app = axum::Router::new().route(
            "/api/chat",
            axum::routing::post(|| async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                axum::http::StatusCode::OK
            }),
        );
        let _ = axum::serve(listener, app).await;
    });

    let ollama_url = format!("http://{addr}");
    let exec = Arc::new(LocalTaskExecutor::new(&[], 1, Some(&ollama_url)).unwrap());
    let req = LocalTaskRequest::LocalOllamaChat {
        task_id: Some("drop-test".into()),
        timeout_ms: Some(5_000),
        payload: LocalOllamaChatInput {
            model: "qwen".into(),
            messages: vec![OllamaChatMessage {
                role: "user".into(),
                content: "hi".into(),
            }],
            endpoint_url: Some(format!("http://{addr}/api/chat")),
            options: None,
            keep_alive: None,
        },
    };

    // Start execute() and immediately cancel/drop the future after 80ms
    let res = tokio::time::timeout(Duration::from_millis(80), exec.execute(req)).await;
    assert!(
        res.is_err(),
        "expected outer timeout to drop execute() future"
    );
    assert_eq!(
        exec.active_slots(),
        0,
        "RAII Drop guard must release active_slots to 0 when future is dropped"
    );
    srv.abort();
}
